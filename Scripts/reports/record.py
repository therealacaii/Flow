#!/usr/bin/env python3
"""Time one authorized benchmark, preserve its own JSON and append a digest receipt."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import time

import collection
import generate


def snapshot():
    files = set(generate.git("ls-files", "-z", "-co", "--exclude-standard", "--",
                             *collection.FIXTURE_SCOPE).split(b"\0")) - {b""}
    return {f.decode(): generate.sha(generate.ROOT / f.decode()) for f in sorted(files)
            if (generate.ROOT / f.decode()).exists()}


def new_or_existing(folder):
    path = folder / "run.json"
    files = snapshot()
    if os.path.lexists(path):
        generate.require(path.is_file() and not path.is_symlink(), "invalid run header")
        header = generate.checked_json(path.read_text())
        generate.require(header["files"] == files and header["fixture_sha256"] == collection.digest(files),
                         "the measured sources changed; start a new run")
    else:
        header = dict(id=secrets.token_hex(16), files=files, fixture_sha256=collection.digest(files),
                      created=dt.datetime.now(dt.timezone.utc).isoformat())
        generate.write(path, generate.encode(header))
    return header


def describe(work, baseline):
    """Make a portable receipt set. Only the two old, reviewed ELF hash lists are external."""
    header = generate.checked_json((work / "receipts/run.json").read_text())
    generate.require(header["files"] == snapshot(), "stale measurement tree")
    steps = [generate.checked_json(s) for s in (work / "receipts/steps.jsonl").read_text().splitlines()]
    linux = {}
    for arch in ("arm64", "amd64"):
        entries = [s.split() for s in (baseline / (arch + ".sha256")).read_text().splitlines()]
        linux[arch] = {name: h for h, name in entries if name != "flow-netd"}
        generate.require(len(entries) == len({row[1] for row in entries})
                         and set(linux[arch]) == {"flow", "flowctl", "flowd", "sing-box", "xray"},
                         "missing or duplicate baseline ELF hashes")

    def hashes(path, prior):
        before = generate.git("--no-lazy-fetch", "show", collection.BASE + ":" + path)
        return {prior: hashlib.sha256(before).hexdigest(), "current": header["files"][path]}

    plan = dict(profile="mac-linux-v1", run=header, steps=[s for s in steps if not s["exit"]],
                other_attempts=[s for s in steps if s["exit"]], mac_baseline_commit=collection.BASE,
                swift_fixture_sha256=header["files"]["Tests/FlowMeterTests/TrafficPerformanceTests.swift"],
                history_sha256=hashes("Sources/FlowMeter/HistoryStore.swift", "old"),
                relay_sha256=hashes("Backend/relay.py", "2.7.1"), linux_baseline=linux)
    collection.validate_run(plan)
    generate.require(len(plan["steps"]) == 54 and {s["name"] for s in plan["steps"]} == collection.expected(),
                     "a complete run needs 54 different successful steps")
    return plan


def run(root, name, argv, stdout=False):
    generate.require(name in collection.expected() and argv, "unknown or empty benchmark command")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root = root.resolve(strict=True)
    for sub in ("raw", "receipts", "receipts/attempts"):
        dest = root / sub
        dest.mkdir(mode=0o700, exist_ok=True)
        generate.require(dest.is_dir() and not dest.is_symlink() and dest.stat().st_uid == os.geteuid()
                         and not dest.stat().st_mode & 0o022, "invalid benchmark directory")
    result_path = root / "raw" / (name + ".json")
    folder = root / "receipts"
    generate.require(stdout != ("{output}" in argv), "use either --stdout or a literal {output} argument")
    fd = os.open(folder / "steps.jsonl", os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
                 | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "a+", encoding="utf-8") as log:
        props = os.fstat(fd)
        generate.require(stat.S_ISREG(props.st_mode) and props.st_nlink == 1
                         and props.st_uid == os.geteuid() and not props.st_mode & 0o022, "invalid step log")
        fcntl.flock(log, fcntl.LOCK_EX | fcntl.LOCK_NB)
        generate.require(not os.path.lexists(result_path) and not os.path.lexists(folder / result_path.name),
                         "choose a fresh result")
        header = new_or_existing(folder)
        log.seek(0)
        prior = [generate.checked_json(line) for line in log]
        generate.require(all(p["attempt"] == n and p["run_id"] == header["id"] and
                             (p["name"] != name or p["exit"] != 0) for n, p in enumerate(prior, 1)),
                         "inconsistent run history")
        ordinal = len(prior) + 1
        scratch = folder / "attempts" / str(ordinal)
        scratch.mkdir(mode=0o700)
        path, sidecar = scratch / result_path.name, scratch / "swift.json"
        command = [{"{output}": str(path), "{receipt}": str(sidecar)}.get(part, part) for part in argv]
        started = dt.datetime.now(dt.timezone.utc).isoformat()
        start = time.monotonic()
        code = 1
        step = dict(name=name, start=started, run_id=header["id"], attempt=ordinal,
                    fixture_sha256=header["fixture_sha256"])
        try:
            # Explicit local argv only. Never read a command from a report.
            if stdout:
                with path.open("xb") as result:
                    proc = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=result)
            else:
                proc = subprocess.run(command, stdin=subprocess.DEVNULL)
            if proc.returncode:
                code = proc.returncode
                return code
            generate.require(path.is_file() and not path.is_symlink(), "invalid result path")
            data = generate.checked_json(path.read_text())
            collection.scenario(name, data)
            generate.require(snapshot() == header["files"], "source changed during measurement")
            if "{receipt}" in argv:
                generate.require(sidecar.is_file() and not sidecar.is_symlink(), "invalid Swift receipt")
                step["swift"] = generate.checked_json(sidecar.read_text())
                generate.require(step["swift"]["output_sha256"] == generate.sha(path), "Swift output changed")
                os.link(sidecar, folder / result_path.name)
            os.link(path, result_path)
            code = 0
        finally:
            step.update(exit=code, wall_s=round(time.monotonic() - start, 6),
                        sha256=generate.sha(path) if path.is_file() and not path.is_symlink() else None)
            log.write(json.dumps(step, allow_nan=False) + "\n")
            log.flush()
            os.fsync(log.fileno())
    return code


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--stdout", action="store_true", help="the command emits its result on stdout")
    cli.add_argument("--describe", metavar="BASELINE", type=Path, help="emit the collection JSON using baseline ELF lists")
    cli.add_argument("work", type=Path)
    cli.add_argument("name", nargs="?")
    cli.add_argument("command", nargs=argparse.REMAINDER)
    args = cli.parse_args()
    if args.describe:
        if args.name or args.command or args.stdout:
            cli.error("--describe takes only BASELINE and WORK")
        print(generate.encode(describe(args.work, args.describe)), end="")
        raise SystemExit(0)
    raise SystemExit(run(args.work, args.name, args.command, args.stdout))
