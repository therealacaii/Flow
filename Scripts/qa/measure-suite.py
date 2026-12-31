#!/usr/bin/env python3
"""List or record the mac-linux-v1 profile on Apple silicon and an existing offline Colima lab."""
import argparse
import os
from pathlib import Path
import platform
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "Scripts/reports"))
import collection
import generate
import record


def schedule():
    cases = []
    for arch in ("arm64", "x86_64"):
        order = ["old-", ""] if arch == "arm64" else ["", "old-"]
        cases.extend(f"mac-{stage}{v}{arch}" for stage in ("", "history-") for v in order)
        cases.append("mac-relay-" + arch)
    for arch in ("arm64", "amd64"):
        order = ["old-", ""] if arch == "arm64" else ["", "old-"]
        cases.extend(f"{arch}-{v}idle" for v in order)
        cases.extend([arch + "-gtk", arch + "-database"])
        cases.extend(f"{arch}-{v}{job}" for job in ("profile", "stream", "udp-perf") for v in order)
    for rep in range(3):
        for arch in ("arm64", "amd64"):
            for mode in (("rate", "upload") if rep != 1 else ("upload", "rate")):
                order = ["old-", ""] if (rep + int(arch == "amd64")) % 2 == 0 else ["", "old-"]
                cases.extend(f"{arch}-{v}{mode}-{rep + 1}" for v in order)
    generate.require(len(cases) == len(set(cases)) and set(cases) == collection.expected(), "incorrect schedule")
    return cases


def invocation(name, work):
    env = os.environ
    python = [sys.executable, "-B"]
    if not name.startswith("mac-"):
        image = ("FLOW_DESKTOP_" + name.split("-")[0].upper() if name.endswith(("-gtk", "-idle"))
                 else "FLOW_GENERATOR_ARM64")
        stage = "FLOW_PREVIOUS_STAGE" if "-old-" in name else "FLOW_STAGE"
        return [*python, "Scripts/qa/measure-colima.py", name, "--builder", env["FLOW_LAB_BUILDER"],
                "--stage", env[stage], "--image", env[image]], True
    arch = name.split("-")[-1]
    prior = ["--prior"] if "-old-" in name else []
    if name.startswith("mac-history-"):
        return [*python, "Scripts/qa/measure-history.py", arch, "{output}", *prior], False
    if name.startswith("mac-relay-"):
        app = Path(env["FLOW_TEST_APPS"]) / arch / "Flow.app"
        return [app / "Contents/Resources/Backend/runtime/bin/python3", "-I", "-B",
                "Scripts/qa/measure-relay.py", app, "{output}"], False
    # SwiftPM can share its Release products path between --arch values.
    # Build and run each target before changing architecture.
    policy = Path(env["FLOW_TEST_POLICIES"]) / arch / "libflow_policy.a"
    return [*python, "Scripts/qa/measure-native.py", arch, work / "swift", "{output}",
            "--receipt", "{receipt}", *(prior or ["--policy", policy])], False


def completed(work):
    result = set()
    path = work / "receipts/steps.jsonl"
    if not os.path.lexists(path):
        return result
    generate.require(path.is_file() and not path.is_symlink(), "invalid run log")
    for line in path.read_text().splitlines():
        item = generate.checked_json(line)
        name = item["name"]
        generate.require(name in collection.expected(), "unknown previous step")
        if not item["exit"]:
            raw = work / "raw" / (name + ".json")
            generate.require(name not in result and generate.sha(raw) == item["sha256"],
                             "changed or repeated earlier step")
            result.add(name)
    return result


def main(args):
    cases = schedule()
    if args.only:
        generate.require(set(args.only) <= set(cases), "unknown case")
        cases = [key for key in cases if key in args.only]
    if not args.run:
        print("\n".join(cases))
        return 0
    generate.require(__debug__ and sys.platform == "darwin" and platform.machine() == "arm64" and os.geteuid(),
                     "use the lab Mac as an unprivileged user")
    generate.require(Path.cwd().resolve() == ROOT, "run from the repository root")
    for key in ("POTOK_LIVE_HAPP_CORE", "FLOW_PERFORMANCE_QUICK", "FLOW_PERFORMANCE_OUTPUT",
                "FLOWMETER_TEST_XRAY_DIAGNOSTICS"):
        os.environ.pop(key, None)
    work = args.run.resolve()
    done = completed(work)
    tasks = [(key, *invocation(key, work)) for key in cases if key not in done]
    failed = []
    for index, (key, argv, stdout) in enumerate(tasks, 1):
        print(f"[{index}/{len(tasks)}] {key}", flush=True)
        try:
            code = record.run(work, key, argv, stdout)
        except (ValueError, subprocess.SubprocessError) as error:
            print(type(error).__name__, str(error)[:160], file=sys.stderr, flush=True)
            code = 1
        if code:
            failed.append(key)
            if not args.keep_going:
                break
    print("Completed:", len(completed(work)), "of 54. Failed in this invocation:", failed)
    return int(bool(failed))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--run", type=Path, help="private run directory; omit to list the schedule")
    cli.add_argument("--only", nargs="+", help="explicit case names, in schedule order")
    cli.add_argument("--keep-going", action="store_true", help="continue unrelated cases after a failure")
    raise SystemExit(main(cli.parse_args()))
