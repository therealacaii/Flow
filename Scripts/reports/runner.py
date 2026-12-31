#!/usr/bin/env python3
"""Reconcile native Linux CI results against a single measured image, separately from local trials."""
import argparse
from pathlib import Path
import re

import collection
import controls
import generate
import metrics
import supplement


FILES = {
    "/usr/bin/flow": "flow", "/usr/bin/flowctl": "flowctl",
    "/usr/libexec/flow/flowd": "flowd", "/usr/libexec/flow/sing-box": "sing-box",
    "/usr/libexec/flow/xray": "xray", "/qa/gtk-perf": "gtk", "/qa/bench_history": "database",
}
EXTRAS = {"xhttp_perf": "xhttp_perf", "udp_tail": "udp_tail", "history_series": "history_series",
          "peer-check": "peer_check"}
SOURCES = controls.NATIVE_SOURCES | {
    "linux/integration/" + name + ".py" for name in ("history", "history_series", "udp_tail", "peer_check")
}


def image_inputs(folder, cpu, version):
    check = generate.require
    expected = set(FILES) | {path.removeprefix("linux/") for path in SOURCES}
    package = f"/packages/flow_{version}_{cpu}.deb"
    expected.add(package)
    sums = {}
    source = folder / "inputs.sha256"
    check(source.is_file() and not source.is_symlink(), "missing image inventory")
    for line in source.read_text().splitlines():
        digest, sep, name = line.partition("  ")
        check(sep and re.fullmatch("[0-9a-f]{64}", digest) and name in expected and name not in sums,
              "unknown or duplicate image input")
        sums[name] = digest
    check(sums.keys() == expected, "incomplete image inventory")
    scripts = {name: generate.sha(generate.ROOT / name) for name in sorted(SOURCES)}
    check(all(sums[name.removeprefix("linux/")] == value for name, value in scripts.items()),
          "runner sources differ from checkout")
    return dict(package_sha256=sums[package], script_sha256=scripts,
                program_sha256={name: sums[path] for path, name in FILES.items()})


def extra(dataset, mode, obj, script_sha256, arch, version):
    generate.require(obj.get("ok") is True and not obj.get("quick") and "error" not in obj
                     and obj["generator_arch"] == arch and obj["version"] == version
                     and obj["ipc"] == {"major": 1, "minor": 5}
                     and obj["script_sha256"] == script_sha256, "wrong native control input")
    # A missing output file or nonzero Docker exit stops the workflow before
    # this step. The fixtures themselves do not know their process exit code.
    if mode == "peer-check":
        controls.peer_counts(dict(exit=0, **obj))
    elif mode == "history_series":
        controls.history_counts(dict(exit=0, **obj))
    else:
        generate.require(obj["stage"] == "done", "incomplete additional Linux trials")
        dataset.key = "Linux", arch, version
        {"xhttp_perf": supplement.xhttp, "udp_tail": supplement.udp_tail}[mode](dataset, obj)


def workloads(cpu):
    cases = {k for k in collection.expected() if k.startswith(cpu + "-") and "-old-" not in k}
    cases.update(f"{cpu}-{key}" for key in EXTRAS)
    generate.require(len(cases) == 16, "incorrect native job list")
    return cases


def samples(paths, cpu, versions, info):
    generate.require(paths.keys() == workloads(cpu), "incorrect native job list")
    version = versions["linux"]
    binaries = info["program_sha256"]
    tools = {key: {"sha256": binaries[key]} for key in ("database", "gtk")}
    dataset = metrics.Dataset(versions, {})
    digests = {}
    transfers = set()
    for name, source in sorted(paths.items()):
        filename = name + ".json"
        digests[filename] = generate.sha(source)
        obj = generate.checked_json(source.read_text())
        mode = name.split("-", 1)[1]
        if mode in EXTRAS:
            dataset.source = filename
            script = info["script_sha256"]["linux/integration/" + EXTRAS[mode] + ".py"]
            extra(dataset, mode, obj, script, "aarch64" if cpu == "arm64" else "x86_64", version)
        else:
            controls.native_job(name, obj, cpu, version, binaries, tools)
            dataset.read(filename, obj)
            if "rate" in obj:
                transfers.add(collection.digest(obj["rate"]["measured"]))
    generate.require(len(transfers) == 6, "duplicate native transfer samples")
    return digests


def check_run(folder, cpu, image, commit):
    generate.require(re.fullmatch(r"sha256:[a-f0-9]{64}", image) and re.fullmatch(r"[a-f0-9]{40}", commit)
                     and commit == generate.git("rev-parse", "HEAD").decode().strip(), "wrong runner context")
    versions = generate.versions()
    info = image_inputs(folder, cpu, versions["linux"])
    paths = {p.stem:p for p in folder.glob("*.json") if p.name != "runner.json"}
    digests = samples(paths, cpu, versions, info)
    return dict(schema=1, arch=cpu, image_sha256=image[7:], commit=commit, version=versions["linux"],
                measurements=digests, **info)


def save_or_check(folder, result):
    dest = folder / "runner.json"
    text = generate.public(generate.encode(result))
    generate.require(not dest.is_symlink(), "linked native receipt")
    if dest.exists():
        generate.require(dest.is_file() and dest.read_bytes() == text.encode(), "changed native receipt")
    else:
        generate.write(dest, text)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path)
    cli.add_argument("arch", choices=("arm64", "amd64"))
    cli.add_argument("image")
    cli.add_argument("commit")
    args = cli.parse_args()
    result = check_run(args.folder, args.arch, args.image, args.commit)
    save_or_check(args.folder, result)
    print("Verified 16 native Linux tasks and their input digests:", args.arch)
