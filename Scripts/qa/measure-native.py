#!/usr/bin/env python3
"""Compare Flow and 2.7.1 with the same Swift Testing fixture, without launching Flow."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
BASE = "c5b567f2732f6de1ee439fc08d74ce998b92ab06"
CASE = Path("Tests/FlowMeterTests/TrafficPerformanceTests.swift")


def command(args, cwd=ROOT, env=None, include_stderr=False):
    p = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True, errors="replace")
    if p.returncode:
        errors = [line for line in (p.stdout + p.stderr).splitlines()
                  if "error:" in line or "failed" in line or "issue" in line]
        print("\n".join(errors[-10:]) or (p.stdout + p.stderr)[-900:], file=sys.stderr)
        raise SystemExit(p.returncode)
    return (p.stdout + ("\n" + p.stderr if include_stderr else "")).strip()


def prior_sources(directory):
    """Use the verified existing Yams checkout. Do not fetch or update dependencies."""
    checkout = ROOT / ".build/checkouts/Yams"
    pin, = json.loads((ROOT / "Package.resolved").read_text())["pins"]
    assert pin["identity"] == "yams" and pin["state"]["version"] == "6.2.2"
    assert command(["git", "rev-parse", "HEAD"], checkout) == pin["state"]["revision"]
    assert not command(["git", "status", "--porcelain"], checkout)
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    names = command(["git", "ls-tree", "-r", "--name-only", BASE, "--", "Sources"]).splitlines()
    for name in names:
        assert name.startswith("Sources/") and ".." not in Path(name).parts
        out = directory / name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(subprocess.check_output(["git", "show", f"{BASE}:{name}"], cwd=ROOT))
    template = command(["git", "show", BASE + ":Package.swift"])
    old = '.package(url: "https://github.com/jpsim/Yams.git", exact: "6.2.2")'
    assert template.count(old) == 1
    (directory / "Package.swift").write_text(template.replace(old, '.package(path: "Yams")') + "\n")
    (directory / "Yams").symlink_to(checkout, target_is_directory=True)
    (directory / CASE).parent.mkdir(parents=True)
    shutil.copyfile(ROOT / CASE, directory / CASE)


def run(args):
    if sys.platform != "darwin" or os.geteuid() == 0 or not __debug__:
        raise SystemExit("Use unprivileged macOS Python with assertions enabled")
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True, mode=0o700)
    env = dict(os.environ)
    for k in ("POTOK_LIVE_HAPP_CORE", "FLOW_PERFORMANCE_OUTPUT", "FLOW_PERFORMANCE_QUICK",
              "FLOW_POLICY_DIGEST", "FLOW_POLICY_ARCHIVE", "FLOWMETER_TEST_XRAY_DIAGNOSTICS"):
        env.pop(k, None)
    project = work / "baseline-271" if args.prior else ROOT
    if args.prior:
        if not project.exists():
            prior_sources(project)
        if (project / CASE).read_bytes() != (ROOT / CASE).read_bytes():
            raise SystemExit("Outdated baseline fixture; use a fresh work directory")
    elif args.policy:
        archive = args.policy.resolve(strict=True)
        command(["lipo", archive, "-verify_arch", args.arch])
        env.update(FLOW_POLICY_ARCHIVE=str(archive),
                   FLOW_POLICY_DIGEST=hashlib.sha256(archive.read_bytes()).hexdigest())
    flags = ["--arch", args.arch, "-c", "release", "-j", "2", "-Xswiftc", "-enable-testing"]
    if args.prior:
        flags.extend(["-Xswiftc", "-DFLOW_PERFORMANCE_271"])
    else:
        flags.append("--force-resolved-versions")
    if not args.skip_build:
        command(["swift", "build", "--build-tests", *flags], project, env)
    products = Path(command(["swift", "build", "--show-bin-path", *flags], project, env))
    binary = Path(command(["bash", ROOT / "Scripts/qa/test-bundle.sh", products]))
    if command(["lipo", "-archs", binary]) != args.arch:
        raise SystemExit("Unexpected test architecture")
    developer = Path(command(["xcode-select", "-p"])) / "Platforms/MacOSX.platform/Developer"
    runner = work / ("flow-measure-" + args.arch)
    command(["clang", "-arch", args.arch, "-mmacosx-version-min=15.0", "-Wall", "-Wextra", "-Werror",
             "-Wl,-rpath," + str(developer / "Library/Frameworks"), "-Wl,-rpath," + str(developer / "usr/lib"),
             ROOT / "Scripts/qa/swift-testing-main.c", "-o", runner])
    if args.build_only:
        print("Built", args.arch, "2.7.1" if args.prior else "current", flush=True)
        return
    path = args.output.resolve()
    if path.exists() or not path.parent.is_dir():
        raise SystemExit("Pass a new JSON path in an existing directory")
    if args.quick:
        env["FLOW_PERFORMANCE_QUICK"] = "1"
    env.update(FLOW_PERFORMANCE_OUTPUT=str(path), FLOW_QA_BUNDLE=str(binary), LC_ALL="C")
    log = command([runner, "--testing-library", "swift-testing", "--no-parallel", "--filter",
                   "TrafficPerformanceTests"], work, env, include_stderr=True)
    if not re.search(r"Test run with 1 test\b.*passed", log):
        raise SystemExit("The runner did not confirm one passing benchmark")
    obj = json.loads(path.read_bytes())
    meta = obj["metadata"]
    assert meta["arch"] == args.arch and not meta["debug"] and meta["quick"] == args.quick
    assert len(obj["profiles"]) == 3 and len(obj["traffic"]) == (2 if args.prior else 3)
    if args.arch == "x86_64" and platform.machine() == "arm64":
        assert meta.get("translated") is True
    version = "2.7.1" if args.prior else plistlib.loads((ROOT / "Packaging/Info.plist").read_bytes())["CFBundleShortVersionString"]
    if args.receipt:
        receipt = {"version": version, "arch": args.arch, "prior": args.prior,
                   "test_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                   "fixture_sha256": hashlib.sha256((project / CASE).read_bytes()).hexdigest(),
                   "output_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                   "policy_sha256": env.get("FLOW_POLICY_DIGEST")}
        with args.receipt.open("x") as file:
            json.dump(receipt, file, indent=2)
    print(args.arch, version, [(v["n"], len(v["selection_ms"])) for v in obj["profiles"]])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=("arm64", "x86_64"))
    parser.add_argument("work", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--prior", action="store_true")
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--receipt", type=Path, help="new sidecar JSON with fixture, binary and output hashes")
    parser.add_argument("--quick", action="store_true")
    build = parser.add_mutually_exclusive_group()
    build.add_argument("--skip-build", action="store_true")
    build.add_argument("--build-only", action="store_true")
    run(parser.parse_args())
