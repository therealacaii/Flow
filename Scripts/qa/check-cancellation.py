#!/usr/bin/env python3
"""Repeat the Mac intent and loopback listener tests without starting the app or a system tunnel."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
TESTS = ("interruptAutomaticProxyWinnerWrite", "interruptRunningProxyWinnerWrite",
         "automaticProxyUsesOnlyLatestRequest", "networkChangeStopsSelectionAndRejectsLateSuccess",
         "disconnectDuringTwoCoreProxyReplacement", "selectedServerWinsOverAConcurrentCoreExit")
CASES = dict(zip(TESTS, (5, 5, 1, 1, 1, 4)))


def verified_tests(output):
    """Require each individual Swift Testing result, including the argument counts."""
    completed = []
    for name, count in CASES.items():
        cases = f" with {count} test cases" if count > 1 else ""
        if len(re.findall(r"Test " + name + r"\([^()\n]*\)" + cases + r" passed\b", output)) == 1:
            completed.append(name)
    summary = re.findall(rf"Test run with {len(TESTS)} tests in 1 suite passed\b", output)
    return completed, len(completed) == len(TESTS) and len(summary) == 1


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def run(args):
    if not __debug__ or not os.geteuid() or sys.platform != "darwin":
        raise SystemExit("use the test account on a Mac with assertions enabled")
    app, policy = args.app.resolve(strict=True), args.policy.resolve(strict=True)
    if app.name != "Flow.app" or app.is_relative_to("/Applications"):
        raise SystemExit("a separate trusted local app is required")
    out = args.output.parent.resolve(strict=True) / args.output.name
    if os.path.lexists(out) or out.is_relative_to(app):
        raise SystemExit("use a new results file outside the bundle")
    work = args.work.resolve()
    helpers = app / "Contents/Helpers"
    hashes = {}
    for name in ("sing-box", "xray", "FlowVPNHost"):
        path = helpers / name
        assert path.resolve() == path
        assert subprocess.check_output(["lipo", "-archs", path], text=True).strip() == args.arch
        hashes[name] = digest(path)
    assert (app / "Contents/Resources/FlowPolicy-LICENSES.txt").read_text().splitlines()[0] == \
        "Flow policy SHA-256: " + digest(policy)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", app], check=True)
    env = dict(os.environ)
    for key in ("POTOK_LIVE_HAPP_CORE", "FLOW_PERFORMANCE_OUTPUT", "FLOW_PERFORMANCE_QUICK",
                "FLOWMETER_TEST_XRAY_DIAGNOSTICS"):
        env.pop(key, None)
    env.update(FLOW_POLICY_ARCHIVE=str(policy), FLOW_POLICY_DIGEST=digest(policy), LC_ALL="C",
               FLOWMETER_TEST_SING_BOX=str(helpers / "sing-box"), FLOWMETER_TEST_XRAY_HELPERS=str(helpers))
    subprocess.run([sys.executable, "-B", ROOT / "Scripts/qa/measure-native.py", args.arch,
                    work, out, "--policy", policy, "--build-only"], cwd=ROOT, env=env, check=True)
    flags = ["--arch", args.arch, "-c", "release", "-j", "2", "-Xswiftc", "-enable-testing",
             "--force-resolved-versions"]
    products = Path(subprocess.check_output(["swift", "build", "--show-bin-path", *flags],
                                            cwd=ROOT, env=env, text=True).strip())
    bundle = Path(subprocess.check_output(["bash", ROOT / "Scripts/qa/test-bundle.sh", products],
                                          text=True).strip())
    runner = work / ("flow-measure-" + args.arch)
    assert all(subprocess.check_output(["lipo", "-archs", path], text=True).strip() == args.arch
               for path in (runner, bundle))
    env["FLOW_QA_BUNDLE"] = str(bundle)
    test_digest = digest(bundle)
    pattern = "VPNModelTests/(" + "|".join(TESTS) + ")"
    report = dict(arch=args.arch, host=platform.machine(), start=stamp(), repeats=args.repeats,
                  tests=TESTS, cases=CASES, test_sha256=test_digest, policy_sha256=digest(policy), helpers=hashes,
                  script_sha256=digest(Path(__file__)), case_source_sha256=digest(ROOT / "Tests/FlowMeterTests/VPNModelTests.swift"),
                  method="Fresh Release test runner process per repeat. Five pending-writer outcomes with both "
                         "the bundled sing-box and a missing executable, competing requests, synthetic network change, "
                         "two-engine replacement with a TCP port check, and a synthetic core exit.",
                  attempts=[])
    for i in range(args.repeats):
        started = time.monotonic()
        try:
            p = subprocess.run([runner, "--testing-library", "swift-testing", "--no-parallel", "--filter", pattern],
                               cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               timeout=75, text=True, errors="replace")
            output, code = p.stdout, p.returncode
        except subprocess.TimeoutExpired:
            output, code = "", 124
        # A skipped or empty filter must never count as a successful repeat.
        completed, confirmed = verified_tests(output)
        success = not code and confirmed
        report["attempts"].append(dict(number=i+1, exit=code, ok=success, passed=completed,
                                       wall_s=round(time.monotonic() - started, 6)))
        if not success:
            print("Incomplete repeat", i+1, "exit", code, "completed test identifiers:", completed)
            break
    assert digest(bundle) == test_digest and all(digest(helpers / name) == h for name, h in hashes.items())
    report.update(finished=stamp(), ok=len(report["attempts"]) == args.repeats
                  and all(r["ok"] for r in report["attempts"]))
    with out.open("x") as f:
        json.dump(report, f, allow_nan=False, indent=2)
    print(args.arch, "completed:", sum(r["ok"] for r in report["attempts"]), "of", args.repeats)
    return int(not report["ok"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("arch", choices=("arm64", "x86_64"))
    cli.add_argument("app", type=Path)
    cli.add_argument("policy", type=Path)
    cli.add_argument("work", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--repeats", type=int, choices=(1, 100), default=100)
    raise SystemExit(run(cli.parse_args()))
