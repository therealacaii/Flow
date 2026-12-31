#!/usr/bin/env python3
"""Recorder for the native measurement image; run via measure.sh."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def database(text, arch):
    result = dict(arch=arch, scope="Rust HistoryRange::new and History::compare_range; open reader, synthetic WAL",
                  scenarios=[], debug_assertions=False)
    for line in text.splitlines():
        if line.startswith("arch="):
            result["settings"] = dict(w.split("=", 1) for w in line.split())
        elif line.startswith("interfaces="):
            current = dict(w.split("=", 1) for w in line.split())
            current.update(times_ns={}, observations=[])
            result["scenarios"].append(current)
        elif line.startswith("raw_ns "):
            _, key, values = line.split(" ", 2)
            current["times_ns"][key] = json.loads(values)
        elif " p50_ms=" not in line and line:
            current["observations"].append(line)
    assert result["settings"]["arch"] == arch
    assert result["settings"]["api"] == "compare_range"
    assert len(result["scenarios"]) == 2
    for scenario in result["scenarios"]:
        assert len(scenario["times_ns"]) == 9
        assert all(len(times) == 101 for times in scenario["times_ns"].values())
        assert any(line.startswith("verified ") for line in scenario["observations"])
    return result


def record(mode, execution, target=None, version=None):
    if not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file() or os.listdir("/sys/class/net") != ["lo"]:
        raise SystemExit("private offline test image required")
    generator = platform.machine()
    arch = target or generator
    assert arch in ("aarch64", "x86_64") and generator in ("aarch64", "x86_64")
    assert execution in ("native", "qemu")
    staged = target is not None
    if staged:
        assert version and (execution == "qemu") == (target == "x86_64")
        assert generator == (target if mode in ("gtk", "idle") else "aarch64")
    else:
        version = subprocess.check_output(["dpkg-query", "-W", "-f=${Version}", "flow"], text=True).strip()
    reported = subprocess.check_output(["flowctl", "--version"], text=True).split()[1]
    legacy = version == "0.1.0-1" and reported == "0.1.0"
    assert reported == version or legacy
    env = dict(os.environ)
    if mode == "database":
        exe = Path("/qa/bench_history")
        prefix = ["/qa/qemu-x86_64"] if generator != arch else []
        proc = subprocess.run([*prefix, exe], text=True, stdout=subprocess.PIPE)
        if proc.returncode:
            print(json.dumps({"ok": False, "stage": mode, "exit": proc.returncode, "arch": arch,
                              "test_sha256": digest(exe), "completed_timings": proc.stdout.count("raw_ns ")}))
            raise SystemExit(1)
        result = database(proc.stdout, arch)
        result["test_sha256"] = digest(exe)
    elif mode == "gtk":
        exe = Path("/qa/gtk-perf")
        output = Path(env["XDG_RUNTIME_DIR"]) / "gtk.json"
        env.update(FLOW_GTK_PERF_JSON=str(output), LANGUAGE="en", GDK_BACKEND="x11",
                   GSK_RENDERER="cairo", GTK_A11Y="none", GSETTINGS_BACKEND="memory")
        subprocess.run(["dbus-run-session", "--", "xvfb-run", "-a", exe, "--ignored", "--test-threads=1",
                        "--exact", "tests::performance::profile_lists"], env=env, stdout=sys.stderr, check=True)
        result = json.loads(output.read_bytes())
        assert not result["debug_assertions"]
        result["test_sha256"] = digest(exe)
    else:
        programs = {"profile": ["perf.py"], "rate": ["perf.py", "--rate"], "upload": ["perf.py", "--upload"],
                    "stream": ["stream.py"], "udp-perf": ["udp_perf.py", "--pps", "512", "--seconds", "4", "--repeats", "5"],
                    "idle": ["idle.py", "--repeats", "20"]}
        prefix = ["dbus-run-session", "--", "xvfb-run", "-a"] if mode == "idle" else []
        if staged and execution == "qemu" and mode == "idle":
            prefix.append("/qa/qemu-python")
        proc = subprocess.run([*prefix, sys.executable, "-B", *programs[mode]], cwd=Path(__file__).parent,
                              env=env, text=True, stdout=subprocess.PIPE)
        try:
            result = json.loads(proc.stdout)
        except ValueError:
            result = {"ok": False, "stage": mode, "error": "no_complete_json"}
        if proc.returncode or not result.get("ok", True):
            print(json.dumps({**result, "ok": False, "exit": proc.returncode}))
            raise SystemExit(proc.returncode or 1)
        if legacy:
            assert result["package_version"] is None and result["ipc"] == {"major": 1, "minor": 2}
        else:
            assert result["package_version"] == version
    assert result["arch"] == (arch if mode == "database" else generator)
    result.update(arch=arch, version=version, generator_arch=generator, emulated=execution == "qemu",
                  execution=execution + (" (staged ELF)" if staged else " (operator supplied)"))
    binaries = ["flowctl", "flowd", "sing-box", "xray"]
    if mode in ("gtk", "idle"):
        binaries.append("flow")
    result["sha256"] = {
        b: digest(Path("/qa" if staged else "/usr/bin" if b in ("flowctl", "flow") else "/usr/libexec/flow") / b)
        for b in binaries
    }
    print(json.dumps(result, allow_nan=False, separators=(",", ":")))


if __name__ == "__main__":
    record(*sys.argv[1:])
