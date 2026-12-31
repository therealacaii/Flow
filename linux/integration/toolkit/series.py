#!/usr/bin/env python3
"""Rebuild and time the two GUI prototypes in an unprivileged Linux test container."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import subprocess
import sys

import probe


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources():
    return {"linux/integration/toolkit/" + name: digest(Path(__file__).with_name(name))
            for name in ("probe.py", "window.cpp", "series.py")}


def stamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def run(work):
    if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or Path("/run/dbus/system_bus_socket").exists() or platform.machine() != "aarch64"):
        raise SystemExit("use the dedicated ARM64 GUI fixture as UID 10001")
    work = work.resolve()
    if work.is_relative_to(Path(__file__).resolve().parents[3]):
        raise SystemExit("use a new directory outside the sources")
    work.mkdir(mode=0o700)
    binaries = work / "bin"
    env = dict(PATH="/usr/bin:/bin", HOME=str(work), XDG_RUNTIME_DIR=str(work), LANG="C.UTF-8",
               GSK_RENDERER="cairo", GSETTINGS_BACKEND="memory", GTK_A11Y="none", QT_QUICK_BACKEND="software")
    original = sources()
    build_start = stamp()
    probe.build(binaries)
    programs = {key: digest(binaries / key) for key in ("gtk", "qt")}
    receipt = dict(run_id=secrets.token_hex(16), source_sha256=original, program_sha256=programs,
                   arch=platform.machine(), built_at=stamp(), build_started=build_start,
                   packages={pkg: subprocess.check_output(["pkg-config", "--modversion", pkg], text=True).strip()
                             for pkg in ("gtk4", "libadwaita-1", "Qt6Widgets")})
    for backend, scale in (("x11", 1), ("wayland", 1), ("x11", 2), ("wayland", 2)):
        command = ["dbus-run-session", "--", "timeout", "360"]
        if backend == "x11":
            command.extend(["xvfb-run", "-a", "-s", "-screen 0 1920x1080x24 -nolisten tcp"])
        else:
            command.extend(["weston", "--no-config", "--backend=headless", "--renderer=pixman",
                            "--width=1920", "--height=1080", f"--scale={scale}", "--idle-time=0", "--"])
        command.extend([sys.executable, "-B", str(Path(probe.__file__).resolve()), str(binaries), "run",
                        backend, "--scale", str(scale), "--pairs", "30"])
        begin = stamp()
        proc = subprocess.run(command, env=env, cwd=work, capture_output=True, text=True, timeout=390)
        if proc.returncode:
            raise SystemExit(f"{backend}/{scale}: fixture exit {proc.returncode}")
        data, = [json.loads(v) for v in proc.stdout.splitlines() if v.startswith("{")]
        data["receipt"] = dict(**receipt, started=begin, finished=stamp())
        assert data["backend"] == backend and data["expected_scale"] == scale
        assert sources() == original and {key: digest(binaries / key) for key in programs} == programs
        assert len(data["runs"]) == 60 and all(row["focus_forward"] and row["focus_backward"]
                                              and row["scale_matches"] for row in data["runs"])
        print(json.dumps(data, allow_nan=False, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("work", type=Path, help="new directory outside the checkout")
    run(cli.parse_args().work)
