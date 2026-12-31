#!/usr/bin/env python3
"""Verify the installation gate in the offline, disposable package fixture."""
import fcntl
import os
from pathlib import Path
import subprocess
import tempfile
import time

import proxy


def launch(folder, uid):
    return subprocess.Popen([proxy.DAEMON], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, user=uid, group=uid, extra_groups=[],
                            env=dict(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                                     XDG_STATE_HOME=str(folder / "state"), PATH="/usr/bin:/bin"))


def check_lock(fd, held):
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        assert held, "stale deployment lock"
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
        assert not held, "installation could start while flowd is live"


def main():
    if not (__debug__ and os.geteuid() == 0 and Path("/.dockerenv").is_file()
            and os.listdir("/sys/class/net") == ["lo"] and not Path("/run/systemd/system").exists()):
        raise SystemExit("use a disposable offline test container")
    gate = Path("/run/flow-package")
    assert not gate.exists() and not gate.is_symlink()
    fd = os.open("/usr/libexec/flow", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    check_lock(fd, False)
    with tempfile.TemporaryDirectory() as work:
        parent = Path(work)
        parent.chmod(0o711)
        homes = {}
        for uid in (10001, 10002):
            folder = parent / str(uid)
            folder.mkdir(mode=0o700)
            os.chown(folder, uid, uid)
            homes[uid] = folder
        gate.mkdir(mode=0o700)
        try:
            for uid, folder in homes.items():
                with launch(folder, uid) as p:
                    _, err = p.communicate(timeout=10)
                    assert p.returncode == 1 and b"package_in_progress" in err
                    assert not list(folder.iterdir()), "a blocked startup touched user data"
        finally:
            gate.rmdir()
        live = []
        try:
            for uid, folder in homes.items():
                proc = launch(folder, uid)
                live.append(proc)
                end = time.monotonic() + 15
                while not (folder / "flow/control.sock").is_socket():
                    assert proc.poll() is None and time.monotonic() < end
                    time.sleep(0.03)
                state = subprocess.run([proxy.CTL, "--json", "status"], user=uid, group=uid,
                                       extra_groups=[], check=True, capture_output=True, timeout=15,
                                       env=dict(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                                                XDG_STATE_HOME=str(folder / "state"), PATH="/usr/bin:/bin"))
                import json
                assert json.loads(state.stdout)["phase"] == "offline"
                check_lock(fd, True)
            while live:
                proc = live.pop()
                proc.terminate()
                assert proc.wait(timeout=15) == 0
                check_lock(fd, bool(live))
        finally:
            for proc in live:
                proc.terminate()
                proc.wait(timeout=15)
    os.close(fd)
    print("PASS: two user services hold the installation lock; package gate refuses startup before state access")


if __name__ == "__main__":
    main()
