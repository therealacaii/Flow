#!/usr/bin/env python3
"""Exercise the temporary VPN handoff on macOS without privileges or networking."""

import hashlib
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import textwrap
import time


ROOT = Path(__file__).resolve().parents[2]
HOST = r"""
#define main unused_vpn_main
#include "vpn-engine-host.c"
#undef main

int main(int argc, char **argv) {
    if (argc != 6 || chdir(argv[3]) != 0) return 1;
    signal(SIGTERM, SIG_DFL); // Don't survive just by inheriting the waiter's trap.
    const char *temporary = getenv("FLOW_VPN_TEMPORARY");
    if (!temporary || strcmp(temporary, "1") || !isolate_temporary_session()) return 2;
    if (getsid(0) != getpid() || mkdir("ready", 0700)) return 3;
    for (int i = 0; i < 1500; ++i) {
        if (!access("stop", F_OK)) return 0;
        if (!access("probe", F_OK) && !access(argv[1], X_OK)) mkdir("alive", 0700);
        usleep(10000);
    }
    return 4;
}
"""


def wait_for(predicate, failure):
    deadline = time.monotonic() + 5
    while not predicate():
        if time.monotonic() >= deadline:
            raise RuntimeError(failure)
        time.sleep(0.02)


def run(folder):
    ipc = ROOT / "Sources/FlowVPNIPC/FlowVPNIPC.swift"
    match = re.search(r'(?ms)^    public static let stageAndRun = #"""\n(.*?)^    """#$', ipc.read_text())
    prefix = "/private/tmp/flow-vpn-root."
    if not match or match[1].count(prefix) != 1:
        raise RuntimeError("Could not redirect stageAndRun to the test directory.")
    script = textwrap.dedent(match[1]).replace(prefix, '"$QA_DIR"/flow-vpn-root.')

    host = folder / "test-host"
    subprocess.run(["xcrun", "clang", "-I", ROOT / "Scripts", "-x", "c", "-",
                    "-framework", "SystemConfiguration", "-framework", "CoreFoundation",
                    "-o", host], input=HOST, text=True, check=True)
    core = folder / "test-core"
    core.write_text("#!/bin/sh\nexit 1\n")
    core.chmod(0o700)
    hashes = [hashlib.sha256(path.read_bytes()).hexdigest() for path in (host, core)]

    # Keep the original group leader alive until stageAndRun has returned.
    launcher = '/bin/sh -c "$@" && touch handed-off && exec /bin/sleep 20'
    args = ["/bin/sh", "-c", launcher, "authorization", script, "flow-vpn",
            host, core, *hashes, folder, str(os.getuid()), "0" * 64]
    with subprocess.Popen(args, cwd=folder, start_new_session=True,
                          env={"PATH": "/usr/bin:/bin", "QA_DIR": str(folder)}) as group:
        try:
            wait_for((folder / "handed-off").exists, "Authorization did not return.")
            wait_for((folder / "ready").exists, "Host did not start its own session.")
            stage, = folder.glob("flow-vpn-root.*")
            if group.poll() is not None or os.getpgid(group.pid) != group.pid or group.pid == os.getpgrp():
                raise RuntimeError("Test group is not isolated.")
            os.killpg(group.pid, signal.SIGTERM)
            if group.wait(timeout=3) != -signal.SIGTERM:
                raise RuntimeError("Original group leader did not terminate via SIGTERM.")
            (folder / "probe").touch()
            wait_for((folder / "alive").exists, "Host or staged core lost after SIGTERM.")
        finally:
            (folder / "stop").touch()
            if group.poll() is None:
                group.kill()
        wait_for(lambda: not stage.exists(), "Staging directory leaked after host exit.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="flow-session-") as directory:
        run(Path(directory).resolve())
    print("PASS: temporary host survived group SIGTERM and staging was cleaned up.")
