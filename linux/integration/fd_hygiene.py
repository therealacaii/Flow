#!/usr/bin/env python3
"""Run alongside proxy.py as the isolated, unprivileged test user."""
import os
from pathlib import Path
import subprocess
import tempfile
import time

import proxy


def run(folder):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    reader, writer = os.pipe()
    with os.fdopen(reader, "rb", buffering=0) as probe:
        try:
            proc = subprocess.Popen([proxy.DAEMON], pass_fds=(writer,),
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.PIPE, text=True)
        finally:
            os.close(writer)
        try:
            deadline = time.monotonic() + 8
            while not (folder / "flow/control.sock").is_socket():
                if proc.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError("flowd did not start")
                time.sleep(0.05)
            proxy.until("offline")
            # EOF while flowd is alive proves it closed the inherited writer.
            os.set_blocking(reader, False)
            assert probe.read(1) == b"", "flowd retained the test pipe"
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proxy.shutdown(proc)


if __name__ == "__main__":
    if not os.geteuid() or not Path("/.dockerenv").is_file() or os.listdir("/sys/class/net") != ["lo"]:
        raise SystemExit("requires an isolated non-root Docker test with --network none")
    with tempfile.TemporaryDirectory() as home:
        run(Path(home))
    print("PASS: flowd closes inherited descriptors")
