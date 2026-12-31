#!/usr/bin/env python3
"""Verify many fresh SOCKS5 connections to a synthetic receiver via one running Flow engine."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time

import perf
import proxy
import stream


def run(folder, fixture, result):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    daemon = proxy.startup(folder)
    try:
        state = proxy.control("import", text=f"socks5://127.0.0.1:{fixture.server_address[1]}#Fixture")
        result.update(version=state.get("package_version"), ipc=state["ipc"])
        assert not proxy.control("monitor", "off")["monitor"]
        upload = b"U" + len(stream.BLOCK).to_bytes(8, "big") + bytes(8) + stream.BLOCK
        with perf.flow() as port:
            engine = perf.child(daemon.pid)
            for index in range(result["connections"]):
                result.update(stage="connect", attempt=index + 1)
                before = fixture.snapshot()
                started = time.monotonic_ns()
                try:
                    sock = proxy.connect(port)
                except Exception as error:
                    result.update(connect_ns=time.monotonic_ns() - started, before=before, after=fixture.snapshot())
                    reply = error.args[0] if isinstance(error, AssertionError) and len(error.args) == 1 else None
                    if isinstance(reply, bytes) and len(reply) == 10 and reply[0] == 5:
                        result["socks_rep"] = reply[1]
                    raise
                with sock:
                    result["stage"] = "send"
                    sock.sendall(upload)
                    assert proxy.exact(sock, 1) == b"k"
                    result["completed"] += 1
            result.update(stage="verify")
            assert perf.child(daemon.pid) == engine
    finally:
        proxy.shutdown(daemon)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--connections", type=int, default=256, choices=(256, 4096, 12288))
    args = parser.parse_args()
    if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()):
        raise SystemExit("use the dedicated unprivileged user in an offline test container")
    report = dict(ok=False, stage="start", connections=args.connections, completed=0, payload_B=len(stream.BLOCK),
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  generator_arch=os.uname().machine)
    try:
        with tempfile.TemporaryDirectory() as home, stream.Receiver() as fixture:
            thread = threading.Thread(target=fixture.serve_forever, daemon=True)
            thread.start()
            try:
                run(Path(home), fixture, report)
            finally:
                fixture.shutdown()
                thread.join()
                report["receiver"] = fixture.snapshot()
            assert report["completed"] == args.connections
            stream.check_receiver(report["receiver"], [{"connections": args.connections}])
        report.update(ok=True, stage="done")
    except Exception as error:
        # The class and numerical counters suffice; errors can contain arguments.
        report["error"] = type(error).__name__
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    sys.exit(main())
