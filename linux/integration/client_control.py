#!/usr/bin/env python3
"""Repeat the monitor fixture's client handoff against the echo server alone, with no Flow installation."""
import hashlib
import json
import os
from pathlib import Path
import socketserver
import sys
import threading

import ownership
import proxy


def main():
    if (not __debug__ or os.getuid() != 10001 or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()
            or any(os.path.lexists(name) for name in ("/usr/libexec/flow", "/usr/bin/flowctl", "/usr/bin/flow"))):
        raise SystemExit("use a disposable offline test image without Flow")
    report = dict(ok=False, stage="start", repetitions=100, completed=0, generator_arch=os.uname().machine,
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), installed=False)
    try:
        with ownership.unreaped_child(), socketserver.ThreadingTCPServer(("127.0.0.1", 0), proxy.Fixture) as echo:
            echo.daemon_threads = True
            threading.Thread(target=echo.serve_forever, daemon=True).start()
            report["stage"] = "monitor"
            for index in range(1, report["repetitions"] + 1):
                report["attempt"] = index
                assert ownership.take_over(echo.server_address[1], "payload") == "forwarded"
                report["completed"] = index
        report.update(ok=True, stage="done")
    except Exception as error:
        report["error"] = type(error).__name__
        if isinstance(error, ownership.ClientExit):
            report.update(child_phase=error.phase, child_exit=error.code)
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
