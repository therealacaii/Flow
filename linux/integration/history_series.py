#!/usr/bin/env python3
"""Reconcile confirmed live bytes with individual and aggregate history on one synthetic socket."""
import hashlib
import json
import os
from pathlib import Path
import socketserver
import tempfile
import threading

import history
import perf
import proxy


def verify(folder, server, result):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    daemon = proxy.startup(folder)
    try:
        state = proxy.control("import", text=f"socks5://127.0.0.1:{server.server_address[1]}#Fixture")
        result.update(version=state.get("package_version"), ipc=state["ipc"])
        assert state["monitor"] and not state["archive_apps"]
        with perf.flow() as port, proxy.connect(port) as client:
            perf.exchange(client, b"start")
            app = history.wait_live(5)
            assert proxy.control("archive-apps", "on", "--confirm")["archive_apps"]
            assert history.report() == history.report(app) == (0, 0)
            total = 0
            for index in range(result["pairs"]):
                block = b"second" if index % 2 else b"first"
                perf.exchange(client, block)
                total += len(block)
                # Socket delivery can precede publication by the relay. The
                # history assertions themselves get one attempt, never a retry.
                history.wait_live(total + 5, app)
                order = (None, app) if index % 2 else (app, None)
                first, second = [history.report(key) for key in order]
                result.update(first=first, second=second, expected=total)
                assert first == second == (total, total)
                result["completed"] += 1
        assert total == 11264
        assert history.report(app) == history.report() == (total, total)
        proxy.shutdown(daemon)
        daemon = proxy.startup(folder)
        assert proxy.until("offline")["payload_apps"] == [app]
        assert history.report() == history.report(app) == (total, total)
        result["reopened"] = True
    finally:
        if daemon.poll() is None:
            proxy.shutdown(daemon)


def main():
    if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()):
        raise SystemExit("use the dedicated unprivileged user in an offline test container")
    result = dict(ok=False, pairs=2048, completed=0, baseline_B=5, generator_arch=os.uname().machine,
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    try:
        with tempfile.TemporaryDirectory() as home, \
                socketserver.ThreadingTCPServer(("127.0.0.1", 0), proxy.Fixture) as server:
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                verify(Path(home), server, result)
            finally:
                server.shutdown()
                thread.join()
        result["ok"] = True
    except Exception as error:
        result["error"] = type(error).__name__
    print(json.dumps(result, allow_nan=False, separators=(",", ":")))
    return int(not result["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
