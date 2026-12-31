"""Probe an installed component set inside the package test container."""
import os
from pathlib import Path
import socket
import socketserver
import sys
import tempfile
import threading

import proxy


def session(folder, server, minimal):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    proc = proxy.startup(folder)
    try:
        with socket.socket() as test:
            test.bind(("127.0.0.1", 0))
            port = test.getsockname()[1]
        status = proxy.control("doctor")["service"]
        assert status["engine"] and status["xray"] == (not minimal)
        if minimal:
            sample = "vless://11111111-2222-4333-8444-555555555555@192.0.2.2:443?type=xhttp&path=%2Fvpn&mode=packet-up"
            profile = proxy.control("import", text=sample)
            assert profile["capabilities"]["proxy_error"] == "xray_unavailable"
            proxy.control("connect", "proxy", port, error="xray_unavailable")
            assert proxy.control("status")["phase"] == "offline"
        proxy.control("import", text=f"socks5://127.0.0.1:{server.server_address[1]}#Fixture")
        proxy.control("connect", "proxy", port)
        before = proxy.until("proxy")
        with proxy.connect(port) as sock:
            sock.sendall(b"before")
            assert proxy.exact(sock, 6) == b"before"
            if not minimal:
                print("ready", flush=True)
                assert sys.stdin.readline().strip() == "resume"
                assert not Path("/usr/bin/flow").exists()
            sock.sendall(b"after")
            assert proxy.exact(sock, 5) == b"after"
            current = proxy.control("status")
            for key in ["session", "generation", "revision", "applied_revision", "phase"]:
                assert current[key] == before[key] and current[key]
        proxy.control("disconnect")
        proxy.until("offline")
    finally:
        proxy.shutdown(proc)


if __name__ == "__main__":
    assert __debug__ and os.geteuid() and Path("/.dockerenv").is_file()
    assert os.listdir("/sys/class/net") == ["lo"]
    assert sys.argv[1] in ("minimal", "active")
    with tempfile.TemporaryDirectory() as home, socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0), proxy.Fixture) as echo:
        echo.daemon_threads = True
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        session(Path(home), echo, sys.argv[1] == "minimal")
    print("kept" if sys.argv[1] == "active" else "PASS: proxy without GTK or Xray", flush=True)
