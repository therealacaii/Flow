#!/usr/bin/env python3
"""Loopback VLESS/XHTTP gateway, Flow bridge and TCP echo endpoint."""
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

import proxy


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def start_gateway(remote, target, uid):
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": remote, "protocol": "vless",
            "settings": {"clients": [{"id": uid}], "decryption": "none"},
            "streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/vpn", "mode": "packet-up"}},
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
            {"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": target},
        ]}}],
    }
    server = subprocess.Popen(["/usr/libexec/flow/xray", "run", "-c", "stdin:"],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
    server.stdin.write(json.dumps(cfg).encode())
    server.stdin.close()
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and server.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", remote), timeout=1):
                return server
        except ConnectionRefusedError:
            time.sleep(0.05)
    raise RuntimeError("local Xray gateway not ready")


def request(local, target):
    with socket.create_connection(("127.0.0.1", local), timeout=12) as s:
        s.sendall(b"\x05\x01\x00")
        assert proxy.exact(s, 2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target.to_bytes(2, "big"))
        if proxy.exact(s, 10)[:2] != b"\x05\x00":
            return False
        s.sendall(b"flow\x00xhttp")
        return proxy.exact(s, 10) == b"flow\x00xhttp"


def run(folder, origin):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    remote, local = port(), port()
    uid = "11111111-2222-4333-8444-555555555555"
    server = start_gateway(remote, origin, uid)
    daemon = proxy.startup(folder)
    try:
        uri = f"vless://{uid}@127.0.0.1:{remote}?type=xhttp&path=%2Fvpn&mode=packet-up"
        assert not proxy.control("import", text=uri)["capabilities"]["udp"]
        proxy.control("connect", "proxy", local)
        proxy.until("proxy")
        assert request(local, origin)
        server.terminate()
        server.wait(timeout=6)
        try:
            assert not request(local, origin), "a direct fallback bypassed the failed XHTTP gateway"
        except (OSError, EOFError):
            pass
        proxy.control("disconnect")
        proxy.until("offline")
        print("PASS: real XHTTP bridge, endpoint failure with no direct fallback")
    finally:
        if server.poll() is None:
            server.terminate()
            server.wait(timeout=6)
        proxy.shutdown(daemon)


if __name__ == "__main__":
    assert Path("/.dockerenv").is_file() and os.geteuid()
    assert os.listdir("/sys/class/net") == ["lo"]
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as echo, tempfile.TemporaryDirectory() as home:
        echo.daemon_threads = True
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        run(Path(home), echo.server_address[1])
