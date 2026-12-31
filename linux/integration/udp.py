#!/usr/bin/env python3
"""SOCKS5 datagrams through a private local gateway. No external traffic."""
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


LOCAL = "127.0.0.1"
LOOPBACK = socket.inet_aton(LOCAL)


class Gateway(socketserver.BaseRequestHandler):
    seen = []

    def handle(self):
        s = self.request
        s.settimeout(8)
        try:
            version, n = proxy.exact(s, 2)
            assert version == 5 and 0 in proxy.exact(s, n)
            s.sendall(b"\x05\x00")
            req = proxy.exact(s, 4)
            if req == b"\x05\x01\x00\x03":
                assert proxy.exact(s, proxy.exact(s, 1)[0]) == b"echo.example"
                assert proxy.exact(s, 2) == b"\x01\xbb"
                s.sendall(b"\x05\x00\x00\x01" + LOOPBACK + b"\0\0")
                while data := s.recv(128):
                    if hasattr(self.server, "received"):
                        self.server.received.append(("tcp", data))
                    s.sendall(data)
                return
            assert req[:3] == b"\x05\x03\x00", req
            proxy.exact(s, 6 if req[3] == 1 else 18)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gateway:
                gateway.bind((LOCAL, 0))
                gateway.settimeout(5)
                s.sendall(b"\x05\x00\x00\x01" + LOOPBACK + gateway.getsockname()[1].to_bytes(2, "big"))
                for _ in range(20):
                    frame, peer = gateway.recvfrom(65535)
                    if peer[0] != LOCAL:
                        return
                    if frame.startswith(b"\0\0\0\x01" + socket.inet_aton("198.51.100.91")):
                        body = frame[10:]
                    elif frame.startswith(b"\0\0\0\x03\x0cecho.example"):
                        body = frame[19:]
                    else:
                        return
                    self.seen.append(body)
                    if hasattr(self.server, "received"):
                        self.server.received.append(("udp", body))
                    gateway.sendto(frame, peer)
        except (OSError, EOFError):
            pass


def request(port, body, fragment=0):
    return bytes([0, 0, fragment, 1]) + socket.inet_aton("198.51.100.91") + port.to_bytes(2, "big") + body


def mapped(port, body):
    ip = socket.inet_pton(socket.AF_INET6, "::ffff:198.51.100.91")
    return b"\0\0\0\x04" + ip + port.to_bytes(2, "big") + body


def round_trip(sock, addr, packet):
    sock.sendto(packet, addr)
    sock.settimeout(8)
    assert sock.recv(65535) == packet


def mixed(port, app):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as direct:
        direct.bind((LOCAL, 0))
        direct.settimeout(8)
        destination = direct.getsockname()[1]
        rule = {"rules": [
            {"cidr": "127.0.0.1/32", "network": "udp", "app": app, "ports": str(destination), "action": "direct"},
            {"domain": "echo.example", "network": "udp", "ports": "9127", "action": "proxy"},
            {"cidr": "198.51.100.91/32", "network": "udp", "ports": "9128", "action": "proxy"},
            {"domain": "echo.example", "network": "tcp", "action": "proxy"},
        ], "fallback": "block"}
        proxy.control("apply", proxy.control("status")["revision"], text=json.dumps(rule))
        proxy.control("limit", 0, 80)
        proxy.control("app-limit", app, 0, 24)
        proxy.control("connect", "proxy", port)
        proxy.until("proxy")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram, \
                socket.create_connection((LOCAL, port), timeout=12) as control, \
                proxy.connect(port) as tcp:
            datagram.bind((LOCAL, 0))
            addr = association(control, 0)
            tcp.sendall(b"tcp")
            round_trip(datagram, addr, mapped(9128, b"udp"))
            assert proxy.exact(tcp, 3) == b"tcp"
            round_trip(datagram, addr, b"\0\0\0\x03\x0cecho.example" + (9127).to_bytes(2, "big") + b"dns")
            pkt = b"\0\0\0\x01" + LOOPBACK + destination.to_bytes(2, "big") + b"lan"
            datagram.sendto(pkt, addr)
            data, src = direct.recvfrom(1024)
            assert data == b"lan" and src[0] == LOCAL
            direct.sendto(data, src)
            assert datagram.recv(1024) == pkt
            datagram.sendto(mapped(9128, b"over"), addr)
            no_reply(datagram)
            assert Gateway.seen == [b"flow", b"test", b"udp", b"dns"]
            status = proxy.control("status")
            assert status["limit"]["used"] == 40
            assert status["app_limits"][app]["used"] == 24
            usage = status["applications"][app]
            assert usage["tx"] == usage["rx"] == 12
            started = time.monotonic()
            proxy.control("disconnect")
            proxy.until("offline", timeout=4)
            assert time.monotonic() - started < 5
            assert not control.recv(1) and not tcp.recv(1)
            datagram.sendto(pkt, addr)
            no_reply(datagram)
    print("PASS: real TCP + UDP app quota, proxy and direct receivers, active disconnect")


def changed_owner(port, app, folder):
    # Keep one UDP descriptor open across an exec of a different executable.
    # The association must never keep the old route or charge the old owner.
    import shutil
    import sys
    proxy.control("app-limit", app, 0, 0)
    proxy.control("limit", 0, 1000)
    proxy.control("connect", "proxy", port)
    proxy.until("proxy")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram, \
            socket.create_connection((LOCAL, port), timeout=12) as control:
        datagram.bind((LOCAL, 0))
        addr = association(control, 0)
        round_trip(datagram, addr, mapped(9128, b"before"))
        start = proxy.control("status")["limit"]["used"]
        alternate = folder / "other-python"
        shutil.copyfile(sys.executable, alternate)
        alternate.chmod(0o700)
        # A second executable inheriting the descriptor makes ownership ambiguous.
        fd = datagram.fileno()
        code = ("import socket,sys; s=socket.socket(fileno=int(sys.argv[1])); "
                "s.sendto(bytes.fromhex(sys.argv[2]),('127.0.0.1',int(sys.argv[3]))); "
                "sys.stdin.buffer.read(1)")
        with subprocess.Popen([alternate, "-B", "-c", code, str(fd), mapped(9128, b"after").hex(), str(addr[1])],
                              pass_fds=(fd,), stdin=subprocess.PIPE) as child:
            try:
                control.settimeout(5)
                assert not control.recv(1)
            finally:
                child.stdin.close()
                assert child.wait(timeout=4) == 0
        assert Gateway.seen[-1] == b"before"
        assert proxy.control("status")["limit"]["used"] == start
    proxy.control("disconnect")
    proxy.until("offline")
    print("PASS: shared UDP descriptor no longer authorizes a different executable")


def association(sock, peer):
    sock.sendall(b"\x05\x01\x00")
    assert proxy.exact(sock, 2) == b"\x05\x00"
    sock.sendall(b"\x05\x03\x00\x01" + LOOPBACK + peer.to_bytes(2, "big"))
    reply = proxy.exact(sock, 10)
    assert reply[:8] == b"\x05\x00\x00\x01" + LOOPBACK, reply
    return LOCAL, int.from_bytes(reply[8:], "big")


def no_reply(sock):
    sock.settimeout(0.35)
    try:
        sock.recv(16384)
        raise AssertionError("unexpected datagram")
    except socket.timeout:
        pass


def run(folder, upstream):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    p = proxy.startup(folder)
    try:
        with socket.socket() as test:
            test.bind((LOCAL, 0))
            port = test.getsockname()[1]
        for kind in ("http", "socks4", "socks4a"):
            service = proxy.control("import", text=f"{kind}://{LOCAL}:{upstream}")
            assert not service["capabilities"]["udp"]
        profile = proxy.control("import", text=f"socks5://{LOCAL}:{upstream}#Datagram")
        assert profile["capabilities"]["udp"]
        rule = {"rules": [{"cidr": "198.51.100.91/32", "network": "udp", "ports": "9123", "action": "block"}]}
        proxy.control("apply", profile["revision"], text=json.dumps(rule))
        proxy.control("limit", 0, 17)
        proxy.control("connect", "proxy", port)
        proxy.until("proxy")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram, \
                socket.create_connection((LOCAL, port), timeout=12) as control:
            datagram.bind((LOCAL, 0))
            addr = association(control, datagram.getsockname()[1])
            datagram.sendto(request(9123, b"blocked"), addr)
            datagram.sendto(mapped(9123, b"same"), addr)
            datagram.sendto(request(9124, b"fragment", 1), addr)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
                other.sendto(request(9124, b"foreign"), addr)
                no_reply(other)
            no_reply(datagram)
            for body in (b"flow", b"test"):
                round_trip(datagram, addr, request(9124, body))
            datagram.sendto(request(9124, b"xx"), addr)
            no_reply(datagram)
            assert Gateway.seen == [b"flow", b"test"]
            state = proxy.control("status")
            assert state["limit"]["used"] == 16
            app, = [name for name, usage in state["applications"].items() if name and usage["tx"] == 8]
        proxy.control("disconnect")
        proxy.until("offline")
        print("PASS: UDP exchange, per-target block, fragment refusal and all-or-nothing budget")
        mixed(port, app)
        proxy.shutdown(p)
        p = proxy.startup(folder)
        restored = proxy.control("status")
        assert restored["limit"]["used"] == 40 and restored["app_limits"][app]["used"] == 24
        proxy.control("import", text=f"socks5://{LOCAL}:{upstream}#Datagram")
        changed_owner(port, app, folder)
    finally:
        if p.poll() is None:
            proxy.shutdown(p)


if __name__ == "__main__":
    assert os.geteuid() and Path("/.dockerenv").is_file()
    assert os.listdir("/sys/class/net") == ["lo"]
    with socketserver.ThreadingTCPServer((LOCAL, 0), Gateway) as server, tempfile.TemporaryDirectory() as home:
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        run(Path(home), server.server_address[1])
