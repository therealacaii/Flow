#!/usr/bin/env python3
"""Installed flowd and the packaged sing-box, one loopback gateway per profile."""
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time
import uuid

import proxy
import udp


KINDS = ("vless", "vmess", "shadowsocks", "trojan", "anytls", "hysteria2", "tuic")
QUIC = ("hysteria2", "tuic")
CORE = "/usr/libexec/flow/sing-box"
LOCAL = udp.LOCAL


def profile(kind, port):
    user_id = str(uuid.uuid4())
    password = secrets.token_hex(24)
    inbound = {"type": kind, "listen": LOCAL, "listen_port": port}
    scheme, query = kind, ""
    if kind == "shadowsocks":
        scheme = "ss"
        inbound.update(method="aes-128-gcm", password=password)
        auth = f"aes-128-gcm:{password}"
    elif kind in ("vless", "vmess"):
        inbound["users"] = [{"name": "test", "uuid": user_id}]
        auth = user_id
    else:
        user = {"name": "test", "password": password}
        auth = password
        if kind == "tuic":
            user["uuid"] = user_id
            auth = f"{user_id}:{password}"
        inbound["users"] = [user]
        inbound["tls"] = {
            "enabled": True,
            "certificate": Path("/run/flow-protocol-qa/server.crt").read_text().splitlines(),
            "key": Path("/run/flow-protocol-qa/server.key").read_text().splitlines(),
        }
        query = "?sni=flow.test"
        if kind in QUIC:
            inbound["tls"]["alpn"] = ["h3"]
            query += "&alpn=h3"
    return inbound, f"{scheme}://{auth}@{LOCAL}:{port}{query}#Test"


def owns_port(server, network, port):
    # Check the sender at the echo endpoint too: a direct client fallback
    # must not look like a working protocol just because both ends are local.
    inodes = set()
    for fd in Path(f"/proc/{server.pid}/fd").iterdir():
        try:
            inodes.add(os.readlink(fd))
        except FileNotFoundError:
            continue
    for suffix in ("", "6"):
        table = Path(f"/proc/net/{network}{suffix}")
        if not table.exists():
            continue
        for row in table.read_text().splitlines()[1:]:
            fields = row.split()
            if (int(fields[1].split(":")[1], 16) == port
                    and f"socket:[{fields[9]}]" in inodes):
                return True
    return False


def stop(server):
    if server.poll() is None:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)
            raise


def gateway(stack, inbound, targets):
    config = {
        "log": {"disabled": True},
        "inbounds": [inbound],
        "outbounds": [{"type": "direct", "tag": "echo"}],
        "route": {"rules": [
            {"network": network, "ip_cidr": ["127.0.0.1/32"], "port": port,
             "action": "route", "outbound": "echo"}
            for network, port in targets.items()
        ] + [{"network": ["tcp", "udp"], "action": "reject"}]},
    }
    server = subprocess.Popen([CORE, "run", "-c", "stdin"], stdin=subprocess.PIPE,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={})
    stack.callback(stop, server)
    with server.stdin:
        server.stdin.write(json.dumps(config).encode())
    kind = inbound["type"]
    networks = ("udp",) if kind in QUIC else ("tcp",)
    if kind == "shadowsocks":
        networks = ("tcp", "udp")
    deadline = time.monotonic() + 10
    while server.poll() is None and time.monotonic() < deadline:
        if all(owns_port(server, net, inbound["listen_port"]) for net in networks):
            return server
        time.sleep(0.05)
    raise RuntimeError("gateway unavailable")


def bound(stack, sock_type):
    sock = stack.enter_context(socket.socket(socket.AF_INET, sock_type))
    sock.bind((LOCAL, 0))
    sock.settimeout(8)
    return sock


def gateway_port():
    # Shadowsocks needs the same port for both transports.
    for _ in range(20):
        with ExitStack() as stack:
            port = bound(stack, socket.SOCK_STREAM).getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                try:
                    probe.bind((LOCAL, port))
                except OSError:
                    continue
                return port
    raise RuntimeError("no loopback port")


def tcp_echo(server, local, echo, report):
    report["tcp"] = "CONNECT"
    with socket.create_connection((LOCAL, local), timeout=10) as client:
        client.sendall(b"\x05\x01\x00")
        assert proxy.exact(client, 2) == b"\x05\x00"
        target = echo.getsockname()[1].to_bytes(2, "big")
        client.sendall(b"\x05\x01\x00\x01" + udp.LOOPBACK + target)
        assert proxy.exact(client, 10)[:2] == b"\x05\x00"
        report["tcp"] = "outbound"
        body = b"tcp\0" + secrets.token_bytes(64)
        client.sendall(body)
        peer, address = echo.accept()
        with peer:
            peer.settimeout(8)
            assert address[0] == LOCAL and proxy.exact(peer, len(body)) == body
            report["tcp"] = "sender"
            assert owns_port(server, "tcp", address[1])
            report["tcp"] = "return"
            peer.sendall(body)
            assert proxy.exact(client, len(body)) == body
    report["tcp"] = "ok"


def udp_echo(server, local, echo, report):
    report["udp"] = "ASSOCIATE"
    with ExitStack() as stack:
        client = bound(stack, socket.SOCK_DGRAM)
        control = stack.enter_context(socket.create_connection((LOCAL, local), timeout=10))
        relay = udp.association(control, client.getsockname()[1])
        header = b"\0\0\0\x01" + udp.LOOPBACK + echo.getsockname()[1].to_bytes(2, "big")
        for size in (23, 768):
            report["udp"] = "outbound"
            body = b"udp\0" + secrets.token_bytes(size)
            client.sendto(header + body, relay)
            data, address = echo.recvfrom(65535)
            assert address[0] == LOCAL and data == body
            report["udp"] = "sender"
            assert owns_port(server, "udp", address[1])
            report["udp"] = "return"
            echo.sendto(data, address)
            assert client.recvfrom(65535) == (header + body, relay)
    report["udp"] = "ok"


def advertised(state):
    caps = state["capabilities"]
    return caps["udp"] is True and "socks5_udp_associate" in caps["local_protocols"]


@contextmanager
def capture(report, field):
    # Child output, exception messages and profile data never reach the log.
    try:
        yield
    except Exception as error:
        report[field] += ":" + type(error).__name__


def run(kind, report):
    report["stage"] = "setup"
    with ExitStack() as stack:
        home = stack.enter_context(tempfile.TemporaryDirectory())
        os.environ.update(HOME=home, XDG_RUNTIME_DIR=home, XDG_STATE_HOME=f"{home}/state")
        tcp = bound(stack, socket.SOCK_STREAM)
        tcp.listen()
        datagram = bound(stack, socket.SOCK_DGRAM)
        listener = bound(stack, socket.SOCK_STREAM)
        local = listener.getsockname()[1]
        inbound, uri = profile(kind, gateway_port())
        report["stage"] = "gateway"
        server = gateway(stack, inbound, {"tcp": tcp.getsockname()[1], "udp": datagram.getsockname()[1]})
        report["stage"] = "flowd"
        daemon = proxy.startup(Path(home))
        stack.callback(proxy.shutdown, daemon)
        report["stage"] = "import"
        snapshot = proxy.control("import", text=uri)
        assert [p["kind"] for p in snapshot["profiles"]] == [kind]
        report["caps"] = "ok" if advertised(snapshot) else "missing-at-import"
        report["stage"] = "connect"
        listener.close()
        proxy.control("connect", "proxy", local)
        active = proxy.until("proxy")
        assert active["port"] == local
        if not advertised(active):
            report["caps"] = "missing-when-active"
        for name, check, echo in (("tcp", tcp_echo, tcp), ("udp", udp_echo, datagram)):
            with capture(report, name):
                check(server, local, echo, report)
        report["stage"] = "gateway-exit"
        assert server.poll() is None
        report["stage"] = "disconnect"
        proxy.control("disconnect")
        proxy.until("offline")
        report["stage"] = "cleanup"
    report["stage"] = "ok"


def main():
    if not (__debug__ and os.getuid() == os.geteuid() == 10001
            and Path("/.dockerenv").is_file() and os.listdir("/sys/class/net") == ["lo"]):
        raise SystemExit("requires flowtest UID 10001 in Docker --network none, without -O")
    failed = 0
    for kind in KINDS:
        report = dict(stage="setup", caps="-", tcp="-", udp="-")
        with capture(report, "stage"):
            run(kind, report)
        ok = all(value == "ok" for value in report.values())
        failed += int(not ok)
        print("PASS" if ok else "FAIL", kind, *(f"{k}={v}" for k, v in report.items()), flush=True)
    print(f"Protocols: {len(KINDS) - failed}/{len(KINDS)} passed")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
