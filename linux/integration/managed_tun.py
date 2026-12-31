#!/usr/bin/env python3
"""Single-user policy tests for the disposable network in tunnel.py."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

import proxy


IP4 = "198.51.100.42"
IP6 = "2001:db8::42"
PORT = 14444
APP = os.readlink("/proc/self/exe")
ID = "11111111-2222-4333-8444-555555555555"


def setup(upstream):
    profile = proxy.control("import", text=f"vless://{ID}@{upstream}:14443?encryption=none&packetEncoding=none#Managed")
    assert profile["capabilities"]["managed_tunnel"] and not profile["managed"]
    rev = profile["revision"]
    for bad in [{"domain": "example.test", "action": "direct"},
                {"domain": "example.test", "action": "proxy", "server": profile["profiles"][0]["id"]},
                {"app": APP, "cidr": "172.30.254.2/32", "ports": "53", "network": "udp", "action": "block"},
                {"launch_group": "work", "cidr": "172.30.254.0/30", "ports": "50-55", "network": "tcp", "action": "block"},
                {"cidr": "1.1.1.1/32", "action": "block"}]:
        state = proxy.control("apply", rev, text=json.dumps({"rules": [bad]}))
        rev = state["revision"]
        proxy.control("connect", "tunnel", "--managed", "--confirm", error="managed_unsupported_rule")
        assert not Path("/sys/class/net/flowtun0").exists()
    rules = [
        {"action": "block", "app": APP, "cidr": "198.51.100.43/32", "ports": "14445"},
        {"action": "block", "domain": "blocked-probe.example.com", "ports": "443"},
        {"action": "block", "launch_group": "blocked", "app": APP, "ports": "14444"},
        {"action": "proxy", "launch_group": "work", "app": APP, "ports": "14444"},
        {"action": "block", "cidr": "198.51.100.43/32", "network": "udp", "ports": "53"},
    ]
    policy = proxy.control("apply", rev, text=json.dumps({"rules": rules}))
    assert policy["capabilities"]["managed_error"] is None
    assert policy["capabilities"]["tunnel_error"] == "tunnel_unsupported_rule"
    proxy.control("limit", 0, 1 << 20)
    proxy.control("app-limit", APP, 0, 256)
    proxy.control("group-limit", "work", 0, 24, "--period", "month")
    proxy.control("connect", "tunnel", "--confirm", error="proxy_limit_not_supported_in_tunnel")
    assert not Path("/sys/class/net/flowtun0").exists()
    print("PASS: direct, other-server and DNS conflicts refused before network changes", flush=True)


def tcp(host, data, blocked=False):
    try:
        with socket.create_connection((host, PORT), timeout=5) as s:
            s.sendall(data)
            if blocked:
                assert not s.recv(1)
            else:
                assert proxy.exact(s, len(data)) == data
    except (OSError, EOFError):
        if not blocked:
            raise


def udp(host, data, connected, blocked=False):
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1.2 if blocked else 9)
        if connected:
            sock.connect((host, PORT))
            sock.send(data)
        else:
            sock.sendto(data, (host, PORT))
        try:
            reply, remote = sock.recvfrom(4192)
            assert not blocked and remote[:2] == (host, PORT) and reply == data
        except (TimeoutError, ConnectionRefusedError):
            if not blocked:
                raise


def transfer(s):
    """Keep only the child's descriptor and change its POSIX session."""
    read_end, write_end = os.pipe()
    child = os.fork()
    if not child:
        try:
            os.close(write_end)
            os.setsid()
            assert os.read(read_end, 1) == b"x"
            s.settimeout(1.5)
            s.sendall(b"after-transfer")
            os._exit(1 if s.recv(1) else 0)
        except OSError:
            os._exit(0)
    s.close()
    os.close(read_end)
    os.write(write_end, b"x")
    os.close(write_end)
    assert os.waitpid(child, 0)[1] == 0, "the transferred socket was still admitted"


def retire_idle():
    """Fill all admission slots with verified, live TCP streams."""
    streams = []
    try:
        for i in range(96):
            s = socket.create_connection((IP4, PORT), timeout=5)
            streams.append(s)
            s.sendall(b"x")
            assert proxy.exact(s, 1) == b"x", i
            # The helper deliberately limits the rate of *new* transports.
            time.sleep(0.026)
        import select
        assert not select.select(streams, [], [], 0)[0], "an initial stream had already closed"
        assert proxy.control("status")["app_limits"][APP]["used"] == 192
        tcp(IP4, b"over-capacity", True)
        assert proxy.control("status")["app_limits"][APP]["used"] == 192
        assert not select.select(streams, [], [], 0)[0], "a stream closed while testing capacity"
        Path("/run/flow-check/retire").touch()
        deadline = time.monotonic() + 8
        for s in streams:
            assert time.monotonic() < deadline
            s.settimeout(deadline - time.monotonic())
            try:
                assert not s.recv(1), "data appeared on a retired connection"
            except ConnectionResetError:
                pass
        print("PASS: capacity 96, excess refused, all idle transports released on network change", flush=True)
    finally:
        for s in streams:
            s.close()


def worker(role):
    for key in ("ALL_PROXY", "HTTPS_PROXY", "all_proxy", "https_proxy"):
        assert key not in os.environ
    if role == "blocked":
        tcp(IP4, b"blocked-tcp", True)
        udp(IP6, b"blocked-udp", True, True)
    elif role == "parent":
        tcp(IP4, b"parent")
        subprocess.run([sys.executable, "-B", __file__, "child"], check=True, timeout=30)
    elif role == "child":
        udp(IP6, b"child", True)
        # Two bytes remain: never truncate the third byte of a datagram.
        udp(IP4, b"bad", False, True)
        tcp(IP6, b"x")
        tcp(IP6, b"no-credit", True)
    elif role == "handoff":
        # A SYN from the blocked launch precedes a handoff while the core
        # is still inspecting the initial bytes. A new SID must not lend
        # its policy to that already opened connection.
        try:
            s = socket.create_connection((IP4, PORT), timeout=5)
        except OSError:
            return
        transfer(s)
    elif role == "foreign":
        tcp(IP4, b"other-uid", True)
        udp(IP6, b"other-uid", True, True)
    else:
        raise ValueError("unexpected test role")


def check(state):
    assert state["managed"] is True and state["generation"]
    assert state["capabilities"]["quota_scope"] == "managed_tunnel_payload"
    current = proxy.control("status")
    assert current["app_limits"][APP]["used"] == 44, current["applications"]
    assert current["limit"]["used"] == 44
    for host in (IP4, IP6):
        for connected in [True, False]:
            udp(host, b"udp-test", connected)
    current = proxy.control("status")
    assert current["limit"]["used"] == current["app_limits"][APP]["used"] == 108
    usage = current["applications"][APP]
    assert usage["last_generation"] == current["generation"]
    assert usage["rx"] == usage["tx"] == 54, usage
    print("PASS: TUN IPv4/IPv6 TCP, connected and wildcard UDP, same-layer admitted bytes", flush=True)
    for group, role, expected in [("blocked", "blocked", 0), ("work", "parent", 24)]:
        env = dict(os.environ, ALL_PROXY="socks5h://127.0.0.1:9", HTTPS_PROXY="http://127.0.0.1:9")
        subprocess.run([proxy.CTL, "run", group, "--", sys.executable, "-B", __file__, role],
                       env=env, check=True, timeout=55)
        current = proxy.control("status")
        assert current["group_limits"]["work"]["used"] == expected
        assert current["limit"]["used"] == current["app_limits"][APP]["used"] == 108 + expected
        usage = current["applications"][APP]
        assert usage["last_rule"] == (2 if group == "blocked" else 3), usage
        assert usage["last_group"] == group and usage["last_outcome"] == "rejected", usage
    assert usage["tx"] == usage["rx"] == 66 and usage["rejected"] >= 4
    print("PASS: TUN group, child and app attribution, three quotas and denied excess", flush=True)
    if "--handoff" in sys.argv:
        subprocess.run([proxy.CTL, "run", "blocked", "--", sys.executable, "-B", __file__, "handoff"],
                       check=True, timeout=20)
        assert proxy.control("status")["app_limits"][APP]["used"] == 132
        print("PASS: pre-admission TCP transfer did not adopt a new owner or policy", flush=True)
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET, kind) as s:
                s.settimeout(5)
                s.connect((IP4, PORT))
                s.sendall(b"x")
                assert s.recv(1) == b"x"
                transfer(s)
        assert proxy.control("status")["app_limits"][APP]["used"] == 136
        print("PASS: transferring established TCP and UDP sockets stops admission", flush=True)
    if "--foreign" in sys.argv:
        from tunnel import wait_until
        before = proxy.control("status")["limit"]["used"]
        Path("/run/flow-check/foreign").touch()
        wait_until(lambda: Path("/run/flow-check/foreign-done").exists(), 14)
        assert proxy.control("status")["limit"]["used"] == before
        print("PASS: a different UID received no TCP or UDP credit", flush=True)
    if "--other-dns" in sys.argv:
        # A permitted system lookup follows later. Do not silently hijack
        # an application query sent to a different, explicitly blocked IP.
        query = bytes.fromhex("0aaa01000001000000000000") + b"\x0edirect-blocked\x07example\x03com\x00\x00\x01\x00\x01"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(1.0)
            client.connect(("198.51.100.43", 53))
            client.send(query)
            try:
                assert not client.recv(4096), "a blocked DNS destination was redirected to DoH"
            except (TimeoutError, ConnectionRefusedError):
                pass
        print("PASS: application DNS to an unauthorized address was blocked", flush=True)


def received(seen):
    def amount(protocol):
        return sum(int(line.split()[-1]) for line in seen.splitlines() if line.startswith("managed echo " + protocol + " "))
    if "--saturation" in sys.argv:
        assert amount("TCP") == 97 and amount("UDP") == 0, seen[:900]
        print("PASS: independent receiver counted 96 admitted streams and a new one after retirement")
        return
    extra = int("--handoff" in sys.argv)
    assert amount("TCP") == 29 + extra and amount("UDP") == 37 + extra, seen[:900]
    for ip in [IP4, IP6]:
        for network in ["TCP", "UDP"]:
            assert f"managed {network} {ip} {PORT}" in seen
    print(f"PASS: independent VLESS endpoint received exactly {29 + extra} TCP and {37 + extra} UDP payload bytes")


if __name__ == "__main__":
    assert __debug__ and Path("/.dockerenv").is_file()
    assert os.geteuid() == (10002 if sys.argv[1] == "foreign" else 10001)
    assert set(os.listdir("/sys/class/net")) == {"lo", "uplink0", "flowtun0", "fixture0"}
    worker(sys.argv[1])
