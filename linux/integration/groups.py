#!/usr/bin/env python3
"""Exercise registered POSIX sessions against two distinct loopback gateways."""
import json
import os
from contextlib import ExitStack
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading

import proxy
import routing
import udp


HINTS = {"FLATPAK_ID": "example.invalid.Shared", "SteamAppId": "123456",
         "WINEPREFIX": "/nonexistent/synthetic-prefix"}


def line(stream):
    assert select.select([stream], [], [], 45)[0], "session worker timed out"
    value = stream.readline()
    assert value, "session worker pipe closed early"
    return value.strip()


def parallel_client(port, token):
    # Identical synthetic hints must have no authority over either session.
    for key, value in HINTS.items():
        assert os.getenv(key) == (value if token in "AB" else None)
    print(os.getsid(0), flush=True)
    assert line(sys.stdin) == "go"
    routing.tcp(port, token.encode())
    with proxy.connect(port, host=b"other.example", blocked=True):
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
            socket.create_connection((udp.LOCAL, port), timeout=12) as control:
        sender.bind((udp.LOCAL, 0))
        relay = udp.association(control, sender.getsockname()[1])
        udp.round_trip(sender, relay, udp.request(9128, token.encode()))
        sender.sendto(udp.request(9129, b"wrong-port"), relay)
        udp.no_reply(sender)


def orphan_client(port):
    # The direct child keeps flowctl alive until its child proves both routes.
    reader, writer = os.pipe()
    if os.fork():
        os.close(writer)
        with os.fdopen(reader) as ready:
            assert line(ready) == "ready"
        return
    os.close(reader)
    sid = os.getsid(0)
    with proxy.connect(port) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
            socket.create_connection((udp.LOCAL, port), timeout=12) as control:
        tcp.sendall(b"T")
        assert proxy.exact(tcp, 1) == b"T"
        sender.bind((udp.LOCAL, 0))
        relay = udp.association(control, sender.getsockname()[1])
        udp.round_trip(sender, relay, udp.request(9128, b"U"))
        with os.fdopen(writer, "w") as ready:
            print("ready", file=ready)
        # The driver waits for setsid --wait before releasing this descendant.
        assert line(sys.stdin) == "gone"
        assert os.getsid(0) == sid and not Path(f"/proc/{sid}").exists()
        try:
            tcp.sendall(b"late")
            assert tcp.recv(1) == b""
        except (BrokenPipeError, ConnectionResetError):
            pass
        sender.sendto(udp.request(9128, b"late"), relay)
        udp.no_reply(sender)
    with proxy.connect(port, blocked=True):
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
            socket.create_connection((udp.LOCAL, port), timeout=12) as control:
        sender.bind((udp.LOCAL, 0))
        relay = udp.association(control, sender.getsockname()[1])
        sender.sendto(udp.request(9128, b"new"), relay)
        udp.no_reply(sender)
    print("denied", flush=True)


def command(role, port, target):
    return [sys.executable, "-B", str(Path(__file__).resolve()), role, str(port),
            target, str(os.getsid(0))]


def usage(group, server, rule):
    # Under user-mode QEMU the observed executable can be the emulator.
    # All four clients must contribute to a single, identified application.
    applications = proxy.control("status")["applications"]
    app, = applications
    assert app
    record = applications[app]
    assert record["last_group"] == group
    assert record["last_server"] == server and record["last_rule"] == rule
    return record


def worker(role, port, target, previous_sid):
    assert os.environ["ALL_PROXY"] == f"socks5h://{udp.LOCAL}:{port}"
    assert os.environ["HTTPS_PROXY"] == f"http://{udp.LOCAL}:{port}"
    sid = os.getsid(0)
    if role in ("descendant", "charged-child"):
        assert sid == previous_sid
    else:
        assert sid != previous_sid
    if role == "unregistered":
        assert os.environ["FLOW_LAUNCH_GROUP"] == "work"
        routing.tcp(port, b"outside")
        usage(None, None, None)
        return

    # The registered leader must still exist while the target is running.
    assert sid != os.getpid() and os.getsid(sid) == sid
    if role == "parallel":
        parallel_client(port, target)
    elif role == "orphan":
        orphan_client(port)
    elif role == "charged":
        routing.tcp(port, b"parent")
        subprocess.run(command("charged-child", port, target), check=True, timeout=60)
    elif role == "charged-child":
        routing.tcp(port, b"child")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
                socket.create_connection((udp.LOCAL, port), timeout=12) as control:
            sender.bind((udp.LOCAL, 0))
            relay = udp.association(control, sender.getsockname()[1])
            udp.round_trip(sender, relay, udp.request(9128, b"datagram"))
            # Only two bytes remain. An oversized UDP request must not
            # touch *any* of the three accounts, including the shared one.
            sender.sendto(udp.request(9128, b"too-large"), relay)
            udp.no_reply(sender)
    elif role == "last":
        routing.tcp(port, b"x")
        with proxy.connect(port) as s:
            s.sendall(b"over")
            assert not s.recv(1)
    elif role == "blocked":
        with proxy.connect(port, blocked=True):
            pass
        assert usage("blocked", None, 1)["rejected"] == 1
    elif role == "work":
        # A registered leader's child knows the active session identifiers,
        # but its own SO_PEERCRED PID cannot register a second group.
        state = proxy.control("status")
        request = {"major": state["ipc"]["major"], "id": 871, "body": {
            "op": "enter_group", "name": "blocked", "session": state["session"],
            "generation": state["generation"]}}
        reply = proxy.frame(Path(os.environ["XDG_RUNTIME_DIR"]), request)
        assert reply["Err"] == "invalid_group_owner"
        routing.tcp(port, b"parent")
        usage("work", target, 0)
        # Keep the real registration alive and inherit its proxy variables,
        # but detach the very same executable into an unregistered session.
        forged = dict(os.environ, FLOW_LAUNCH_GROUP="work", FLOW_GROUP="work")
        subprocess.run(["/usr/bin/setsid", "--wait", *command("unregistered", port, target)],
                       env=forged, check=True, timeout=60)
        subprocess.run(command("descendant", port, target), check=True, timeout=90)
    else:
        assert role == "descendant"
        routing.tcp(port, b"child")
        usage("work", target, 0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
                socket.create_connection((udp.LOCAL, port), timeout=12) as control:
            sender.bind((udp.LOCAL, 0))
            relay = udp.association(control, sender.getsockname()[1])
            udp.round_trip(sender, relay, udp.request(9128, b"datagram"))
            assert usage("work", target, 0)["connections"] == 4


def check_launch(folder, name, label, error=None):
    marker = folder / label
    result = subprocess.run([proxy.CTL, "run", name, "--", "/usr/bin/touch", str(marker)],
                            capture_output=True, timeout=45)
    if error is None:
        assert result.returncode == 0 and marker.is_file(), label
    else:
        assert not marker.exists(), label
        assert result.returncode > 0 and error in result.stderr, label


def plan(**fields):
    query = {"domain": "echo.example", "network": "tcp", "port": 443, **fields}
    return proxy.control("plan", text=json.dumps({"query": query}))["decision"]


def session_checks(port, app, profiles, gateways):
    groups = ("alpha", "beta")
    rules = []
    for group, profile in zip(groups, profiles):
        common = {"app": app, "launch_group": group, "action": "proxy", "server": profile["id"]}
        rules.extend([
            dict(common, network="tcp", domain="echo.example", ports="443"),
            dict(common, network="udp", cidr="198.51.100.91/32", ports="9128"),
        ])
    proxy.control("apply", proxy.control("status")["revision"],
                  text=json.dumps({"rules": rules, "fallback": "block"}))
    for group, profile in zip(groups, profiles):
        query = {"app": app, "launch_group": group}
        assert plan(**query)["server"] == profile["id"]
        packet = dict(query, domain=None, ip="198.51.100.91", network="udp", port=9128)
        assert plan(**packet)["server"] == profile["id"]
        for change in ({"launch_group": "outside"}, {"app": "/usr/bin/touch"},
                       {"domain": "other.example"}, {"network": "udp"}, {"port": 444}):
            assert plan(**{**query, **change})["action"] == "block", change
        for change in ({"ip": "198.51.100.92"}, {"port": 9129}):
            assert plan(**{**packet, **change})["action"] == "block", change

    proxy.control("connect", "proxy", port)
    proxy.until("proxy")
    for tokens in ("AB", "CD"):
        env = {k: v for k, v in os.environ.items() if k not in HINTS}
        if tokens == "AB":
            env.update(HINTS)
        offsets = [len(g.received) for g in gateways]
        with ExitStack() as stack:
            workers = [stack.enter_context(subprocess.Popen(
                [proxy.CTL, "run", group, "--", *command("parallel", port, token)],
                env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
                for group, token in zip(groups, tokens)]
            assert len({int(line(p.stdout)) for p in workers}) == 2
            for p in workers:
                p.stdin.write("go\n")
                p.stdin.flush()
            for p in workers:
                assert p.wait(timeout=90) == 0
        for gateway, offset, token in zip(gateways, offsets, tokens):
            assert gateway.received[offset:] == [("tcp", token.encode()), ("udp", token.encode())]
    proxy.control("disconnect")
    idle = proxy.until("offline")
    print("PASS: concurrent sessions, combined TCP/UDP rules and independent gateways")

    # Ordinary unregistered sessions would use the first gateway. An orphan
    # must neither fall back to it nor retain access to the second gateway.
    policy = {"rules": [{"launch_group": "held", "action": "proxy",
                         "server": profiles[1]["id"]}], "fallback": "proxy"}
    proxy.control("apply", idle["revision"], text=json.dumps(policy))
    assert plan()["kind"] == "uncertain" and plan(launch_group="")["action"] == "proxy"
    before = proxy.control("limit", 0, 100000)["limit"]["used"]
    offsets = [len(g.received) for g in gateways]
    proxy.control("connect", "proxy", port)
    proxy.until("proxy")
    with subprocess.Popen([proxy.CTL, "run", "held", "--", *command("orphan", port, "-")],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as leader:
        assert leader.wait(timeout=90) == 0
        leader.stdin.write("gone\n")
        leader.stdin.flush()
        assert line(leader.stdout) == "denied"
    assert proxy.control("status")["limit"]["used"] == before + 4
    assert gateways[0].received[offsets[0]:] == []
    assert gateways[1].received[offsets[1]:] == [("tcp", b"T"), ("udp", b"U")]
    proxy.control("disconnect")
    proxy.until("offline")
    print("PASS: leader exit revokes existing and new TCP/UDP traffic without extra charges")


def run(folder, primary, other):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    for key in ("ALL_PROXY", "HTTPS_PROXY", "FLOW_GROUP", "FLOW_LAUNCH_GROUP"):
        os.environ.pop(key, None)
    daemon = proxy.startup(folder)
    try:
        data = "\n".join(f"socks5://{udp.LOCAL}:{s.server_address[1]}#Same" for s in (primary, other))
        imported = proxy.control("import", text=data)
        assert imported["capabilities"]["launch_groups"] is True
        first, second = imported["profiles"]
        assert imported["selected"] == 0 and first["name"] == second["name"]
        target = second["id"]
        assert first["id"] != target
        check_launch(folder, "work", "offline", b"local_proxy_required")
        policy = {"rules": [
            {"launch_group": "work", "action": "proxy", "server": target},
            {"launch_group": "blocked", "action": "block"},
        ], "fallback": "proxy"}
        proxy.control("apply", imported["revision"], text=json.dumps(policy))
        unknown = plan()
        assert unknown["kind"] == "uncertain" and unknown["missing"] == ["launch_group"]
        outside = plan(launch_group="")
        assert outside["kind"] == "default" and outside["action"] == "proxy" and not outside.get("server")
        assert plan(launch_group="work")["server"] == target
        assert plan(launch_group="blocked")["action"] == "block"

        with socket.socket() as test:
            test.bind((udp.LOCAL, 0))
            port = test.getsockname()[1]
        proxy.control("connect", "proxy", port)
        active = proxy.until("proxy")
        assert active["capabilities"]["launch_groups"] and active["capabilities"]["udp"]
        check_launch(folder, "7", "shortest")
        check_launch(folder, "A._-" + "0" * 44, "longest")
        for i, invalid in enumerate(("", ".work", "_work", "-work", "a/b", "a b", "wörk", "x" * 49)):
            check_launch(folder, invalid, f"invalid-{i}", b"invalid_launch_group")
        for group in ("work", "blocked"):
            subprocess.run([proxy.CTL, "run", group, "--", *command(group, port, target)],
                           check=True, timeout=180)
        assert primary.received == [("tcp", b"outside")]
        assert other.received == [("tcp", b"parent"), ("tcp", b"child"), ("udp", b"datagram")]
        app, = proxy.control("status")["applications"]
        assert app
        proxy.control("disconnect")
        idle = proxy.until("offline")
        check_launch(folder, "work", "disconnected", b"local_proxy_required")
        # Repeat without any group/app routing rules or monitoring. Admission
        # must still identify the launch supervisor and enforce all budgets.
        proxy.control("apply", idle["revision"], text='{"rules":[]}')
        proxy.control("monitor", "off")
        proxy.control("limit", 0, 60)
        proxy.control("app-limit", app, 0, 44)
        proxy.control("group-limit", ".work", 0, 40, error="invalid_launch_group")
        first = proxy.control("group-limit", "work", 0, 42, "--period", "month", "--upload", 1048576)
        assert first["capabilities"]["group_limits"]
        configured = proxy.control("group-limit", "work", 0, 40)
        rule = configured["group_limits"]["work"]
        assert rule["period"] == "month" and rule["upload_rate"] == 1048576 and rule["used"] == 0
        body = {"op": "group_limit", "group": "work", "quota": 100, "expires": 0, "rate": 0,
                "upload_rate": 0, "period": "day",
                "expected_limit": {k: v for k, v in first["group_limits"]["work"].items() if k != "used"}}
        assert proxy.frame(folder, {"major": 1, "id": 9751, "body": body})["Err"] == "stale_limit"
        proxy.control("connect", "proxy", port)
        proxy.until("proxy")
        proxy.control("group-limit", "work", 0, 0, error="disconnect_first")
        for role, expected in [("charged", 38), ("last", 40)]:
            subprocess.run([proxy.CTL, "run", "work", "--", *command(role, port, target)],
                           check=True, timeout=90)
            charged = proxy.control("group-limits")
            assert charged["applications"] == {}
            assert charged["group_limits"]["work"]["used"] == charged["limit"]["used"] == expected
            assert charged["app_limits"][app]["used"] == expected
        assert primary.received[1:] == [("tcp", b"parent"), ("tcp", b"child"),
                                        ("udp", b"datagram"), ("tcp", b"x")]
        routing.tcp(port, b"ok")
        charged = proxy.control("status")
        assert charged["group_limits"]["work"]["used"] == 40
        assert charged["app_limits"][app]["used"] == charged["limit"]["used"] == 44
        proxy.control("disconnect")
        proxy.until("offline")
        proxy.shutdown(daemon)
        daemon = proxy.startup(folder)
        assert proxy.control("group-limits")["group_limits"]["work"]["used"] == 40
        assert not proxy.control("group-limit", "work", 0, 0)["group_limits"]
        assert proxy.control("group-limit", "work", 0, 60)["group_limits"]["work"]["used"] == 40
        print("PASS: group, app and global quotas share atomic TCP/UDP admission across launches and restart")
        proxy.control("group-limit", "work", 0, 0)
        proxy.control("app-limit", app, 0, 0)
        proxy.control("limit", 0, 0)
        # A new daemon has no ephemeral profiles. Bind the rules to this import.
        fresh = proxy.control("import", text=data)
        assert fresh["selected"] == 0 and len(fresh["profiles"]) == 2
        session_checks(port, app, fresh["profiles"], (primary, other))
    finally:
        if daemon.poll() is None:
            proxy.shutdown(daemon)


if __name__ == "__main__":
    if not (__debug__ and os.getuid() == os.geteuid() == 10001
            and Path("/.dockerenv").is_file() and os.listdir("/sys/class/net") == ["lo"]):
        raise SystemExit("requires flowtest UID 10001 in Docker --network none, without -O")
    for binary in (proxy.CTL, proxy.DAEMON, "/usr/bin/setsid", "/usr/bin/touch"):
        if not os.access(binary, os.X_OK):
            raise SystemExit(f"missing executable in Flow test image: {binary}")
    if len(sys.argv) > 1:
        worker(sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4]))
    else:
        with socketserver.ThreadingTCPServer((udp.LOCAL, 0), udp.Gateway) as first, \
                socketserver.ThreadingTCPServer((udp.LOCAL, 0), udp.Gateway) as second, \
                tempfile.TemporaryDirectory() as home:
            for server in (first, second):
                server.daemon_threads = True
                server.received = []
                threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                run(Path(home), first, second)
            finally:
                first.shutdown()
                second.shutdown()
        print("PASS: launch groups, child TCP/UDP routing, detached session, block and launch refusal")
