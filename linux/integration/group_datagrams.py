#!/usr/bin/env python3
"""Two live flowctl sessions, four warm UDP associations and two strict budgets."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading

import perf
import proxy
import udp


QUOTAS = {"alpha": 32, "beta": 64}
# Each pair contains distinct payloads for sockets 0 and 1. Echoes cost as
# much as requests. No SOCKS framing bytes count against the budget.
PACKETS = {
    "alpha": [(b"Aw0", b"Aw1"), (b"Ab000", b"Ab111"), (b"Ax0000", b"Ax1111")],
    "beta": [(b"Bw0", b"Bw1"), (b"Bb00000", b"Bb11111"), (b"Bx0000", b"Bx1111")],
}
# phase, alpha used, beta used, global used, payload bytes at each gateway
ROWS = (("warm", 12, 12, 24, 6, 6),
        ("parallel", 32, 40, 72, 16, 20),
        ("alpha_denied", 32, 64, 96, 16, 32),
        ("restart", 32, 64, 96, 16, 32))


def isolated():
    if (not __debug__ or os.getuid() != 10001 or os.geteuid() != 10001
            or not Path("/.dockerenv").is_file() or os.listdir("/sys/class/net") != ["lo"]
            or Path("/run/dbus/system_bus_socket").exists() or os.getenv("DBUS_SYSTEM_BUS_ADDRESS")):
        raise RuntimeError
    status = Path("/proc/self/status").read_text().splitlines()
    assert all(int(s.split()[1], 16) == 0 for s in status if s.startswith(("CapEff:", "CapPrm:")))
    # Docker supplies three network identity files even with --network none.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        point = line.split()[4]
        if point in ("/", "/etc/hosts", "/etc/hostname", "/etc/resolv.conf"):
            continue
        assert point.split("/")[1] in ("dev", "proc", "sys")
        assert line.split(" - ", 1)[1].split()[0] in (
            "proc", "sysfs", "tmpfs", "devpts", "mqueue", "cgroup2", "cgroup")


def line(stream):
    assert select.select([stream], [], [], 30)[0]
    value = stream.readline()
    assert value
    return value.strip()


def client(group, port):
    assert os.environ["ALL_PROXY"] == f"socks5h://{udp.LOCAL}:{port}"
    sid = os.getsid(0)
    assert sid != os.getpid() and os.getsid(sid) == sid
    with ExitStack() as stack:
        channels = []
        for _ in range(2):
            data = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            data.bind((udp.LOCAL, 0))
            data.settimeout(10)
            control = stack.enter_context(socket.create_connection((udp.LOCAL, port), timeout=12))
            channels.append((data, udp.association(control, data.getsockname()[1])))
        print(sid, os.getpid(), flush=True)
        for index, bodies in enumerate(PACKETS[group]):
            assert line(sys.stdin) == ROWS[index][0]
            frames = [udp.request(9128, body) for body in bodies]
            for (data, relay), frame in zip(channels, frames):
                assert data.sendto(frame, relay) == len(frame)
            if group == "alpha" and index == 2:
                assert not select.select([s for s, _ in channels], [], [], 0.5)[0]
            else:
                for (data, _), frame in zip(channels, frames):
                    assert data.recv(65535) == frame
            print("done", flush=True)
        assert line(sys.stdin) == "exit"
        assert os.getsid(0) == sid and os.getsid(sid) == sid
        assert not select.select([s for s, _ in channels], [], [], 0)[0]


class Capture:
    """udp.Gateway calls append immediately before sending each echo."""
    def __init__(self, barrier):
        self.barrier = barrier
        self.bodies = []

    def append(self, item):
        protocol, body = item
        assert protocol == "udp"
        self.bodies.append(body)
        if body[1:2] == b"b":
            # Neither client can finish the burst before all four requests arrive.
            self.barrier.wait(timeout=8)


class GatewayServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    failed = False

    def handle_error(self, request, client_address):
        self.failed = True


def observe(report, servers, index):
    phase, alpha, beta, total, first, second = ROWS[index]
    state = proxy.control("group-limits")
    limits = state["group_limits"]
    assert {g: rule["quota"] for g, rule in limits.items()} == QUOTAS
    row = dict(stage=phase, used_B={g: limits[g]["used"] for g in QUOTAS},
               global_B=state["limit"]["used"], gateway_B={}, packets={})
    report["rows"].append(row)
    for group, server in servers.items():
        bodies = list(server.received.bodies)
        row["gateway_B"][group] = sum(map(len, bodies))
        row["packets"][group] = len(bodies)
        count = min(index + 1, 2 if group == "alpha" else 3)
        expected = [body for pair in PACKETS[group][:count] for body in pair]
        assert not server.failed and sorted(bodies) == sorted(expected)
    assert row["gateway_B"] == {"alpha": first, "beta": second}
    assert row["used_B"] == {"alpha": alpha, "beta": beta}
    assert row["global_B"] == total == alpha + beta


def broadcast(workers, message):
    for worker in workers:
        worker.stdin.write(message + "\n")
        worker.stdin.flush()


def sessions(port, servers, report):
    with ExitStack() as stack:
        workers = [stack.enter_context(subprocess.Popen(
            [proxy.CTL, "run", group, "--", sys.executable, "-B", str(Path(__file__).resolve()),
             "client", group, str(port)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True)) for group in QUOTAS]
        identities = [tuple(map(int, line(p.stdout).split())) for p in workers]
        sids = {sid for sid, pid in identities}
        assert len(sids) == 2 and os.getsid(0) not in sids
        for sid, pid in identities:
            assert os.getsid(pid) == sid and os.path.samefile("/proc/self/exe", f"/proc/{pid}/exe")
        for index in range(3):
            report["stage"] = ROWS[index][0]
            broadcast(workers, report["stage"])
            for worker in workers:
                assert line(worker.stdout) == "done"
            observe(report, servers, index)
        applications = proxy.control("status")["applications"]
        app, = applications
        assert app
        usage = applications[app]
        report.update(tx_B=usage["tx"], rx_B=usage["rx"], rejected=usage["rejected"])
        assert usage["tx"] == usage["rx"] == 48 and usage["rejected"] == 2
        broadcast(workers, "exit")
        for worker in workers:
            assert worker.wait(timeout=30) == 0


def run(folder, servers, report):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    for key in ("ALL_PROXY", "HTTPS_PROXY", "FLOW_GROUP", "FLOW_LAUNCH_GROUP"):
        os.environ.pop(key, None)
    daemon = proxy.startup(folder)
    try:
        report["stage"] = "configure"
        profiles = "\n".join(f"socks5://{udp.LOCAL}:{s.server_address[1]}#{group}"
                             for group, s in servers.items())
        state = proxy.control("import", text=profiles)
        report.update(version=state["package_version"], ipc=state["ipc"])
        ids = {p["name"]: p["id"] for p in state["profiles"]}
        assert set(ids) == set(QUOTAS) and len(set(ids.values())) == 2
        rules = [dict(launch_group=g, action="proxy", network="udp", server=ids[g],
                      cidr="198.51.100.91/32", ports="9128") for g in QUOTAS]
        proxy.control("apply", state["revision"], text=json.dumps(dict(rules=rules, fallback="block")))
        assert proxy.control("limit", 0, 256)["limit"]["used"] == 0
        for group, quota in QUOTAS.items():
            assert proxy.control("group-limit", group, 0, quota)["group_limits"][group]["used"] == 0
        report["stage"] = "sessions"
        with perf.flow() as port:
            sessions(port, servers, report)
    finally:
        proxy.shutdown(daemon)
    report["stage"] = "restart"
    daemon = proxy.startup(folder)
    try:
        observe(report, servers, 3)
    finally:
        proxy.shutdown(daemon)


def main():
    report = dict(ok=False, stage="environment", rows=[], version=None, ipc=None,
                  generator_arch=os.uname().machine, quotas_B=QUOTAS,
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    try:
        isolated()
        if len(sys.argv) > 1:
            assert len(sys.argv) == 4 and sys.argv[1] == "client" and sys.argv[2] in QUOTAS
            client(sys.argv[2], int(sys.argv[3]))
            return 0
        report["stage"] = "startup"
        with ExitStack() as stack:
            home = stack.enter_context(tempfile.TemporaryDirectory())
            barrier = threading.Barrier(4)
            servers = {}
            for group in QUOTAS:
                server = stack.enter_context(GatewayServer((udp.LOCAL, 0), udp.Gateway))
                servers[group] = server
                server.received = Capture(barrier)
                threading.Thread(target=server.serve_forever, daemon=True).start()
                stack.callback(server.shutdown)
            run(Path(home), servers, report)
        report.update(ok=True, stage="done")
    except Exception as error:
        if len(sys.argv) > 1:
            return 1
        frame = error.__traceback__
        while frame.tb_next:
            frame = frame.tb_next
        report.update(error=type(error).__name__, failed_at=frame.tb_lineno)
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
