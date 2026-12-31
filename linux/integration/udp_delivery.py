#!/usr/bin/env python3
"""Separate loopback diagnostic: which UDP replies reached the gateway and which controls closed?"""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import tempfile
import threading
import time

import perf
import proxy
import udp
from udp_perf import HEADER, LOCAL, MODES, packet
from udp_tail import COUNT, measure


PPS, SECONDS, GRACE, REPEATS = 512, 4, 15, 6
TOTAL = PPS * SECONDS
PROBE = 0x7FFFFFFF


class Observation:
    """Track only test sequence numbers. No addresses, paths, PIDs or packet bodies."""
    def __init__(self):
        self.lock = threading.Lock()
        self.incoming = set()
        self.outgoing = set()
        self.duplicates = 0
        self.errors = 0

    def snapshot(self):
        with self.lock:
            return dict(not_at_gateway=sorted(set(range(TOTAL)) - self.incoming),
                        gateway_send_failed=sorted(self.incoming - self.outgoing),
                        duplicate_requests=self.duplicates, gateway_errors=self.errors)


class Receiver(socketserver.BaseRequestHandler):
    def handle(self):
        control = self.request
        view = self.server.view
        control.settimeout(8)
        try:
            version, n = proxy.exact(control, 2)
            assert version == 5 and 0 in proxy.exact(control, n)
            control.sendall(b"\5\0")
            req = proxy.exact(control, 4)
            assert req[:3] == b"\5\3\0" and req[3] in (1, 4)
            proxy.exact(control, 6 if req[3] == 1 else 18)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as gateway:
                gateway.bind((LOCAL, 0))
                control.sendall(b"\5\0\0\1" + udp.LOOPBACK + gateway.getsockname()[1].to_bytes(2, "big"))
                while True:
                    ready, _, _ = select.select([control, gateway], [], [], 90)
                    if not ready or control in ready:
                        return
                    frame, peer = gateway.recvfrom(65535)
                    seq = int.from_bytes(frame[len(HEADER):len(HEADER) + 4], "big")
                    assert peer[0] == LOCAL and frame == packet(seq)
                    if seq < TOTAL:
                        with view.lock:
                            view.duplicates += int(seq in view.incoming)
                            view.incoming.add(seq)
                            assert gateway.sendto(frame, peer) == len(frame)
                            view.outgoing.add(seq)
                    else:
                        assert gateway.sendto(frame, peer) == len(frame)
        except (EOFError, OSError, AssertionError):
            with view.lock:
                view.errors += 1


def closed(controls):
    stopped = []
    for i, control in enumerate(controls):
        try:
            payload = control.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            continue
        except ConnectionResetError:
            stopped.append(i)
        else:
            assert not payload
            stopped.append(i)
    return stopped


def counters():
    rows = [s.split() for s in Path("/proc/net/snmp").read_text().splitlines() if s.startswith("Udp:")]
    names, values = rows
    fields = dict(zip(names[1:], map(int, values[1:])))
    return {k:fields[k] for k in ("NoPorts", "InErrors", "RcvbufErrors", "SndbufErrors")}


def follow_up(clients, stopped):
    """A distinct payload after the observation window. Never resend a timed datagram."""
    sockets = list(clients)
    outstanding = set(range(COUNT)) - set(stopped)
    for i in sorted(outstanding):
        sock = sockets[i]
        frame = packet(PROBE - i)
        assert sock.sendto(frame, clients[sock]) == len(frame)
    original = []
    until = time.monotonic() + 4
    while outstanding:
        ready, _, _ = select.select(sockets, [], [], max(0, until - time.monotonic()))
        if not ready or time.monotonic() > until:
            break
        for sock in ready:
            frame, sender = sock.recvfrom(65535)
            seq = int.from_bytes(frame[len(HEADER):len(HEADER) + 4], "big")
            assert sender == clients[sock] and frame == packet(seq)
            i = sockets.index(sock)
            if seq < TOTAL:
                assert seq % COUNT == i
                original.append(seq)
            else:
                assert seq == PROBE - i and i in outstanding
                outstanding.remove(i)
    return dict(probe_unanswered=sorted(outstanding), original_during_probe=sorted(original))


def sample(daemon, server, mode):
    monitor = mode == "flow-monitor"
    assert proxy.control("monitor", "on" if monitor else "off")["monitor"] == monitor
    server.view = view = Observation()
    with ExitStack() as stack:
        if mode == "sing-box":
            port, engine = stack.enter_context(perf.standalone(server.server_address[1]))
            processes = {"sing_box":engine}
        else:
            port = stack.enter_context(perf.flow())
            processes = {"flowd":daemon.pid, "sing_box":perf.child(daemon.pid)}
        clients = {}
        controls = []
        for _ in range(COUNT):
            control = stack.enter_context(socket.create_connection((LOCAL, port), timeout=12))
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((LOCAL, 0))
            clients[sock] = udp.association(control, sock.getsockname()[1])
            control.setblocking(False)
            controls.append(control)
        for i, (sock, addr) in enumerate(clients.items()):
            udp.round_trip(sock, addr, packet(0xFFFFFFFF - i))
            sock.setblocking(False)
        assert not closed(controls)
        start = counters()
        row = measure(clients, processes, PPS, SECONDS, GRACE)
        after = counters()
        row["udp_counters"] = {k:after[k] - start[k] for k in start}
        row["closed"] = closed(controls)
        row.update(follow_up(clients, row["closed"]))
        row["closed_after_probe"] = closed(controls)
        row.update(view.snapshot())
        if mode != "sing-box":
            assert perf.child(daemon.pid) == processes["sing_box"]
        missing = {i for i,t in enumerate(row["rtt_ns"]) if t is None}
        assert set(row["not_at_gateway"]) | set(row["gateway_send_failed"]) <= missing
        return row


def run(folder, server, report):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    daemon = proxy.startup(folder)
    try:
        state = proxy.until("offline")
        assert not state["profiles"]
        report.update(ipc=state["ipc"], version=state["package_version"])
        proxy.control("import", text=f"socks5://{LOCAL}:{server.server_address[1]}#Delivery")
        for n in range(REPEATS):
            shift = (2 + n) % len(MODES)
            for mode in MODES[shift:] + MODES[:shift]:
                report["stage"] = f"{mode}_{n+1}"
                row = sample(daemon, server, mode)
                report["rows"].append(dict(mode=mode, repeat=n+1, **row))
    finally:
        proxy.shutdown(daemon)


def main():
    if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()):
        raise SystemExit("use the dedicated unprivileged user in an offline test container")
    report = dict(ok=False, quick=False, stage="start", schema=1, rows=[], generator_arch=os.uname().machine,
                  pps=PPS, seconds=SECONDS, grace=GRACE, repeats=REPEATS, connections=COUNT, payload_B=1200,
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    try:
        with tempfile.TemporaryDirectory() as home, socketserver.ThreadingTCPServer((LOCAL,0), Receiver) as server:
            server.daemon_threads = True
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                run(Path(home), server, report)
            finally:
                server.shutdown()
                worker.join()
        report.update(ok=True, stage="done")
    except Exception as error:
        report.update(error=type(error).__name__)
    print(json.dumps(report, allow_nan=False, separators=(",",":")))
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
