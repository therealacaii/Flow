#!/usr/bin/env python3
"""Paired one-way bulk transfers to a synthetic SOCKS5 receiver.

Separate from perf.py: the echo experiment serializes every 16 KiB
round-trip. This test pipelines writes and checks the receiver's byte count.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import socket
import socketserver
import sys
import tempfile
import threading
import time

import perf
import proxy


BLOCK = b"q" * (64 * 1024)
MIB = 1024 * 1024


class Receiver(socketserver.ThreadingTCPServer):
    """Keep the original listen backlog. No connection retry or extra readiness check."""
    daemon_threads = True

    def __init__(self):
        self.lock = threading.Lock()
        self.counts = dict(accepted=0, handshake_ok=0, handler_errors=0)
        super().__init__(("127.0.0.1", 0), Stream)

    def count(self, key):
        with self.lock:
            self.counts[key] += 1

    def snapshot(self):
        with self.lock:
            return self.counts.copy()

    def handle_error(self, request, client_address):
        self.count("handler_errors")


def send(sock, size, rate):
    start = time.monotonic()
    sent = 0
    while sent < size:
        part = BLOCK[:min(size - sent, len(BLOCK))]
        sock.sendall(part)
        sent += len(part)
        if rate:
            delay = start + sent / rate - time.monotonic()
            if delay > 0:
                time.sleep(delay)


def receive(sock, size):
    remaining = size
    while remaining:
        data = sock.recv(min(remaining, len(BLOCK)))
        if not data or data != BLOCK[:len(data)]:
            raise RuntimeError("payload mismatch")
        remaining -= len(data)


class Stream(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.count("accepted")
        s = self.request
        s.settimeout(45)
        try:
            version, n = proxy.exact(s, 2)
            assert version == 5 and 0 in proxy.exact(s, n)
            s.sendall(b"\5\0")
            assert proxy.exact(s, 4) == b"\5\1\0\3"
            assert proxy.exact(s, proxy.exact(s, 1)[0]) == b"echo.example"
            assert proxy.exact(s, 2) == b"\1\xbb"
            s.sendall(b"\5\0\0\1\x7f\0\0\1\0\0")
            self.server.count("handshake_ok")
            while True:
                header = proxy.exact(s, 17)
                size = int.from_bytes(header[1:9], "big")
                rate = int.from_bytes(header[9:], "big")
                assert 0 < size <= 512 * MIB
                if header[0] == ord("D"):
                    send(s, size, rate)
                    assert proxy.exact(s, 1) == b"d"
                else:
                    assert header[0] == ord("U")
                    receive(s, size)
                s.sendall(b"k")
        except EOFError:
            pass


def observed():
    rows = proxy.control("status")["applications"]
    assert len(rows) == 1 and "" not in rows
    data, = rows.values()
    return data["rx"], data["tx"]


def check_receiver(receiver, cases):
    # Each unidirectional case opens a fresh set of sockets, reused across
    # timed repetitions. A complete run needs a handshake for every socket.
    expected = sum(case["connections"] for case in cases)
    if not expected or receiver != dict(accepted=expected, handshake_ok=expected, handler_errors=0):
        raise ValueError("incomplete receiver handshakes")


def run_case(port, pids, n, job, size, rate, monitoring, repeat, progress, fixture):
    clients = []
    start = threading.Barrier(n + 1, timeout=30)
    each = size // n
    quantity = each * n
    header = job.encode() + each.to_bytes(8, "big") + (rate // n).to_bytes(8, "big")

    def transfer(s):
        start.wait()
        s.sendall(header)
        if job == "D":
            receive(s, each)
            s.sendall(b"d")
        else:
            send(s, each, rate // n)
        assert proxy.exact(s, 1) == b"k"

    with ExitStack() as stack:
        for index in range(n):
            progress.update(phase="connect", connection_index=index + 1, before=fixture.snapshot())
            then = time.monotonic_ns()
            try:
                sock = stack.enter_context(proxy.connect(port))
            except Exception as error:
                progress.update(connect_ns=time.monotonic_ns() - then, after=fixture.snapshot())
                reply = error.args[0] if isinstance(error, AssertionError) and len(error.args) == 1 else None
                if isinstance(reply, bytes) and len(reply) == 10 and reply[0] == 5:
                    progress["socks_rep"] = reply[1]
                raise
            sock.settimeout(45)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            clients.append(sock)
        # A completed exchange per connection before starting any timer.
        progress.pop("before")
        for index, s in enumerate(clients):
            progress.update(phase="warmup", connection_index=index + 1)
            s.sendall(b"U" + len(BLOCK).to_bytes(8, "big") + bytes(8) + BLOCK)
            assert proxy.exact(s, 1) == b"k"
        progress.pop("connection_index")
        progress.update(phase="measure")
        pool = stack.enter_context(ThreadPoolExecutor(n))
        if monitoring:
            rx0, tx0 = observed()
        samples = []
        for trial in range(repeat):
            progress.update(trial=trial + 1)
            futures = [pool.submit(transfer, s) for s in clients]
            usage = [perf.cpu(pid) for pid in pids]
            begin = time.monotonic()
            start.wait()
            for f in futures:
                f.result()
            elapsed = time.monotonic() - begin
            cpu = sum(perf.cpu(pid) - prev for pid, prev in zip(pids, usage))
            samples.append({"elapsed_s": elapsed, "Mbit_s": quantity * 8 / 1e6 / elapsed,
                            "proxy_cpu_s_per_GiB": cpu * 1024 * MIB / quantity})
        if monitoring:
            progress.update(phase="accounting")
            expected_rx = repeat * (n + (quantity if job == "D" else 0))
            expected_tx = repeat * (17 * n + (n if job == "D" else quantity))
            rx1, tx1 = observed()
            assert (rx1 - rx0, tx1 - tx0) == (expected_rx, expected_tx), (
                "proxy accounting differs", rx1 - rx0, tx1 - tx0, expected_rx, expected_tx)
    return {"connections": n, "direction": "rx" if job == "D" else "tx",
            "target_Mbit_s": rate * 8 / 1e6 if rate else None, "payload_B": quantity,
            "samples": samples, "checked_app_totals": monitoring}


def run(folder, fixture, smoke, repeats, bulk_only, data):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    daemon = proxy.startup(folder)
    upstream = fixture.server_address[1]
    data.update(arch=os.uname().machine, smoke=smoke, repeats=repeats, python=list(sys.version_info[:3]),
                listen_backlog=fixture.request_queue_size, stage="import",
                scope="SOCKS5 IPv4 loopback; no physical interface, WAN or tunnel",
                cpu_scope="proxy processes only, excluding fixture and client",
                cpu_ticks_s=os.sysconf("SC_CLK_TCK"))
    try:
        state = proxy.control("import", text=f"socks5://127.0.0.1:{upstream}#Fixture")
        data.update(flow_version=state["version"], package_version=state.get("package_version"), ipc=state["ipc"])
        for i, count in enumerate([1, 8, 64]):
            for j, rate in enumerate([0] if bulk_only else [0, 12_500_000, 125_000_000]):
                size = (128 * MIB if not rate else 2 * rate) if not smoke else MIB
                modes = ["sing-box", "flow", "flow-monitor"]
                shift = (i + j) % len(modes)
                for mode in modes[shift:] + modes[:shift]:
                    measured = mode == "flow-monitor"
                    data.update(stage="start-proxy", progress=dict(mode=mode, connections=count))
                    with ExitStack() as stack:
                        if mode == "sing-box":
                            port, engine = stack.enter_context(perf.standalone(upstream))
                            pids = [engine]
                        else:
                            proxy.control("monitor", "on" if measured else "off")
                            port = stack.enter_context(perf.flow())
                            pids = [daemon.pid, perf.child(daemon.pid)]
                        for direction in ("D", "U"):
                            progress = dict(mode=mode, case_index=len(data["cases"]) + 1, connections=count,
                                            direction="rx" if direction == "D" else "tx",
                                            target_Mbit_s=rate * 8 / 1e6 if rate else None)
                            data.update(stage="transfer", progress=progress)
                            case = run_case(port, pids, count, direction, size, rate, measured, repeats,
                                            progress, fixture)
                            data["cases"].append({"mode": mode, **case})
                        data.update(stage="stop-proxy")
        data.update(stage="shutdown")
    finally:
        proxy.shutdown(daemon)


if __name__ == "__main__":
    assert __debug__ and os.geteuid() and Path("/.dockerenv").is_file()
    assert os.listdir("/sys/class/net") == ["lo"]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--bulk-only", action="store_true", help="skip the paced 100 and 1000 Mbit/s cases")
    parser.add_argument("--repeats", type=int, default=3, choices=(1, 3, 5))
    args = parser.parse_args()
    result = dict(ok=False, stage="startup", cases=[])
    try:
        with tempfile.TemporaryDirectory() as home, Receiver() as test:
            thread = threading.Thread(target=test.serve_forever, daemon=True)
            thread.start()
            try:
                run(Path(home), test, args.smoke, args.repeats, args.bulk_only, result)
            finally:
                test.shutdown()
                thread.join()
                result.update(receiver=test.snapshot())
            result.update(stage="receiver")
            check_receiver(result["receiver"], result["cases"])
        result.pop("progress")
        result.update(ok=True, stage="done")
    except Exception as error:
        # Limit the error record to phase, counters and type, without raw
        # socket replies, command arguments, addresses or exception messages.
        result.update(error=type(error).__name__, completed_cases=len(result["cases"]))
    print(json.dumps(result, allow_nan=False))
    raise SystemExit(int(not result["ok"]))
