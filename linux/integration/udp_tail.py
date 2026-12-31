#!/usr/bin/env python3
"""Repeat a 64-association UDP load with a second, longer observation window."""
import argparse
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
from udp_perf import Echo, HEADER, LOCAL, MODES, NS, packet, schedule_tail

COUNT = 64


def classify(lags, responses, pps, seconds, grace):
    sent = [i * NS // pps + lag for i, lag in enumerate(lags)]
    end = max(seconds * NS, sent[-1])
    assert len(sent) == len(responses) == pps * seconds
    assert sent == sorted(sent) and min(lags) >= 0
    received = [s + r for s, r in zip(sent, responses) if r is not None]
    assert all(r >= 0 for r in responses if r is not None)
    assert all(t <= end + grace * NS for t in received)
    first = sum(t <= end + NS for t in received)
    later = len(received) - first
    return dict(by_1s=first, later=later, unanswered=len(sent) - len(received),
                last_reply_ns=max(received, default=None), **schedule_tail(lags, pps, seconds))


def measure(clients, processes, pps, seconds, grace):
    sockets = list(clients)
    total = pps * seconds
    lags, sent = [], []
    responses = [None] * total
    duplicates = received = 0
    before = {name: perf.cpu(pid) for name, pid in processes.items()}
    start = time.monotonic_ns()
    end = start + seconds * NS
    deadline = end + grace * NS
    while True:
        now = time.monotonic_ns()
        if now >= deadline or (now >= end and received == total):
            break
        for _ in range(8):
            i = len(sent)
            due = start + i * NS // pps
            if i == total or time.monotonic_ns() < due:
                break
            sock = sockets[i % COUNT]
            frame = packet(i)
            stamp = time.monotonic_ns()
            if stamp >= end + NS:
                raise TimeoutError("generator exhausted the catch-up interval")
            assert sock.sendto(frame, clients[sock]) == len(frame)
            sent.append(stamp)
            lags.append(stamp - due)
            deadline = max(end, stamp) + grace * NS
        wake = start + len(sent) * NS // pps if len(sent) < total else deadline
        if received == total:
            wake = end
        ready, _, _ = select.select(sockets, [], [], max(0, wake - time.monotonic_ns()) / NS)
        for sock in ready:
            frame, sender = sock.recvfrom(65535)
            stamp = time.monotonic_ns()
            if stamp > deadline:
                break
            i = int.from_bytes(frame[len(HEADER):len(HEADER) + 4], "big")
            assert sender == clients[sock] and i < len(sent)
            assert sockets[i % COUNT] is sock and frame == packet(i)
            if responses[i] is None:
                responses[i] = stamp - sent[i]
                received += 1
            else:
                duplicates += 1
    elapsed = (time.monotonic_ns() - start) / NS
    assert len(sent) == total
    cpu = {name: perf.cpu(pid) - before[name] for name, pid in processes.items()}
    return dict(sent=total, duplicates=duplicates, elapsed_s=elapsed, proxy_cpu_s=cpu, send_lag_ns=lags,
                rtt_ns=responses, **classify(lags, responses, pps, seconds, grace))


def sample(daemon, upstream, mode, pps, seconds, grace):
    monitor = mode == "flow-monitor"
    assert proxy.control("monitor", "on" if monitor else "off")["monitor"] == monitor
    with ExitStack() as stack:
        if mode == "sing-box":
            port, engine = stack.enter_context(perf.standalone(upstream))
            processes = {"sing_box": engine}
        else:
            port = stack.enter_context(perf.flow())
            processes = {"flowd": daemon.pid, "sing_box": perf.child(daemon.pid)}
        clients = {}
        for _ in range(COUNT):
            control = stack.enter_context(socket.create_connection((LOCAL, port), timeout=12))
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((LOCAL, 0))
            clients[sock] = udp.association(control, sock.getsockname()[1])
        for i, (sock, addr) in enumerate(clients.items()):
            udp.round_trip(sock, addr, packet(0xffffffff - i))
            sock.setblocking(False)
        row = measure(clients, processes, pps, seconds, grace)
        if mode != "sing-box":
            assert perf.child(daemon.pid) == processes["sing_box"]
        return row


def run(folder, upstream, report):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    daemon = proxy.startup(folder)
    try:
        status = proxy.until("offline")
        assert not status["profiles"]
        report.update(ipc=status["ipc"], version=status["package_version"])
        proxy.control("import", text=f"socks5://{LOCAL}:{upstream}#Fixture")
        for index, pps in enumerate(report["rates"]):
            for repeat in range(report["repeats"]):
                shift = (index + repeat) % len(MODES)
                for mode in MODES[shift:] + MODES[:shift]:
                    report["stage"] = f"{mode}_{pps}_{repeat + 1}"
                    result = sample(daemon, upstream, mode, pps, report["seconds"], report["grace"])
                    report["rows"].append(dict(mode=mode, pps=pps, repeat=repeat+1, **result))
    finally:
        proxy.shutdown(daemon)


def main(args):
    if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()):
        raise SystemExit("use the private offline test image")
    report = dict(quick=args.quick, schema=1, stage="start", ok=False, generator_arch=os.uname().machine,
                  seconds=1 if args.quick else 4, rates=[128] if args.quick else [128, 256, 512], grace=15,
                  repeats=1 if args.quick else 3, rows=[], connections=COUNT, payload_B=1200,
                  scope="IPv4 loopback; candidate only; an independent repeat, not a continuation of an earlier trial.",
                  method="No retransmissions. Round-robin at an aggregate packet rate over 64 associations. "
                         "Receive deadline: later of nominal end and final send, plus 1 s or 15 s. "
                         "RTT and send delay in ns, null RTT = no reply by the later deadline.")
    try:
        with tempfile.TemporaryDirectory() as home, socketserver.ThreadingTCPServer((LOCAL, 0), Echo) as server:
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                run(Path(home), server.server_address[1], report)
            finally:
                server.shutdown()
                thread.join()
        report.update(stage="done", ok=True)
    except Exception as error:
        report["error"] = type(error).__name__
    report["script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--quick", action="store_true")
    raise SystemExit(main(cli.parse_args()))
