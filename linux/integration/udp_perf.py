#!/usr/bin/env python3
"""Paced SOCKS5 UDP echoes in the isolated Flow lab container."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import tempfile
import threading
import time

import perf
import proxy
import udp


LOCAL = udp.LOCAL
NS = 1_000_000_000
PAYLOAD = 1200
HEADER = udp.request(9124, b"")
MODES = ("sing-box", "flow", "flow-monitor")


def packet(sequence):
    return HEADER + sequence.to_bytes(4, "big") + b"u" * (PAYLOAD - 4)


class Echo(socketserver.BaseRequestHandler):
    """Like udp.Gateway, but no packet log or 20-frame cutoff."""
    def handle(self):
        control = self.request
        control.settimeout(8)
        try:
            version, n = proxy.exact(control, 2)
            assert version == 5 and 0 in proxy.exact(control, n)
            control.sendall(b"\5\0")
            req = proxy.exact(control, 4)
            assert req[:3] == b"\5\3\0" and req[3] in (1, 4)
            proxy.exact(control, 6 if req[3] == 1 else 18)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
                relay.bind((LOCAL, 0))
                port = relay.getsockname()[1]
                control.sendall(b"\5\0\0\1" + udp.LOOPBACK + port.to_bytes(2, "big"))
                while True:
                    ready, _, _ = select.select([control, relay], [], [], 90)
                    if not ready or control in ready:
                        return
                    frame, peer = relay.recvfrom(65535)
                    if peer[0] != LOCAL or not frame.startswith(HEADER) or len(frame) != len(HEADER) + PAYLOAD:
                        return
                    relay.sendto(frame, peer)
        except (EOFError, OSError):
            pass


def pss(pid):
    lines = Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines()
    return next(int(line.split()[1]) for line in lines if line.startswith("Pss:"))


def schedule_tail(lags, pps, seconds):
    """Keep generator deadline misses distinct from missing UDP replies."""
    end = seconds * NS
    offsets = [i * NS // pps + value for i, value in enumerate(lags)]
    return dict(after_window=sum(t >= end for t in offsets),
                last_send_ns=offsets[-1], send_overrun_ns=max(0, offsets[-1] - end))


def measure(clients, processes, pps, seconds, progress):
    total = pps * seconds
    sockets = list(clients)
    sent = []
    lag = []
    rtt = [None] * total
    duplicates = received = 0
    before = {name: perf.cpu(pid) for name, pid in processes.items()}
    start = time.monotonic_ns()
    end = start + seconds * NS
    deadline = end + NS
    while True:
        now = time.monotonic_ns()
        if now >= deadline or (now >= end and received == total):
            break
        # Absolute schedule, independent of responses. Poll between bursts to
        # avoid starving reads when the generator falls behind under emulation.
        for _ in range(8):
            i = len(sent)
            due = start + i * NS // pps
            if i == total or time.monotonic_ns() < due:
                break
            sock = sockets[i % len(sockets)]
            frame = packet(i)
            stamp = time.monotonic_ns()
            # A scheduler delay near the last tick must remain observable.
            # Finish the fixed packet count, charge any overrun to elapsed
            # time and keep the original four-second deadline as a criterion.
            if stamp >= end + NS:
                progress.update(sent=len(sent), received=received, late_ns=stamp - due,
                                overrun_ns=stamp - end, scheduled=total)
                raise TimeoutError("generator exhausted the catch-up interval")
            assert sock.sendto(frame, clients[sock]) == len(frame)
            sent.append(stamp)
            lag.append(stamp - due)
            if stamp >= end:
                deadline = stamp + NS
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
            assert sockets[i % len(sockets)] is sock and frame == packet(i)
            if rtt[i] is None:
                rtt[i] = stamp - sent[i]
                received += 1
            else:
                duplicates += 1
    elapsed = (time.monotonic_ns() - start) / NS
    assert len(sent) == total
    cpu = {name: perf.cpu(pid) - before[name] for name, pid in processes.items()}
    memory = {name: pss(pid) for name, pid in processes.items()}
    rx = received * PAYLOAD
    valid = [t for t in rtt if t is not None]
    per_socket = [sum(t is not None for t in rtt[i::len(sockets)]) for i in range(len(sockets))]
    return dict(elapsed_s=elapsed, sent=total, received=received, duplicates=duplicates,
                received_per_association=per_socket,
                lost=total - received, loss_pct=100 * (total - received) / total,
                tx_B=total * PAYLOAD, rx_B=rx, Mbit_s=rx * 8 / 1e6 / elapsed,
                rtt_ns=rtt, rtt_1200_B=perf.percentiles(valid) if valid else {"samples": 0},
                send_lag=perf.percentiles(lag), send_lag_ns=lag, max_send_lag_us=max(lag) / 1000,
                **schedule_tail(lag, pps, seconds),
                proxy_cpu_s=cpu, cpu_pct_one_core=100 * sum(cpu.values()) / elapsed,
                proxy_cpu_s_per_GiB_rx=sum(cpu.values()) * (1 << 30) / rx if rx else None,
                proxy_end_pss_KiB=memory, end_pss_KiB=sum(memory.values()))


def sample(daemon, upstream, mode, count, pps, seconds, progress):
    with ExitStack() as stack:
        # Keep the persistent daemon offline and monitoring disabled during
        # standalone runs, even immediately after a monitored Flow run.
        progress.update(phase="configure")
        monitor = mode == "flow-monitor"
        assert proxy.control("monitor", "on" if monitor else "off")["monitor"] == monitor
        if mode == "sing-box":
            port, engine = stack.enter_context(perf.standalone(upstream))
            processes = {"sing_box": engine}
        else:
            port = stack.enter_context(perf.flow())
            processes = {"flowd": daemon.pid, "sing_box": perf.child(daemon.pid)}
        clients = {}
        for i in range(count):
            progress.update(phase="associate", association=i + 1)
            control = stack.enter_context(socket.create_connection((LOCAL, port), timeout=12))
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((LOCAL, 0))
            clients[sock] = udp.association(control, sock.getsockname()[1])
        for i, (sock, addr) in enumerate(clients.items()):
            progress.update(phase="warmup", association=i + 1)
            udp.round_trip(sock, addr, packet(0xffffffff - i))
            sock.setblocking(False)
        progress.update(phase="measure")
        result = measure(clients, processes, pps, seconds, progress)
        progress.update(phase="finish")
        if mode != "sing-box":
            assert perf.child(daemon.pid) == processes["sing_box"]
        return result


def run(folder, upstream, report):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    daemon = proxy.startup(folder)
    try:
        state = proxy.until("offline")
        assert not state["profiles"]
        report["flow_version"] = state["version"]
        report["package_version"] = state.get("package_version")
        report["ipc"] = state["ipc"]
        proxy.control("import", text=f"socks5://{LOCAL}:{upstream}#Fixture")
        for index, count in enumerate((1, 8, 64)):
            cases = {}
            for mode in MODES:
                cases[mode] = dict(mode=mode, connections=count, associations=count, samples=[])
                report["cases"].append(cases[mode])
            for repeat in range(report["repeats"]):
                shift = (index + repeat) % len(MODES)
                for order, mode in enumerate(MODES[shift:] + MODES[:shift]):
                    report["stage"] = f"{mode}_{count}_{repeat + 1}"
                    report["progress"] = {}
                    row = sample(daemon, upstream, mode, count, report["target_pps"], report["seconds"],
                                 report["progress"])
                    cases[mode]["samples"].append(dict(repeat=repeat + 1, order=order + 1, **row))
                    del report["progress"]
    finally:
        proxy.shutdown(daemon)


def timeout(*_):
    raise TimeoutError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--repeats", type=int, choices=(1, 3, 5), default=3)
    parser.add_argument("--pps", type=int, choices=(64, 128, 256, 512, 1024, 2048))
    parser.add_argument("--seconds", type=int, choices=(1, 2, 4, 8))
    args = parser.parse_args()
    report = dict(ok=False, stage="isolation", cases=[], smoke=args.smoke, repeats=args.repeats,
                  target_pps=args.pps or (64 if args.smoke else 512),
                  seconds=args.seconds or (2 if args.smoke else 4), payload_B=PAYLOAD,
                  scope="IPv4 loopback SOCKS5 UDP echo; synthetic destination; no WAN or tunnel",
                  paths={"sing-box": "standalone SOCKS inbound -> SOCKS5 UDP fixture",
                         "flow": "flowd monitoring off, ownership/routing -> authenticated UoT v2 -> same sing-box -> fixture",
                         "flow-monitor": "same Flow path with monitoring enabled"},
                   schedule="aggregate open-loop round robin; absolute deadlines; send_lag vs schedule; no retransmit",
                  setup="fresh engine per sample, persistent flowd; one warm echo per association excluded",
                   timing="monotonic; nominal send window; record late sends, bounded catch-up 1 s; drain until complete or 1 s after the later of nominal end and last send; Mbit_s = unique RX payload / elapsed",
                  percentiles="nearest rank; RTT from actual send to read; rtt_ns in send order, null = lost by cutoff",
                  cpu_scope="user+system during timing; end PSS before close; excludes generator, fixture and offline daemon")
    try:
        if (not __debug__ or not os.geteuid() or not Path("/.dockerenv").is_file()
                or os.listdir("/sys/class/net") != ["lo"]):
            raise PermissionError
        signal.signal(signal.SIGALRM, timeout)
        signal.alarm(1200)
        report.update(stage="startup", arch=os.uname().machine, cpu_ticks_s=os.sysconf("SC_CLK_TCK"))
        with tempfile.TemporaryDirectory() as home, \
                socketserver.ThreadingTCPServer((LOCAL, 0), Echo) as server:
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                run(Path(home), server.server_address[1], report)
            finally:
                server.shutdown()
                thread.join()
        report.update(ok=True, stage="done",
                      on_schedule=all(not r["after_window"] for c in report["cases"] for r in c["samples"]),
                      lossless=all(row["lost"] == 0 and row["duplicates"] == 0
                                   for case in report["cases"] for row in case["samples"]))
    except Exception as error:
        report["error"] = type(error).__name__
        if error.__traceback__ is not None:
            frame = error.__traceback__
            while frame.tb_next:
                frame = frame.tb_next
            report["failed_at"] = {"function": frame.tb_frame.f_code.co_name, "line": frame.tb_lineno}
    finally:
        signal.alarm(0)
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
