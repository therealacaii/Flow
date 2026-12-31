#!/usr/bin/env python3
"""Loopback proxy benchmark. Run with python3 -B in a networkless lab container."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import json
import math
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

import proxy
import udp


CORE = "/usr/libexec/flow/sing-box"
LOCAL = udp.LOCAL
MIB = 1 << 20
BLOCK = b"x" * 16384
CLOCK = time.monotonic


def free_port():
    with socket.socket() as sock:
        sock.bind((LOCAL, 0))
        return sock.getsockname()[1]


def cpu(pid):
    # Process-wide user + system ticks, excluding waited-for children.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def idle(pid, enabled, seconds):
    assert proxy.control("monitor", "on" if enabled else "off")["monitor"] == enabled
    before = cpu(pid)
    start = CLOCK()
    time.sleep(seconds)
    elapsed = CLOCK() - start
    used = cpu(pid) - before
    lines = Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines()
    pss = next(int(line.split()[1]) for line in lines if line.startswith("Pss:"))
    return dict(monitor=enabled, elapsed_s=elapsed, cpu_pct_one_core=100 * used / elapsed,
                end_pss_KiB=pss)


def child(pid):
    children = set()
    for path in Path(f"/proc/{pid}/task").glob("*/children"):
        try:
            children.update(path.read_text().split())
        except FileNotFoundError:
            pass
    engine, = children
    return int(engine)


@contextmanager
def flow():
    port = free_port()
    proxy.control("connect", "proxy", port)
    try:
        assert proxy.until("proxy")["port"] == port
        yield port
    finally:
        proxy.control("disconnect")
        proxy.until("offline")


@contextmanager
def standalone(upstream):
    port = free_port()
    config = {"log": {"disabled": True},
              "inbounds": [{"type": "socks", "listen": LOCAL, "listen_port": port}],
              "outbounds": [{"type": "socks", "server": LOCAL, "server_port": upstream,
                             "version": "5"}]}
    with subprocess.Popen([CORE, "run", "-c", "stdin"], env={}, cwd="/",
                          stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            proc.stdin.write(json.dumps(config).encode())
            proc.stdin.close()
            deadline = CLOCK() + 10
            while proc.poll() is None and CLOCK() < deadline:
                try:
                    with socket.create_connection((LOCAL, port), timeout=1):
                        break
                except ConnectionRefusedError:
                    time.sleep(0.03)
            else:
                raise RuntimeError("core startup")
            yield port, proc.pid
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def exchange(sock, data):
    sock.sendall(data)
    assert proxy.exact(sock, len(data)) == data


def percentiles(samples):
    values = sorted(samples)
    return {"samples": len(values), "min_us": values[0] / 1000, "max_us": values[-1] / 1000, **{
        f"p{p}_us": values[math.ceil(p * len(values) / 100) - 1] / 1000
        for p in (50, 95, 99)}}


def tcp(port, processes, count, smoke):
    # One synchronized start per phase; no handshakes or warm-up in either timer.
    payload = BLOCK[:1024]
    rounds = 1 if smoke else 4
    size = MIB if smoke else 16 * MIB
    iterations = 10 if smoke else max(32, 1024 // count)
    ready = threading.Barrier(count + 1, timeout=30)
    start_bulk = threading.Barrier(count + 1, timeout=30)

    def worker(sock):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for _ in range(4):
                exchange(sock, payload)
            ready.wait()
            samples = []
            for _ in range(iterations):
                begin = time.monotonic_ns()
                exchange(sock, payload)
                samples.append(time.monotonic_ns() - begin)
            ready.wait()
            for _ in range(rounds):
                start_bulk.wait()
                for _ in range(size // count // len(BLOCK)):
                    exchange(sock, BLOCK)
                ready.wait()
            return samples
        except Exception:
            ready.abort()
            start_bulk.abort()
            raise

    with ExitStack() as stack:
        sockets = [stack.enter_context(proxy.connect(port)) for _ in range(count)]
        pool = stack.enter_context(ThreadPoolExecutor(count))
        jobs = [pool.submit(worker, sock) for sock in sockets]
        ready.wait()  # warm-up complete
        ready.wait()  # last RTT complete
        times = []
        cpu_samples = []
        costs = dict.fromkeys(processes, 0.0)
        for _ in range(rounds):
            before = {name: cpu(pid) for name, pid in processes.items()}
            begin = CLOCK()
            start_bulk.wait()
            ready.wait()
            times.append(CLOCK() - begin)
            sample = {name: cpu(pid) - before[name] for name, pid in processes.items()}
            for name, value in sample.items():
                costs[name] += value
            cpu_samples.append(sample)
        rtt = [value for job in jobs for value in job.result()]
    return dict(connections=count, rtt_1024_B=percentiles(rtt), rtt_ns=rtt,
                echo_B_each_way_per_round=size, proxy_cpu_s_each_round=cpu_samples,
                elapsed_s_per_round=times, rx_MiB_s=size * rounds / MIB / sum(times),
                proxy_cpu_s=costs,
                proxy_cpu_s_per_GiB_rx=sum(costs.values()) * (1 << 30) / (size * rounds))


def datagrams(port, smoke):
    samples = []
    udp.Gateway.seen.clear()
    # The shared gateway serves at most 20 requests per UDP association.
    for _ in range(1 if smoke else 10):
        with socket.create_connection((LOCAL, port), timeout=8) as control, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((LOCAL, 0))
            addr = udp.association(control, sock.getsockname()[1])
            for _ in range(20):
                body = len(samples).to_bytes(4, "big") + BLOCK[:1196]
                packet = udp.request(9124, body)
                begin = time.monotonic_ns()
                udp.round_trip(sock, addr, packet)
                samples.append(time.monotonic_ns() - begin)
                assert udp.Gateway.seen[-1] == body
    assert len(udp.Gateway.seen) == len(samples)
    return {**percentiles(samples), "rtt_ns": samples}


def profile(server, port, processes, smoke, report):
    server.RequestHandlerClass = proxy.Fixture
    result = report[report["path"]] = {"tcp": []}
    for count in ([1] if smoke else [1, 8, 64]):
        report["stage"] = f"tcp_{count}"
        result["tcp"].append(tcp(port, processes, count, smoke))
    report["stage"] = "udp"
    server.RequestHandlerClass = udp.Gateway
    try:
        result["udp_rtt_1200_B"] = datagrams(port, smoke)
    finally:
        server.RequestHandlerClass = proxy.Fixture


def quota():
    limit = 8192
    assert proxy.control("limit", 0, limit)["limit"]["used"] == 0
    with flow() as port, proxy.connect(port) as sock:
        # 3072 up + 3072 down, then 1536 up leaves exactly 512 down.
        exchange(sock, BLOCK[:3072])
        sock.sendall(BLOCK[:1536])
        assert proxy.exact(sock, 512) == BLOCK[:512]
        assert not sock.recv(1)
    used = proxy.control("status")["limit"]["used"]
    assert used == limit
    return dict(quota_B=limit, used_B=used, tx_B=4608, rx_B=3584, eof=True)


def download(sock, duration):
    # One outstanding echo; only completely received payload counts as download.
    received = 0
    start = CLOCK()
    while CLOCK() - start < duration:
        exchange(sock, BLOCK)
        received += len(BLOCK)
    elapsed = CLOCK() - start
    return dict(elapsed_s=elapsed, rx_B=received, rx_B_s=received / elapsed)


def rate(result, upload):
    target = MIB
    result.update(direction="upload" if upload else "download",
                  target_B_s=target, tolerance_pct=5, minimum_unlimited_B_s=2 * target,
                  window_s=60, block_B=len(BLOCK))
    with flow() as port, proxy.connect(port) as sock:
        result["before"] = download(sock, 2)
    assert result["before"]["rx_B_s"] >= 2 * target
    expires = int(time.time()) + 73
    direction = "upload_rate" if upload else "rate"
    policy = proxy.control("limit", 0 if upload else target, 0, expires,
                           "--upload", target if upload else 0)["limit"]
    assert policy[direction] == target and policy["expires"] == expires
    result["expires_unix_s"] = expires
    with flow() as port, proxy.connect(port) as sock:
        result["warmup"] = download(sock, 5)
        sample = result["measured"] = download(sock, 60)
        assert time.time() < expires and proxy.control("status")["limit"][direction] == target
        result["error_pct"] = 100 * (sample["rx_B_s"] / target - 1)
        result["within_tolerance"] = (
            95 * target * sample["elapsed_s"] <= 100 * sample["rx_B"]
            <= 105 * target * sample["elapsed_s"])
        # Keep driving the same stream through expiration, including the fixture's
        # eight-second idle timeout. Bound the wait even if wall time moves.
        deadline = CLOCK() + 12
        while time.time() < expires:
            assert CLOCK() < deadline
            exchange(sock, BLOCK)
        result["expired"] = proxy.control("status")["limit"][direction] == 0
        result["after"] = download(sock, 2)
    assert result["expired"] and result["after"]["rx_B_s"] >= 2 * target
    assert result["within_tolerance"]


def run(folder, server, report):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    upstream = server.server_address[1]
    smoke = report["mode"] == "smoke"
    proc = proxy.startup(folder)
    try:
        state = proxy.until("offline")
        assert not state["profiles"]
        report["flow_version"] = state["version"]
        report["package_version"] = state.get("package_version")
        report["ipc"] = state["ipc"]
        proxy.control("import", text=f"socks5://{LOCAL}:{upstream}#Loopback")
        if report["mode"] in ("rate", "upload"):
            report["stage"] = "rate"
            report["rate"] = {}
            rate(report["rate"], report["mode"] == "upload")
            return
        report["stage"] = "idle"
        report["idle_offline_flowd"] = [idle(proc.pid, flag, 5 if smoke else 6)
                                        for flag in (False, True)]
        assert not proxy.control("monitor", "off")["monitor"]
        report["active_monitor"] = False
        report["path"] = "fixture"
        profile(server, upstream, {}, smoke, report)
        report.update(path="sing_box_fixture", stage="startup")
        with standalone(upstream) as (port, pid):
            profile(server, port, {"sing_box": pid}, smoke, report)
        report.update(path="flowd_sing_box_fixture", stage="startup")
        with flow() as port:
            processes = {"flowd": proc.pid, "sing_box": child(proc.pid)}
            profile(server, port, processes, smoke, report)
            assert child(proc.pid) == processes["sing_box"]
        report["stage"] = "quota"
        report["quota"] = quota()
    finally:
        proxy.shutdown(proc)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    for mode in ("smoke", "rate", "upload"):
        modes.add_argument("--" + mode, dest="mode", action="store_const", const=mode)
    args = parser.parse_args()
    report = dict(mode=args.mode or "profile", stage="isolation", ok=False,
                  scope="IPv4 loopback; synthetic SOCKS5 fixture; no tunnel or WAN",
                  cpu_scope="proxy processes only; user+system; excludes client and fixture",
                  transfer="aggregate RX; equal TX; 16384 B stop-and-wait echoes; warm sockets",
                  percentiles="nearest rank; successful run requires every reply")
    try:
        if (not __debug__ or not os.geteuid() or not Path("/.dockerenv").is_file()
                or os.listdir("/sys/class/net") != ["lo"]):
            raise PermissionError
        report.update(stage="startup", arch=os.uname().machine, cpu_ticks_s=os.sysconf("SC_CLK_TCK"))
        with tempfile.TemporaryDirectory() as home, \
                socketserver.ThreadingTCPServer((LOCAL, 0), proxy.Fixture) as server:
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                run(Path(home), server, report)
            finally:
                server.shutdown()
                thread.join()
        report.update(ok=True, stage="done")
        report.pop("path", None)
    except Exception as error:
        # Helpers may put raw CLI arguments and stderr in exception messages.
        report["error"] = type(error).__name__
    print(json.dumps(report, allow_nan=False, sort_keys=True))
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
