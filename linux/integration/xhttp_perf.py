#!/usr/bin/env python3
"""Compare standalone Xray with the Flow XHTTP bridge on Linux loopback."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

import perf
import proxy
import xhttp

HOST = "127.0.0.1"
USER = "11111111-2222-4333-8444-555555555555"
XRAY = "/usr/libexec/flow/xray"


class Fixture(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 128


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise


def connect(port, target):
    sock = socket.create_connection((HOST, port), timeout=30)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(b"\x05\x01\x00")
        assert proxy.exact(sock, 2) == b"\x05\x00"
        sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target.to_bytes(2, "big"))
        assert proxy.exact(sock, 10)[:2] == b"\x05\x00"
        return sock
    except BaseException:
        sock.close()
        raise


@contextmanager
def standalone(remote):
    port = xhttp.port()
    # Match the outbound produced by flow-formats for this synthetic profile.
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": HOST, "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{"tag": "proxy", "protocol": "vless",
                       "settings": {"address": HOST, "port": remote, "id": USER, "encryption": "none"},
                       "streamSettings": {"network": "xhttp", "security": "none",
                                          "xhttpSettings": {"path": "/vpn", "mode": "packet-up",
                                                            "xmux": {"cMaxReuseTimes": 1}}}}],
    }
    proc = subprocess.Popen([XRAY, "run", "-c", "stdin:"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        proc.stdin.write(json.dumps(config).encode())
        proc.stdin.close()
        deadline = time.monotonic() + 15
        while proc.poll() is None and time.monotonic() < deadline:
            try:
                with socket.create_connection((HOST, port), timeout=1):
                    break
            except ConnectionRefusedError:
                time.sleep(.025)
        else:
            raise TimeoutError("local Xray did not start")
        yield port, {"xray": proc.pid}
        assert proc.poll() is None
    finally:
        stop(proc)


def children(pid):
    found = set()
    for path in Path(f"/proc/{pid}/task").glob("*/children"):
        try:
            found.update(int(p) for p in path.read_text().split())
        except FileNotFoundError:
            continue
    names = {}
    for child in found:
        words = Path(f"/proc/{child}/cmdline").read_bytes().split(b"\0")
        name, = {os.path.basename(w).decode() for w in words[:4] if os.path.basename(w) in (b"sing-box", b"xray")}
        names[name] = child
    assert len(found) == 2 and set(names) == {"sing-box", "xray"}
    return names


@contextmanager
def bridge(daemon):
    with perf.flow() as port:
        pids = children(daemon.pid)
        yield port, {"flowd": daemon.pid, **pids}
        assert children(daemon.pid) == pids


def memory(pid):
    values = {}
    for row in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
        name, *rest = row.split()
        if name in ("Rss:", "Pss:"):
            assert rest[1] == "kB"
            values[name[:-1].lower() + "_KiB"] = int(rest[0])
    assert len(values) == 2
    return values


def trial(port, target, pids, count, quick, progress):
    calls = 2 if quick else max(8, 128 // count)
    blocks = 1 if quick else 128 // count
    with ExitStack() as stack:
        sockets = []
        # A SOCKS success reply can precede XHTTP readiness. Confirm each
        # warm stream separately before exercising the concurrent workload.
        for i in range(count):
            progress.update(phase="associate", connection=i + 1)
            sock = stack.enter_context(connect(port, target))
            progress.update(phase="first_reply")
            perf.exchange(sock, bytes([i]) * 1024)
            sockets.append(sock)
        del progress["connection"]
        pool = stack.enter_context(ThreadPoolExecutor(count))

        def exchanges(pair, n, size, timed):
            i, sock = pair
            values = []
            for j in range(n):
                data = bytes([i, j]) + b"q" * (size - 2)
                start = time.monotonic_ns()
                perf.exchange(sock, data)
                if timed:
                    values.append(time.monotonic_ns() - start)
            return values

        def batch(n, size, timed=False):
            jobs = [pool.submit(exchanges, pair, n, size, timed) for pair in enumerate(sockets)]
            return [value for job in jobs for value in job.result()]

        progress.update(phase="concurrent_warmup")
        batch(1, 1024)
        progress.update(phase="latency")
        rtts = batch(calls, 1024, True)
        progress.update(phase="bulk")
        before = {name: perf.cpu(pid) for name, pid in pids.items()}
        start = time.monotonic_ns()
        batch(blocks, 16384)
        elapsed = (time.monotonic_ns() - start) / 1e9
        costs = {name: perf.cpu(pid) - before[name] for name, pid in pids.items()}
        progress.update(phase="memory")
        sizes = {name: memory(pid) for name, pid in pids.items()}
        payload = count * blocks * 16384
        return dict(rtt_ns=rtts, connections=count, elapsed_s=elapsed, bytes_each_way=payload,
                    rx_MiB_s=payload / 2**20 / elapsed, proxy_cpu_s=costs, proxy_memory=sizes)


def run(home, target, report):
    os.environ.update(HOME=str(home), XDG_RUNTIME_DIR=str(home), XDG_CONFIG_HOME=str(home / "config"),
                      XDG_STATE_HOME=str(home / "state"))
    remote = xhttp.port()
    with ExitStack() as stack:
        gateway = xhttp.start_gateway(remote, target, USER)
        stack.callback(stop, gateway)
        daemon = proxy.startup(home)
        stack.callback(proxy.shutdown, daemon)
        info = proxy.control("import", text=f"vless://{USER}@{HOST}:{remote}?type=xhttp&path=%2Fvpn&mode=packet-up")
        assert not info["capabilities"]["udp"] and not proxy.control("monitor", "off")["monitor"]
        report.update(ipc=info["ipc"], version=info["package_version"])
        for repeat in range(1 if report["quick"] else 3):
            for index, count in enumerate([1, 8, 64]):
                order = ("flow", "xray") if (repeat + index) % 2 else ("xray", "flow")
                for mode in order:
                    report.update(stage=f"{mode}-{count}-{repeat+1}", progress={"phase": "launch"})
                    with (bridge(daemon) if mode == "flow" else standalone(remote)) as (port, pids):
                        row = trial(port, target, pids, count, report["quick"], report["progress"])
                        assert gateway.poll() is None
                        report["rows"].append(dict(mode=mode, repeat=repeat+1, **row))
                        report["progress"].update(phase="shutdown")
                    del report["progress"]


def main(args):
    if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()):
        raise SystemExit("use the private offline test image")
    arch = platform.machine()
    assert arch in ("aarch64", "x86_64")
    report = dict(quick=args.quick, rows=[], generator_arch=arch, ok=False, stage="start",
                  ticks_s=os.sysconf("SC_CLK_TCK"), schema=1,
                  scope="IPv4 loopback; VLESS/XHTTP packet-up, no TLS. TCP only. Flow monitoring off.",
                  method="Fresh clients, one Xray gateway. Excludes startup, SOCKS, one serial and one concurrent warm echo per connection. "
                         "RTT 1024 B; bulk 16 KiB echoes with one outstanding request per socket. "
                         "CPU during bulk and final memory: local proxy processes only, excluding gateway and generator.")
    try:
        with Fixture((HOST, 0), xhttp.Echo) as echo, tempfile.TemporaryDirectory() as home:
            thread = threading.Thread(target=echo.serve_forever, daemon=True)
            thread.start()
            try:
                run(Path(home), echo.server_address[1], report)
            finally:
                echo.shutdown()
                thread.join()
        report.update(stage="done", ok=True)
    except Exception as error:
        report["error"] = type(error).__name__
        frame = error.__traceback__
        while frame.tb_next:
            frame = frame.tb_next
        report["failed_at"] = {"function": frame.tb_frame.f_code.co_name, "line": frame.tb_lineno}
    report["script_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--quick", action="store_true")
    raise SystemExit(main(cli.parse_args()))
