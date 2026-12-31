#!/usr/bin/env python3
"""Check eight concurrent UDP associations with unrelated fds and short-lived peers of the same UID."""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import resource
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

import perf
import proxy
import udp
from udp_perf import LOCAL, Echo, packet


COUNT = 8
ROUNDS = 12
CHILDREN = 96


@contextmanager
def neighbors(descriptors):
    # This process has no access to the association fds. Its children are
    # deliberately short lived. Extra fds point only to /dev/null.
    code = """
import os, subprocess, sys
with open('/dev/null', 'rb') as src:
    fds = [os.dup(src.fileno()) for _ in range(int(sys.argv[1]))]
    print(len(fds), flush=True)
    if sys.stdin.buffer.read(1) == b'G':
        for _ in range(int(sys.argv[2])):
            subprocess.run(['/usr/bin/true'], check=True, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print('done', flush=True)
    sys.stdin.buffer.read(1)
"""
    proc = subprocess.Popen([sys.executable, "-IB", "-c", code, str(descriptors), str(CHILDREN)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        assert select.select([proc.stdout], [], [], 5)[0]
        assert proc.stdout.readline() == f"{descriptors}\n".encode()
        yield proc
    finally:
        proc.stdin.close()
        assert proc.wait(timeout=10) == 0
        proc.stdout.close()


def exercise(port, descriptors, churn, row):
    with neighbors(descriptors) as neighbor, ExitStack() as stack:
        clients = {}
        controls = {}
        for index in range(COUNT):
            control = stack.enter_context(socket.create_connection((LOCAL, port), timeout=12))
            data = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            data.bind((LOCAL, 0))
            addr = udp.association(control, data.getsockname()[1])
            udp.round_trip(data, addr, packet(0xffffffff - index))
            clients[data] = (index, addr)
            controls[control] = index
        if churn:
            neighbor.stdin.write(b"G")
            neighbor.stdin.flush()
        start = time.monotonic_ns()
        for turn in range(ROUNDS):
            pending = {}
            for data, (index, addr) in clients.items():
                request = packet(turn * COUNT + index)
                pending[data] = request
                assert data.sendto(request, addr) == len(request)
                row["sent"] += 1
            deadline = time.monotonic() + 4
            while pending:
                ready, _, _ = select.select([*pending, *controls], [], [], max(0, deadline - time.monotonic()))
                if not ready:
                    break
                for sock in ready:
                    if sock in controls:
                        assert sock.recv(1) == b""
                        row["closed"].append(controls.pop(sock))
                    else:
                        assert sock.recv(65535) == pending.pop(sock)
                        row["received"] += 1
                if row["closed"]:
                    break
            if pending or row["closed"]:
                break
        row["elapsed_ns"] = time.monotonic_ns() - start
        if churn:
            assert select.select([neighbor.stdout], [], [], 8)[0] and neighbor.stdout.readline() == b"done\n"
            row["child_exits"] = CHILDREN
        assert neighbor.poll() is None


def run(folder, upstream, report):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    daemon = proxy.startup(folder)
    try:
        state = proxy.control("import", text=f"socks5://{LOCAL}:{upstream}#Load")
        report.update(ipc=state["ipc"], version=state["package_version"])
        for n in (0, 1024, 4096):
            for churn in (False, True):
                row = dict(added_fds=n, churn=churn, sent=0, received=0, closed=[], child_exits=0)
                report["stage"] = f"{n}_{int(churn)}"
                report["cases"].append(row)
                with perf.flow() as port:
                    exercise(port, n, churn, row)
    finally:
        proxy.shutdown(daemon)


def main():
    if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()):
        raise SystemExit("use UID 10001 in the offline test container")
    report = dict(ok=False, stage="start", cases=[], connections=COUNT, rounds=ROUNDS,
                  nofile=resource.getrlimit(resource.RLIMIT_NOFILE)[0],
                  generator_arch=os.uname().machine, script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    try:
        assert report["nofile"] >= 8192, "start the disposable container with --ulimit nofile=8192:8192"
        with tempfile.TemporaryDirectory() as home, socketserver.ThreadingTCPServer((LOCAL, 0), Echo) as server:
            server.daemon_threads = True
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                run(Path(home), server.server_address[1], report)
            finally:
                server.shutdown()
                worker.join()
        assert len(report["cases"]) == 6
        report.update(stage="done", ok=all(r["sent"] == r["received"] == ROUNDS * COUNT and not r["closed"]
                                           for r in report["cases"]))
    except Exception as error:
        where = error.__traceback__
        while where.tb_next:
            where = where.tb_next
        report.update(error=type(error).__name__, failed_at=where.tb_lineno)
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
