#!/usr/bin/env python3
"""Use one synthetic process and a child of the same executable to check UDP association ownership."""
from contextlib import contextmanager, nullcontext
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


LOCAL = "127.0.0.1"
WARM = b"ready"
HELD = b"held"
DENY = b"stop"


class Fixture(socketserver.BaseRequestHandler):
    def handle(self):
        state = self.server
        control = self.request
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
                    ready, _, _ = select.select([control, gateway], [], [], 12)
                    if not ready or control in ready:
                        return
                    frame, peer = gateway.recvfrom(65535)
                    assert peer[0] == LOCAL and frame.startswith(udp.request(9124, b""))
                    body = frame[10:]
                    state.seen.append(body)
                    if body == HELD:
                        state.request_seen.set()
                        assert state.release.wait(6)
                    assert gateway.sendto(frame, peer) == len(frame)
                    if body == HELD:
                        state.reply_sent.set()
        except (EOFError, OSError, AssertionError):
            state.errors += 1


@contextmanager
def shared(fds):
    # Only inherit the selected descriptors. The child never reads or sends packets.
    code = "import sys;sys.stdout.buffer.write(b'1');sys.stdout.buffer.flush();sys.stdin.buffer.read(1)"
    with subprocess.Popen([sys.executable, "-IB", "-c", code], pass_fds=fds, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            assert select.select([child.stdout], [], [], 5)[0] and child.stdout.read(1) == b"1"
            yield
            assert child.poll() is None
        finally:
            child.stdin.close()
            assert child.wait(timeout=5) == 0


def exercise(port, server, hold, returning, limited, churn=False):
    if churn:
        from association_load import neighbors
    with (neighbors(0) if churn else nullcontext()) as neighbor, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as data, \
            socket.create_connection((LOCAL, port), timeout=12) as control:
        data.bind((LOCAL, 0))
        target = udp.association(control, data.getsockname()[1])
        before = len(server.seen)
        with data.dup() as second, control.dup() as spare:
            assert spare.getpeername() == control.getpeername()
            udp.round_trip(data, target, udp.request(9124, WARM))
            udp.round_trip(second, target, udp.request(9124, WARM))
        charged = proxy.control("status")["limit"]["used"]
        server.request_seen.clear()
        server.reply_sent.clear()
        server.release.clear()
        if returning:
            data.sendto(udp.request(9124, HELD), target)
            assert server.request_seen.wait(5)
        fds = dict(control=(control.fileno(),), datagram=(data.fileno(),),
                   both=(data.fileno(), control.fileno()))[hold]
        with shared(fds):
            if neighbor:
                neighbor.stdin.write(b"G")
                neighbor.stdin.flush()
            if returning:
                server.release.set()
                assert server.reply_sent.wait(5)
                udp.no_reply(data)
            data.sendto(udp.request(9124, DENY), target)
            control.settimeout(6)
            assert not control.recv(1)
            udp.no_reply(data)
            if neighbor:
                assert select.select([neighbor.stdout], [], [], 8)[0] and neighbor.stdout.readline() == b"done\n"
        assert server.seen[before:] == [WARM, WARM] + ([HELD] if returning else [])
        assert not server.errors
        after = proxy.control("status")["limit"]["used"]
        if limited:
            assert after == charged + (len(HELD) if returning else 0)
        row = dict(shared=hold, pending_reply=returning, limited=limited,
                   confirmed_before=2, delivered_after=0, charged_delta=after - charged, closed=True)
        if neighbor:
            from association_load import CHILDREN
            row["child_exits"] = CHILDREN
        return row


def run(folder, server, report):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    daemon = proxy.startup(folder)
    try:
        state = proxy.control("import", text=f"socks5://{LOCAL}:{server.server_address[1]}#Ownership")
        report.update(ipc=state["ipc"], version=state["package_version"])
        for limited in (False, True):
            if limited:
                proxy.control("limit", 0, 16384)
            with perf.flow() as port:
                for returning in (False, True):
                    for hold in ("control", "datagram", "both"):
                        report.update(stage=f"{hold}_{int(returning)}_{int(limited)}")
                        report["cases"].append(exercise(port, server, hold, returning, limited, report["churn"]))
    finally:
        server.release.set()
        proxy.shutdown(daemon)


def main():
    if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()):
        raise SystemExit("use the dedicated unprivileged user in an offline test container")
    if sys.argv[1:] not in ([], ["--with-neighbors"]):
        raise SystemExit("use --with-neighbors for the separate process churn control")
    report = dict(ok=False, stage="start", cases=[], generator_arch=os.uname().machine, churn=bool(sys.argv[1:]),
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    try:
        with tempfile.TemporaryDirectory() as home, socketserver.ThreadingTCPServer((LOCAL,0), Fixture) as server:
            server.daemon_threads = True
            server.seen = []
            server.errors = 0
            server.request_seen = threading.Event()
            server.reply_sent = threading.Event()
            server.release = threading.Event()
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                run(Path(home), server, report)
            finally:
                server.shutdown()
                worker.join()
        assert len(report["cases"]) == 12 and not server.errors
        report.update(ok=True, stage="done")
    except Exception as error:
        report.update(error=type(error).__name__)
        frame = error.__traceback__
        while frame.tb_next:
            frame = frame.tb_next
        report.update(failed_at=frame.tb_lineno)
    print(json.dumps(report, allow_nan=False, separators=(",",":")))
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
