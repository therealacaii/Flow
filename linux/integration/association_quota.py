#!/usr/bin/env python3
"""Test-only flowd: change UDP socket ownership before a real quota COMMIT.

The ledger holds an EXCLUSIVE lock. A second connection cannot reliably stall
one debit. Generate a copy of the writer with a single synchronization point;
never edit the shipping source or run this experiment with a normal profile.
"""
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time

from association_check import Fixture, HELD, LOCAL, WARM, perf, proxy, udp


FOLLOW = b"after-admission"


def fixture(source):
    """Only for a separate offline test build. No hooks in production binaries."""
    location = b"            tx.commit().map_err(err)?;\n        }\n        self.global = global;"
    before_commit = b'''            if requests.len() == 1 && requests[0].datagram && requests[0].bytes == 4 {
                use std::io::{Read as _, Write as _};
                let phase = if requests[0].download {
                    "download"
                } else {
                    "upload"
                };
                let dir = std::env::var_os("XDG_RUNTIME_DIR").expect("isolated test directory");
                let socket = std::path::Path::new(&dir).join(format!("test-debit-{phase}.sock"));
                if socket.try_exists().unwrap() {
                    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_millis(200)))
                        .unwrap();
                    stream.write_all(b"writing").unwrap();
                    let mut response = [0; 1];
                    stream.read_exact(&mut response).unwrap();
                    assert_eq!(&response, b"C");
                }
            }
'''
    if source.count(location) != 1 or b"test-debit-" in source:
        raise ValueError("unexpected source for the isolated quota fixture")
    return source.replace(location, before_commit + location)


@contextmanager
def receiver():
    # Start before creating the association. Only the Unix socket is inherited.
    code = """
import os, socket, sys
with socket.socket(fileno=int(sys.argv[1])) as pipe:
    pipe.sendall(b'R')
    msg, fds, flags, _ = socket.recv_fds(pipe, 1, 1)
    if not msg and not fds:
        sys.exit(0)
    assert msg == b'F' and len(fds) == 1 and not flags & socket.MSG_CTRUNC
    with socket.socket(fileno=fds[0]) as duplicate:
        pipe.sendall(os.fstat(duplicate.fileno()).st_ino.to_bytes(8, 'big'))
        assert pipe.recv(1) == b''
"""
    parent, child = socket.socketpair()
    with parent, child, subprocess.Popen(
            [sys.executable, "-IB", "-c", code, str(child.fileno())],
            pass_fds=(child.fileno(),), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
        child.close()
        try:
            parent.settimeout(5)
            assert proxy.exact(parent, 1) == b"R"
            assert os.path.samefile("/proc/self/exe", f"/proc/{process.pid}/exe")
            yield parent
            assert process.poll() is None
        finally:
            parent.close()
            assert process.wait(timeout=5) == 0


def used(db):
    return db.execute("SELECT coalesce(sum(used),0) FROM daily").fetchone()[0]


def checkpoint():
    return proxy.control("status")["limit"]["used"]


def block_commit(folder, pid, trigger, pipe, shared, case):
    inode = os.fstat(shared.fileno()).st_ino if shared else None
    before = checkpoint()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(folder / f"test-debit-{case['direction']}.sock"))
        listener.listen(1)
        listener.settimeout(4)
        trigger()
        with listener.accept()[0] as writer:
            peer = struct.unpack("3i", writer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            assert peer[:2] == (pid, os.geteuid())
            writer.settimeout(0.15)
            assert proxy.exact(writer, 7) == b"writing"
            start = time.monotonic_ns()
            case["writer_pending"] = True
            if shared:
                pipe.settimeout(0.15)
                assert socket.send_fds(pipe, [b"F"], [shared.fileno()]) == 1
                assert int.from_bytes(proxy.exact(pipe, 8), "big") == inode
                case["duplicate_ack"] = True
            writer.sendall(b"C")
            case["before_commit_us"] = (time.monotonic_ns() - start) // 1000
            assert writer.recv(1) == b""
    return before


class ObservedFixture(Fixture):
    def finish(self):
        self.server.finished.set()


def exercise(port, server, folder, pid, case):
    returning = case["direction"] == "download"
    before = len(server.seen)
    for event in (server.request_seen, server.release, server.reply_sent, server.finished):
        event.clear()
    with receiver() as pipe, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as data, \
            socket.create_connection((LOCAL, port), timeout=12) as control:
        data.bind((LOCAL, 0))
        target = udp.association(control, data.getsockname()[1])
        shared = {"control": control, "datagram": data, "none": None}[case["shared"]]
        udp.round_trip(data, target, udp.request(9124, WARM))
        warm = checkpoint()
        assert warm == 2 * len(WARM)
        packet = udp.request(9124, HELD)

        def send():
            assert data.sendto(packet, target) == len(packet)

        if returning:
            send()
            assert server.request_seen.wait(5)
        base = block_commit(folder, pid, server.release.set if returning else send,
                            pipe, shared, case)
        assert base == warm + (len(HELD) if returning else 0)
        control.settimeout(5)
        admission = None
        received = 0
        if shared is None:
            if not returning:
                # Hold the echo until we have isolated the upload debit.
                assert server.request_seen.wait(5)
                admission = checkpoint()
                assert admission == base + len(HELD)
                server.release.set()
            assert server.reply_sent.wait(5)
            assert data.recv(65535) == packet
            received += 1
        elif returning:
            assert server.reply_sent.wait(5)
            udp.no_reply(data)
        else:
            assert control.recv(1) == b""
            udp.no_reply(data)

        charged = checkpoint()
        if admission is None:
            admission = charged
        case.update(used_before_B=base, used_after_B=admission, admission_B=admission - base)
        assert case["admission_B"] == len(HELD)
        assert charged == warm + (len(HELD) if shared and not returning else 2 * len(HELD))
        follow = udp.request(9124, FOLLOW)
        if shared:
            assert data.sendto(follow, target) == len(follow)
            assert control.recv(1) == b""
            udp.no_reply(data)
        else:
            udp.round_trip(data, target, follow)
        case["followup_B"] = checkpoint() - charged
        assert case["followup_B"] == (0 if shared else 2 * len(FOLLOW))
    assert server.finished.wait(5) and not server.errors
    observed = server.seen[before:]
    case.update(gateway_packets=len(observed), gateway_held=observed.count(HELD),
                 gateway_followup=observed.count(FOLLOW), client_held=received)
    assert observed == [WARM] + ([HELD] if returning or not shared else []) + (
        [] if shared else [FOLLOW])


def run(folder, server, report, case):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), XDG_CONFIG_HOME=str(folder / "config"))
    daemon = proxy.startup(folder)
    try:
        state = proxy.control("import", text=f"socks5://{LOCAL}:{server.server_address[1]}#Quota")
        report.update(ipc=state["ipc"], version=state["package_version"])
        assert proxy.control("limit", 0, 16384)["limit"]["used"] == 0
        path = folder / "state/flow/quota.sqlite"
        with perf.flow() as port:
            exercise(port, server, folder, daemon.pid, case)
        final = checkpoint()
    finally:
        server.release.set()
        proxy.shutdown(daemon)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        case["reopened_B"] = used(db)
        assert case["reopened_B"] == final


def main():
    report = dict(ok=False, stage="environment", cases=[], generator_arch=os.uname().machine,
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  journal="delete", instrumented=True, payload_B=len(HELD), followup_payload_B=len(FOLLOW))
    try:
        if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
                or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()):
            raise RuntimeError
        report.update(stage="start", uid=10001, offline=True, synthetic=True)
        with socketserver.ThreadingTCPServer((LOCAL, 0), ObservedFixture) as server:
            server.daemon_threads = True
            server.seen = []
            server.errors = 0
            server.request_seen = threading.Event()
            server.reply_sent = threading.Event()
            server.release = threading.Event()
            server.finished = threading.Event()
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                for direction in ("upload", "download"):
                    for shared in ("none", "control", "datagram"):
                        case = dict(direction=direction, shared=shared, duplicate_ack=False)
                        report["cases"].append(case)
                        report["stage"] = f"{direction}_{shared}"
                        with tempfile.TemporaryDirectory() as home:
                            run(Path(home), server, report, case)
            finally:
                server.shutdown()
                worker.join()
        assert len(report["cases"]) == 6 and not server.errors
        report.update(ok=True, stage="done")
    except Exception as error:
        frame = error.__traceback__
        while frame.tb_next:
            frame = frame.tb_next
        report.update(error=type(error).__name__, failed_at=frame.tb_lineno)
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    if sys.argv[1:] == ["--emit-fixture"]:
        sys.stdout.buffer.write(fixture(sys.stdin.buffer.read()))
        raise SystemExit(0)
    if sys.argv[1:] != ["--test-build"]:
        raise SystemExit("use --test-build with the dedicated instrumented daemon")
    raise SystemExit(main())
