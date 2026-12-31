#!/usr/bin/env python3
"""Re-check live owners using installed components and a local echo server."""
import json
import os
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading

import proxy


@contextmanager
def unreaped_child():
    # Reproduce a container init that has not reaped a same-UID orphan.
    # Fork before starting the echo server or opening any client sockets.
    pid = os.fork()
    if pid == 0:
        os._exit(0)
    try:
        assert os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT).si_status == 0
        yield
    finally:
        assert os.waitpid(pid, 0) == (pid, 0)


class ClientExit(AssertionError):
    def __init__(self, phase, code):
        self.phase = phase
        self.code = code
        super().__init__(f"client closed its reply pipe ({phase}, exit={code})")


def line(child, phase):
    stream = child.stdout
    assert select.select([stream], [], [], 25)[0], "no response from local test client"
    value = stream.readline()
    if not value:
        raise ClientExit(phase, child.wait(timeout=12))
    return value.strip()


def receive(sock):
    try:
        return sock.recv(32)
    except (ConnectionResetError, BrokenPipeError):
        return b""


def attempt(child):
    child.stdin.write("go\n")
    child.stdin.flush()
    return line(child, "group")


def client(role, arg):
    if role == "group":
        for _ in sys.stdin:
            with socket.create_connection(("127.0.0.1", arg), timeout=12) as s:
                s.sendall(b"\5\1\0")
                assert proxy.exact(s, 2) == b"\5\0"
                s.sendall(b"\5\1\0\3\x0cecho.example\1\xbb")
                print(proxy.exact(s, 10)[1], flush=True)
        return
    with socket.socket(fileno=arg) as s:
        s.settimeout(12)
        assert sys.stdin.readline().strip() == "go"
        request = b"\5\1\0\3\x0cecho.example\1\xbb" if role == "handshake" else b"wrong-owner"
        data = b""
        try:
            s.sendall(request)
            if role == "handshake":
                data = receive(s)
            else:
                while len(data) < len(request):
                    piece = receive(s)
                    if not piece:
                        break
                    data += piece
        except (ConnectionResetError, BrokenPipeError):
            pass
        if role == "payload":
            assert data in (b"", request), "partial or different payload from echo fixture"
        print("rejected" if not data or data.startswith(b"\5\2") else "forwarded", flush=True)


def take_over(port, stage, *, shared=False):
    if stage == "handshake":
        sock = socket.create_connection(("127.0.0.1", port), timeout=12)
        sock.sendall(b"\5\1\0")
        assert proxy.exact(sock, 2) == b"\5\0"
    else:
        sock = proxy.connect(port)
        sock.sendall(b"before")
        assert proxy.exact(sock, 6) == b"before"
    # The receiver is an independent process, with the same executable. An
    # executable path alone cannot distinguish the two processes.
    fd = sock.fileno()
    with sock, subprocess.Popen([sys.executable, "-B", __file__, stage, str(fd)], pass_fds=(fd,),
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
        if not shared:
            sock.close()
        child.stdin.write("go\n")
        child.stdin.flush()
        result = line(child, stage)
        assert child.wait(timeout=12) == 0
    return result


def monitor_transfers(port, repetitions, report):
    """Without an owner-dependent policy the socket stays open, but tracking must change."""
    for index in range(1, repetitions + 1):
        report["attempt"] = index
        assert take_over(port, "payload") == "forwarded"
        records = proxy.control("status")["applications"]
        known, = [v for k, v in records.items() if k]
        assert known["rx"] == known["tx"] == 6 * index
        assert records[""]["tx"] == records[""]["rx"] == len(b"wrong-owner") * index
        report.update(completed=index, original_B=known["tx"], unknown_B=records[""]["tx"])


def run(folder, fixture, repetitions=1, report=None):
    report = {} if report is None else report
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    url = f"socks5://127.0.0.1:{fixture.server_address[1]}#Test"
    daemon = proxy.startup(folder)
    try:
        with socket.socket() as test:
            test.bind(("127.0.0.1", 0))
            port = test.getsockname()[1]
        initial = proxy.control("import", text=url)
        report.update(ipc=initial["ipc"], version=initial["package_version"], stage="owner_policy")
        policy = {"rules": [{"action": "block", "launch_group": "hold"}], "fallback": "proxy"}
        proxy.control("apply", initial["revision"], text=json.dumps(policy))
        proxy.control("limit", 0, 100000)

        def reconnect():
            proxy.control("connect", "proxy", port)
            proxy.until("proxy")

        reconnect()
        outcomes = [take_over(port, stage) for stage in ("handshake", "payload")]
        assert take_over(port, "handshake", shared=True) == "rejected"
        used = proxy.control("status")["limit"]["used"]
        argv = [proxy.CTL, "run", "hold", "--", sys.executable, "-B", __file__, "group", str(port)]
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            try:
                results = [attempt(child)]
                proxy.control("disconnect")
                proxy.until("offline")
                reconnect()
                results.append(attempt(child))
                proxy.shutdown(daemon)
                daemon = proxy.startup(folder)
                proxy.control("import", text=url)
                reconnect()
                results.append(attempt(child))
            finally:
                child.stdin.close()
                assert child.wait(timeout=15) == 0
        assert (outcomes, used, results) == (["rejected", "rejected"], 12, ["2", "2", "2"]), (
            "TCP transfer (handshake, established), quota, group (initial, reconnect, service restart)",
            outcomes, used, results)
        print("PASS: TCP ownership before CONNECT and during forwarding, group reconnect and service restart")
        proxy.control("disconnect")
        stopped = proxy.until("offline")
        proxy.control("apply", stopped["revision"], text=json.dumps({"rules": []}))
        proxy.control("limit", 0, 0)
        proxy.control("group-limit", "hold", 0, 1024)
        reconnect()
        with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            try:
                assert attempt(child) == "0"
                proxy.shutdown(daemon)
                daemon = proxy.startup(folder)
                proxy.control("import", text=url)
                reconnect()
                assert attempt(child) == "2"
                assert proxy.control("status")["group_limits"]["hold"]["used"] == 0
            finally:
                child.stdin.close()
                assert child.wait(timeout=15) == 0
        proxy.control("disconnect")
        proxy.until("offline")
        proxy.control("group-limit", "hold", 0, 0)
        print("PASS: a lost group registration cannot bypass a group-only quota")
        reconnect()
        report["stage"] = "monitor"
        monitor_transfers(port, repetitions, report)
        print("PASS: monitor-only transfer loses attribution without inheriting the old app totals")
    finally:
        if daemon.poll() is None:
            proxy.shutdown(daemon)


def exercise(repetitions, report):
    with unreaped_child(), tempfile.TemporaryDirectory() as home, socketserver.ThreadingTCPServer(
            ("127.0.0.1", 0), proxy.Fixture) as echo:
        echo.daemon_threads = True
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        run(Path(home), echo, repetitions, report)


def stress():
    import hashlib

    report = dict(ok=False, stage="start", repetitions=100, completed=0, generator_arch=os.uname().machine,
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    try:
        assert os.geteuid() == 10001 and not Path("/run/dbus/system_bus_socket").exists()
        with redirect_stdout(sys.stderr):
            exercise(report["repetitions"], report)
        report.update(ok=True, stage="done")
    except Exception as error:
        report["error"] = type(error).__name__
        if isinstance(error, ClientExit):
            report.update(child_phase=error.phase, child_exit=error.code)
        frame = error.__traceback__
        while frame.tb_next:
            frame = frame.tb_next
        report["failed_at"] = frame.tb_lineno
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    assert __debug__ and os.geteuid() and Path("/.dockerenv").is_file()
    assert os.listdir("/sys/class/net") == ["lo"]
    if sys.argv[1:] == ["--monitor-repeats"]:
        raise SystemExit(stress())
    if len(sys.argv) > 1:
        assert len(sys.argv) == 3 and sys.argv[1] in ("payload", "handshake", "group")
        client(sys.argv[1], int(sys.argv[2]))
    else:
        exercise(1, {})
