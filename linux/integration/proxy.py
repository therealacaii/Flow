#!/usr/bin/env python3
"""Use the installed components, an isolated user and only synthetic traffic."""
import concurrent.futures
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

DAEMON = "/usr/libexec/flow/flowd"
CTL = "/usr/bin/flowctl"


def exact(reader, count):
    data = b""
    while len(data) < count:
        part = reader.recv(count - len(data))
        if not part:
            raise EOFError
        data += part
    return data


class Fixture(socketserver.BaseRequestHandler):
    """SOCKS server with a single destination; no outbound sockets."""
    def handle(self):
        s = self.request
        s.settimeout(8)
        try:
            version, n = exact(s, 2)
            assert version == 5 and 0 in exact(s, n)
            s.sendall(b"\x05\x00")
            assert exact(s, 4) == b"\x05\x01\x00\x03"
            host = exact(s, exact(s, 1)[0])
            assert host == b"echo.example" and exact(s, 2) == b"\x01\xbb"
            s.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            while data := s.recv(16384):
                s.sendall(data)
        except (OSError, EOFError):
            pass


def control(*args, text="", error=None):
    p = subprocess.run([CTL, "--json", *map(str, args)], input=text, capture_output=True,
                       text=True, timeout=38)
    if error is not None:
        assert p.returncode and error in p.stderr, (args, p.returncode, p.stderr)
        return
    assert not p.returncode, (args, p.stderr)
    return json.loads(p.stdout)


def until(*phases, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = control("status")
        if state["phase"] in phases:
            return state
        if state["phase"] == "failed":
            raise AssertionError(("engine", state["error"]))
        time.sleep(0.06)
    raise AssertionError((phases, state["phase"], state["error"]))


def connect(port, host=b"echo.example", http=False, blocked=False):
    s = socket.create_connection(("127.0.0.1", port), timeout=12)
    if http:
        s.sendall(b"CONNECT " + host + b":443 HTTP/1.1\r\nHost: " + host + b"\r\n\r\n")
        reply = b""
        while not reply.endswith(b"\r\n\r\n"):
            reply += exact(s, 1)
            assert len(reply) < 1024
        assert reply.startswith(b"HTTP/1.1 403" if blocked else b"HTTP/1.1 200")
    else:
        s.sendall(b"\x05\x01\x00")
        assert exact(s, 2) == b"\x05\x00"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + b"\x01\xbb")
        reply = exact(s, 10)
        assert reply[:2] == (b"\x05\x02" if blocked else b"\x05\x00"), reply
    return s


def startup(folder):
    proc = subprocess.Popen([DAEMON], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(proc.stderr.read())
        if (folder / "flow/control.sock").is_socket():
            # A previous process may have been killed with its inode still
            # present. Read a complete response from the new socket.
            try:
                status = frame(folder, {"major": 1, "id": 321, "body": {"op": "status"}})
                if "Ok" in status:
                    return proc
            except (OSError, EOFError):
                pass
        time.sleep(0.03)
    raise AssertionError("flowd did not start")


def shutdown(proc):
    proc.terminate()
    assert proc.wait(timeout=12) == 0
    assert proc.stderr.read() == ""


def frame(folder, value, sent=None):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.connect(str(folder / "flow/control.sock"))
        raw = json.dumps(value).encode()
        s.sendall(struct.pack("!I", len(raw)) + raw)
        if sent:
            sent()
        return json.loads(exact(s, int.from_bytes(exact(s, 4), "big")))["result"]


def run(folder, fixture):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    proc = startup(folder)
    profile = "socks5://127.0.0.1:%d#Loopback" % fixture.server_address[1]
    with socket.socket() as test:
        test.bind(("127.0.0.1", 0))
        port = test.getsockname()[1]
    try:
        assert until("offline")["profiles"] == []
        assert control("doctor")["service"]["engine"]
        compatibility = subprocess.run([CTL, "status", "--json"], capture_output=True, timeout=5, check=True)
        assert json.loads(compatibility.stdout)["phase"] == "offline"
        control("cancel", error="no_pending_start")
        sock = folder / "flow/control.sock"
        assert (sock.stat().st_mode & 0o777) == 0o600
        second = subprocess.run([DAEMON], capture_output=True, timeout=5)
        assert second.returncode and b"already_running" in second.stderr
        msg = {"major": 99, "id": 556, "body": {"op": "monitor", "enabled": False}}
        assert frame(folder, msg)["Err"] == "incompatible_service"
        msg["major"] = 1
        assert not frame(folder, msg)["Ok"]["monitor"]
        assert frame(folder, msg)["Err"] == "duplicate_request"
        assert control("monitor", "on")["monitor"]
        control("import", text="vless://invalid-private-secret", error="invalid_profile")
        imported = control("import", text=profile + "\nsocks5://name:secret-value@127.0.0.1:8081#Backup")
        assert len(imported["profiles"]) == 2 and "secret-value" not in json.dumps(imported)
        assert control("select", 2)["selected"] == 1
        rev = control("select", 1)["revision"]
        stale = {"major": 1, "id": 558, "body": {"op": "select", "index": 1, "expected_revision": rev-1}}
        assert frame(folder, stale)["Err"] == "stale_revision"
        policy = {"rules": [{"domain": "blocked.example", "action": "block"}], "fallback": "proxy"}
        control("apply", rev + 1, text=json.dumps(policy), error="stale_revision")
        applied = control("apply", rev, text=json.dumps(policy))
        assert applied["revision"] == rev + 1
        decision = control("plan", text=json.dumps({"query": {"domain": "www.blocked.example"}}))
        assert decision["decision"]["action"] == "block"
        for _ in range(int(os.environ.get("FLOW_CANCEL_RUNS", "4"))):
            control("connect", "proxy", port)
            control("disconnect")
            until("offline")
        with socket.socket() as test:
            test.bind(("127.0.0.1", port))
            test.listen()
            control("connect", "proxy", port)
            assert until("failed")["error"] == "port_unavailable"
        sid = control("connect", "proxy", port)["session"]
        state = until("proxy")
        assert sid == state["session"] and state["port"] == port
        assert state["applied_revision"] == state["revision"] and state["generation"]
        assert state["last_check"] is None
        control("cancel", error="no_pending_start")
        control("select", 2, error="disconnect_first")
        assert frame(folder, {"major": 1, "id": 557,
                             "body": {"op": "disconnect", "session": 123}})["Err"] == "stale_session"
        for http in (False, True):
            with connect(port, b"blocked.example", http=http, blocked=True):
                pass
            with connect(port, b"sp.v2.udp-over-tcp.arpa", http=http, blocked=True):
                pass
            with connect(port, b"V1.Mux.Cool.", http=http, blocked=True):
                pass
            with connect(port, http=http) as s:
                s.sendall(b"flow")
                assert exact(s, 4) == b"flow"
        tracked = control("status")["applications"]
        executable = next((name for name, usage in tracked.items() if name and usage["connections"]), None)
        assert executable, "the offline fixture must identify a visible client"
        # Closing immediately after recv must not move the final write to
        # the unknown bucket. Report only counts on failure.
        assert tracked[executable]["rx"] == 8 and tracked[executable]["tx"] == 8, [
            (bool(name), usage["rx"], usage["tx"]) for name, usage in tracked.items()]
        # Kill the child only, keep the same session and wait for a fresh listener.
        def core_pid():
            children = set()
            for entry in Path(f"/proc/{proc.pid}/task").glob("*/children"):
                try:
                    children.update(entry.read_text().split())
                except FileNotFoundError:
                    pass
            assert len(children) == 1, "expected a single supervised proxy engine"
            pid = int(children.pop())
            assert Path(f"/proc/{pid}/comm").read_text().strip() in {"sing-box", "qemu-x86_64"}
            return pid
        engine = core_pid()
        os.kill(engine, signal.SIGKILL)
        assert until("starting")["session"] == sid
        assert until("proxy")["session"] == sid and core_pid() != engine
        with connect(port) as s:
            s.sendall(b"ok")
            assert exact(s, 2) == b"ok"
            control("disconnect")
            until("offline")
            assert not s.recv(1)
        assert control("history", "30d")["history"] is not None
        individual = control("app-limit", executable, 0, 10)
        assert individual["app_limits"][executable]["quota"] == 10
        control("connect", "proxy", port)
        until("proxy")
        with connect(port) as s:
            s.sendall(b"12345678")
            assert exact(s, 2) == b"12"
            assert not s.recv(1)
        control("disconnect")
        assert until("offline")["app_limits"][executable]["used"] == 10
        control("app-limit", executable, 0, 0)
        print("PASS: verified TCP application, quota spans both directions")
        control("limit", 0, 1000, 1, error="limit_not_saved")
        control("limit", 0, 8192)
        stale = {"major": 1, "id": 559, "body": {"op": "limit", "rate": 101, "quota": 0, "expires": 0,
                                                "expected_limit": {"rate": 0, "quota": 0, "expires": 0}}}
        assert frame(folder, stale)["Err"] == "stale_limit"
        control("connect", "proxy", port)
        until("proxy")

        def load(_):
            n = 0
            try:
                with connect(port) as client:
                    client.sendall(b"x" * 2048)
                    while n < 2048:
                        chunk = client.recv(2048)
                        if not chunk:
                            break
                        n += len(chunk)
            except (OSError, EOFError):
                pass
            return n
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            returned = sum(pool.map(load, range(8)))
        assert returned <= 4096 and control("status")["limit"]["used"] == 8192
        control("disconnect")
        until("offline")
        shutdown(proc)
        assert not sock.exists()
        for p in (folder / "state/flow").iterdir():
            assert p.stat().st_mode & 0o077 == 0 and b"secret-value" not in p.read_bytes()
        proc = startup(folder)
        restored = until("offline")
        assert restored["limit"]["used"] == 8192 and restored["profiles"] == []
        assert restored["policy"] == applied["policy"]
        assert control("limit", 0, 8192)["limit"]["used"] == 8192
        changed = control("limit", 0, 9000, "--upload", 1024, "--period", "month")["limit"]
        assert changed["period"] == "month" and changed["upload_rate"] == 1024
        assert changed["used"] == 8192, "calendar change returned previously spent bytes"
        stale["id"] = 552
        stale["body"]["expected_limit"] = {"rate": 0, "quota": 9000, "expires": 0}
        assert frame(folder, stale)["Err"] == "stale_limit"
        assert control("limit", 0, 9000)["limit"] == changed
        changed = control("app-limit", executable, 0, 1024, "--period", "month", "--upload", 42)
        assert changed["app_limits"][executable]["used"] == 10
        assert changed["app_limits"][executable]["upload_rate"] == 42
        shutdown(proc)
        proc = startup(folder)
        restored = until("offline")
        assert restored["limit"]["used"] == 8192 and restored["limit"]["period"] == "month"
        assert restored["app_limits"][executable] == changed["app_limits"][executable]
        assert control("limit", 0, 8192, "--period", "day")["limit"]["used"] == 8192
        assert control("limit", 0, 0)["limit"]["upload_rate"] == 0
        assert executable not in control("app-limit", executable, 0, 0)["app_limits"]
        print("PASS: day/month carry-over, upload limits, stale editor and restart")
        print("PASS: IPC, replay, profiles, proxy, policy, cancellation, recovery, quota and restart")
    finally:
        if proc.poll() is None:
            shutdown(proc)


if __name__ == "__main__":
    assert os.geteuid() and Path("/.dockerenv").is_file()
    assert os.listdir("/sys/class/net") == ["lo"], "use --network none"
    with tempfile.TemporaryDirectory() as home, socketserver.ThreadingTCPServer(("127.0.0.1", 0), Fixture) as echo:
        echo.daemon_threads = True
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        run(Path(home), echo)
