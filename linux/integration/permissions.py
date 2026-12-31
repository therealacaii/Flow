#!/usr/bin/env python3
"""Root entry point for the disposable, networkless installed-package container."""
import ctypes
import os
from pathlib import Path
import pwd
import socket
import socketserver
import tempfile
import threading

import proxy


def drop(uid):
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)
    assert os.getresuid() == (uid, uid, uid)


def denied(operation):
    try:
        operation()
    except PermissionError:
        return
    raise AssertionError("foreign UID unexpectedly gained access")


def foreign_user(folder):
    directory = folder / "flow"
    denied(lambda: os.listdir(directory))
    denied((directory / "control.sock").stat)
    denied(lambda: proxy.frame(folder, {"major": 1, "id": 771,
                                       "body": {"op": "monitor", "enabled": False}}))


def check_limit(echo):
    executable = os.readlink("/proc/self/exe")
    # PR_SET_DUMPABLE=0 makes /proc/<pid>/fd and exe inaccessible to flowd
    # while the TCP client still belongs to the same UID as the daemon.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(4, 0, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_DUMPABLE failed")
    assert libc.prctl(3, 0, 0, 0, 0) == 0  # PR_GET_DUMPABLE
    proxy.control("import", text=f"socks5://127.0.0.1:{echo.server_address[1]}#Loopback")
    with socket.socket() as test:
        test.bind(("127.0.0.1", 0))
        port = test.getsockname()[1]
    proxy.control("connect", "proxy", port)
    proxy.until("proxy")
    with proxy.connect(port) as client:
        client.sendall(b"ok")
        assert proxy.exact(client, 2) == b"ok"
    baseline = proxy.control("status")
    assert baseline["app_identity_missing"] and baseline["applications"][""]["connections"] == 1
    proxy.control("disconnect")
    proxy.until("offline")

    limited = proxy.control("app-limit", executable, 0, 1024)
    assert limited["app_limits"][executable]["quota"] == 1024
    proxy.control("connect", "proxy", port)
    proxy.until("proxy")
    for http in (False, True):
        with proxy.connect(port, http=http, blocked=True) as client:
            assert not client.recv(1)
    state = proxy.control("status")
    usage = state["applications"][""]
    assert state["app_identity_missing"] and usage["rejected"] == 2
    assert usage["connections"] == usage["rx"] == usage["tx"] == 0
    assert state["app_limits"][executable]["used"] == 0
    proxy.control("disconnect")
    proxy.until("offline")


def main():
    if not (__debug__ and os.geteuid() == 0 and Path("/.dockerenv").is_file()
            and os.listdir("/sys/class/net") == ["lo"] and pwd.getpwnam("flowtest").pw_uid == 10001):
        raise SystemExit("requires root in disposable Docker --network none with flowtest UID 10001")
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        folder = Path(tmp)
        os.chown(folder, 10001, 10001)
        # Split before starting threads. Neither branch retains root privileges.
        read_fd, write_fd = os.pipe()
        peer = os.fork()
        if peer == 0:
            os.close(write_fd)
            try:
                drop(10002)
                if os.read(read_fd, 1) != b"1":
                    os._exit(2)
                foreign_user(folder)
            except BaseException:
                os._exit(1)
            os._exit(0)
        os.close(read_fd)
        drop(10001)
        os.environ.update(HOME=tmp, XDG_RUNTIME_DIR=tmp, XDG_STATE_HOME=str(folder / "state"))
        with os.fdopen(write_fd, "wb", buffering=0) as ready:
            daemon = proxy.startup(folder)
            try:
                for path, mode in ((folder / "flow", 0o700), (folder / "flow/control.sock", 0o600)):
                    info = path.stat()
                    assert info.st_uid == 10001 and info.st_mode & 0o777 == mode
                assert proxy.control("status")["monitor"]
                ready.write(b"1")
                assert os.waitpid(peer, 0)[1] == 0, "foreign UID isolation check failed"
                assert proxy.control("status")["monitor"]
                with socketserver.ThreadingTCPServer(("127.0.0.1", 0), proxy.Fixture) as echo:
                    echo.daemon_threads = True
                    threading.Thread(target=echo.serve_forever, daemon=True).start()
                    try:
                        check_limit(echo)
                    finally:
                        echo.shutdown()
            finally:
                proxy.shutdown(daemon)
    print("PASS: foreign UID denied, active application limit blocks unattributed TCP")


if __name__ == "__main__":
    main()
