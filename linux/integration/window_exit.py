#!/usr/bin/env python3
"""Verify an installed proxy session across a GTK crash and a normal panel close."""
import os
from pathlib import Path
import signal
import socket
import socketserver
import tempfile
import threading

import idle
import proxy


def verify(stream, home, service, state, engine, marker):
    idle.check(home, service, state, state["monitor"], engine)
    stream.sendall(marker)
    assert proxy.exact(stream, len(marker)) == marker


def run(home, display, upstream):
    env = dict(os.environ, HOME=str(home), XDG_RUNTIME_DIR=str(home), XDG_STATE_HOME=str(home / "state"),
               XDG_CONFIG_HOME=str(home / "config"), XDG_CACHE_HOME=str(home / "cache"),
               XDG_DATA_HOME=str(home / "data"), GTK_A11Y="none", LANGUAGE="en", GDK_BACKEND="x11",
               GSK_RENDERER="cairo", GSETTINGS_BACKEND="memory")
    with idle.daemon(home, env) as (service, _):
        idle.control(env, "import", text=f"socks5://127.0.0.1:{upstream}#Fixture")
        with socket.socket() as test:
            test.bind(("127.0.0.1", 0))
            port = test.getsockname()[1]
        idle.control(env, "connect", "proxy", port)
        # Use the same private home for the control probes, never the desktop bus of the host.
        os.environ.update(HOME=str(home), XDG_RUNTIME_DIR=str(home), XDG_STATE_HOME=str(home / "state"))
        state = proxy.until("proxy")
        engine = idle.child(service.pid)
        with proxy.connect(port) as stream:
            verify(stream, home, service, state, engine, b"before")
            with idle.process([idle.GUI], env) as (window, _):
                display.mapped(window)
                verify(stream, home, service, state, engine, b"window")
                window.kill()
                assert window.wait(timeout=12) == -signal.SIGKILL
            verify(stream, home, service, state, engine, b"after-crash")
            with idle.client(display, env, "panel"):
                verify(stream, home, service, state, engine, b"reopened")
            verify(stream, home, service, state, engine, b"after-close")
        idle.control(env, "disconnect")
        proxy.until("offline")


if __name__ == "__main__":
    idle.isolated()
    display = idle.Display()
    try:
        with tempfile.TemporaryDirectory() as work, socketserver.ThreadingTCPServer(
                ("127.0.0.1", 0), idle.Echo) as server:
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                run(Path(work), display, server.server_address[1])
            finally:
                server.shutdown()
    finally:
        display.close()
    print("PASS: live proxy socket, daemon, engine and generation survived a GTK crash, reopen and normal close")
