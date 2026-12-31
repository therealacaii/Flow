#!/usr/bin/env python3
"""Verify opt-in payload recording without reading a user's traffic."""
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import sqlite3
import subprocess
import tempfile
import threading
import time

import proxy


def wait_live(expected, app=None):
    """Echo can wake the client before the relay publishes either direction."""
    deadline = time.monotonic() + 3
    target = (expected, expected)
    detail = f"expected={target} samples=0"
    while (remaining := deadline - time.monotonic()) > 0:
        # Bound each status call by the same deadline, including a stalled CLI.
        try:
            result = subprocess.run([proxy.CTL, "--json", "status"], input="",
                                    capture_output=True, text=True, timeout=remaining)
        except subprocess.TimeoutExpired:
            break
        assert result.returncode == 0, f"status exit={result.returncode} {detail}"
        rows = json.loads(result.stdout)["applications"]
        counts = {name: (row["rx"], row["tx"]) for name, row in rows.items()}
        if app is None:
            app = next((name for name, pair in counts.items() if name and any(pair)), None)
        own = counts.get(app, (0, 0))
        unknown = counts.get("", (0, 0))
        total = tuple(sum(pair[i] for pair in counts.values()) for i in (0, 1))
        detail = f"expected={target} app={own} total={total} unknown={unknown}"
        assert unknown == (0, 0) and total == own and max(total) <= expected, detail
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if own == target:
            return app
        time.sleep(min(0.01, remaining))
    raise AssertionError(f"live counters timed out: {detail}")


def report(path=None):
    args = ["history", "1h", "--apps"]
    if path:
        args.append(path)
    state = proxy.control(*args)
    assert state["history_layer"] == "payload"
    assert state["previous_history"] == []
    assert not state["archive_gap"], "coverage or persistence error"
    return tuple(sum(r[key] for r in state["history"]) for key in ("rx", "tx"))


def consecutive_sessions(folder, fixture):
    """Keep the final transfer unobserved by the CLI until after shutdown."""
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    daemon = proxy.startup(folder)
    try:
        proxy.control("import", text=f"socks5://127.0.0.1:{fixture.server_address[1]}#Sessions")
        proxy.control("archive-apps", "on", "--confirm")
        app = None
        for index, data in enumerate((b"phase-1", b"phase-02")):
            with socket.socket() as test:
                test.bind(("127.0.0.1", 0))
                port = test.getsockname()[1]
            proxy.control("connect", "proxy", port)
            proxy.until("proxy")
            with proxy.connect(port) as client:
                client.sendall(data)
                assert proxy.exact(client, len(data)) == data
                if index == 0:
                    app = wait_live(7)
                    proxy.control("disconnect")
                    proxy.until("offline")
                    assert report(app) == report() == (7, 7)
                else:
                    proxy.shutdown(daemon)
        daemon = proxy.startup(folder)
        assert proxy.until("offline")["payload_apps"] == [app]
        assert report(app) == report() == (15, 15)
    finally:
        if daemon.poll() is None:
            proxy.shutdown(daemon)
    print("PASS: consecutive proxy sessions and final SIGTERM preserve both directions")


def ranges(folder, archive, app):
    status = proxy.control("status")
    assert status["ipc"]["major"] == 1 and status["ipc"]["minor"] >= 5
    assert status["capabilities"]["history_range"] is True
    for period, length in (("15m", 900), ("1h", 3600), ("24h", 86400),
                           ("7d", 604800), ("30d", 2592000)):
        state = proxy.control("history", period, "--apps", app)
        assert state["history_end"] - state["history_start"] == length
        assert state["history_bucket"] == (60 if length <= 86400 else 3600)
        assert state["history_comparable"] == (length <= 1296000)
        assert state["previous_history"] == []
        assert sum(row["tx"] for row in state["history"]) == 15
    today = proxy.control("history", "today", "--apps")
    local_date = time.localtime(today["history_end"] - 1)[:3]
    assert time.localtime(today["history_start"])[:3] == local_date
    assert time.localtime(today["history_start"] - 60)[:3] != local_date
    assert today["history_start"] % 60 == today["history_end"] % 60 == 0
    end = int(time.time()) // 60 * 60 + 60
    selected = proxy.control("history", "range", end - 3600, end, "--apps", app)
    assert selected["history_layer"] == "payload"
    assert sum(row["rx"] for row in selected["history"]) == 15

    start = end // 3600 * 3600 - 3 * 86400 + 17 * 60
    length = 86400 + 17 * 60
    with sqlite3.connect(archive) as db:
        db.executemany("INSERT INTO traffic VALUES('lab0', ?, ?, 0, 1)", [
            (start - length - 60, 1000), (start - length, 1), (start - 60, 2),
            (start, 4), (start + 3540, 8), (start + length - 60, 16), (start + length, 2000)])
    db.close()
    state = proxy.control("history", "range", start, start + length, "lab0")
    assert state["history_layer"] == "interface" and state["history_comparable"]
    assert (state["history_start"], state["history_end"], state["history_bucket"]) == (
        start, start + length, 3600)
    assert [(r["time"], r["rx"]) for r in state["history"]] == [(start, 12), (start + 86400, 16)]
    assert [r["rx"] for r in state["previous_history"]] == [1, 2]
    stale = proxy.control("history", "range", end - 25 * 86400, end - 18 * 86400)
    assert not stale["history_comparable"] and stale["previous_history"] == []
    for invalid in ({"seconds": 0}, {"seconds": 61}, {"seconds": 2592060},
                    {"end": end - 1}, {"end": end + 86400}, {"end": end - 2592000},
                    {"end": 0}, {"end": 2**64 - 1}, {"seconds": 2**64 - 1},
                    {"payload": True, "interface": "lab0"}, {"payload": True, "app": "/a/../b"}):
        body = {"op": "history", "seconds": 60, **invalid}
        assert proxy.frame(folder, {"major": 1, "id": 310, "body": body}) == {"Err": "invalid_period"}
    print("PASS: history periods, explicit ranges, separate bucket grids and retention")


def bar(stream, phase):
    for _ in range(10):
        assert select.select([stream], [], [], 5)[0]
        value = json.loads(stream.readline())
        assert set(value) == {"class", "text", "tooltip"}
        assert "Private" not in repr(value) and "example" not in repr(value)
        if value["class"] == phase:
            return
    raise AssertionError("Waybar missed a state change")


def run(folder, fixture):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    daemon = proxy.startup(folder)
    try:
        with socket.socket() as test:
            test.bind(("127.0.0.1", 0))
            port = test.getsockname()[1]
        state = proxy.control("import", text=f"socks5://127.0.0.1:{fixture.server_address[1]}#Private")
        assert state["capabilities"]["payload_history"] and not state["archive_apps"]
        proxy.control("archive-apps", "on", error="invalid_command")
        with subprocess.Popen([proxy.CTL, "watch", "--format", "waybar"], stdout=subprocess.PIPE,
                              bufsize=0) as watcher:
            try:
                bar(watcher.stdout, "offline")
                proxy.control("connect", "proxy", port)
                proxy.until("proxy")
                bar(watcher.stdout, "proxy")
            finally:
                watcher.terminate()
                watcher.wait(timeout=5)

        with proxy.connect(port) as client:
            def echo(data):
                client.sendall(data)
                assert proxy.exact(client, len(data)) == data
            before = b"before"
            echo(before)
            live = len(before)
            app = wait_live(live)
            assert report() == report(app) == (0, 0)
            deadline = time.monotonic() + 8
            sample = b"rate sample" * 100
            while time.monotonic() < deadline:
                echo(sample)
                live += len(sample)
                rates = proxy.control("status").get("application_rates") or {}
                if rates.get(app, {}).get("rx_per_sec", 0) > 0 and rates[app]["tx_per_sec"] > 0:
                    break
                time.sleep(0.15)
            else:
                raise AssertionError("no per-application live traffic")
            wait_live(live, app)
            assert report(app) == (0, 0), "live measurements enabled the optional app archive"
            print("PASS: live upload and download rates with app history disabled")
            current = proxy.control("archive-apps", "on", "--confirm")
            assert current["archive_apps"]
            no_data = proxy.control("history", "1h", "--apps")
            assert no_data["history"] == [] and no_data["payload_apps"] == []
            with sqlite3.connect(folder / "state/flow/history.sqlite") as db:
                assert db.execute("SELECT COUNT(*) FROM payload_owner").fetchone()[0] == 0
            db.close()
            echo(b"first")
            wait_live(live + 5, app)
            assert report(app) == report() == (5, 5)
            echo(b"second")
            wait_live(live + 11, app)
            assert report() == report(app) == (11, 11)
            proxy.control("archive-apps", "off")
            echo(b"excluded")
            wait_live(live + 11 + len(b"excluded"), app)
            assert report() == (11, 11)
            print("PASS: live app and total bytes synchronized before history checks")
            proxy.control("archive-apps", "on", "--confirm")
            assert proxy.control("monitor", "off")["application_rates"] is None
            echo(b"monitor paused")
            resumed = proxy.control("monitor", "on")
            assert resumed["application_rates"] is None
            assert resumed["applications"] == {}
            echo(b"last")
            proxy.control("disconnect")
            proxy.until("offline")
        assert report(app) == report() == (15, 15)
        assert proxy.control("history", "1h")["history"] == [], "loopback counted as physical traffic"
        proxy.shutdown(daemon)
        daemon = proxy.startup(folder)
        state = proxy.until("offline")
        assert state["archive_apps"] and state["payload_apps"] == [app]
        assert report() == report(app) == (15, 15)
        assert report("/opt/unseen") == (0, 0)
        ranges(folder, folder / "state/flow/history.sqlite", app)
        print("PASS: optional app history, monitoring pause, distinct layers, durable totals and Waybar events")
        archive = folder / "state/flow/history.sqlite"
        proxy.control("import", text=f"socks5://127.0.0.1:{fixture.server_address[1]}#Demo")
        proxy.control("connect", "proxy", port)
        proxy.until("proxy")
        with sqlite3.connect(archive) as outside, proxy.connect(port) as client:
            outside.execute("BEGIN IMMEDIATE")
            try:
                echo(b"busy")
                wait_live(4, app)
                stale = proxy.control("history", "1h", "--apps")
                assert stale["archive_gap"], "storage failure reported as a successful write"
                assert sum(r["tx"] for r in stale["history"]) == 15
                assert proxy.control("status")["applications"][app]["tx"] == 4
                proxy.control("disconnect")
                proxy.until("offline", timeout=4)
            finally:
                outside.rollback()
        print("PASS: locked archive reports a gap, live totals and disconnect remain available")
        assert proxy.control("history", "1h", "--apps")["archive_gap"]
        assert proxy.control("history", "1h")["archive_gap"]
        # Neither a successful read nor its barrier can erase a failed write
        # from this daemon's final flush.
        daemon.terminate()
        assert daemon.wait(timeout=12) != 0
        assert daemon.stderr.read().strip() == "flowd: history_unavailable"
        daemon = proxy.startup(folder)
        assert proxy.control("status")["archive_gap"]
        proxy.control("import", text=f"socks5://127.0.0.1:{fixture.server_address[1]}#Final")
        proxy.control("connect", "proxy", port)
        proxy.until("proxy")
        with sqlite3.connect(archive) as outside, proxy.connect(port) as client:
            outside.execute("BEGIN IMMEDIATE")
            echo(b"final")
            daemon.terminate()
            assert daemon.wait(timeout=12) != 0
            assert daemon.stderr.read().strip() == "flowd: history_unavailable"
            outside.rollback()
        daemon = proxy.startup(folder)
        saved = proxy.control("history", "1h", "--apps")
        assert saved["archive_gap"] and sum(row["tx"] for row in saved["history"]) == 15
        print("PASS: no paths before opt-in or on idle deltas; final write failure survives restart")
    finally:
        if daemon.poll() is None:
            proxy.shutdown(daemon)


if __name__ == "__main__":
    assert __debug__ and os.geteuid() and Path("/.dockerenv").is_file()
    assert os.listdir("/sys/class/net") == ["lo"]
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), proxy.Fixture) as echo:
        echo.daemon_threads = True
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        for scenario in (run, consecutive_sessions):
            with tempfile.TemporaryDirectory() as home:
                scenario(Path(home), echo)
