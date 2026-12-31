#!/usr/bin/env python3
"""Migrate pre-release Linux fixtures. Never touch an installed user's state."""
import json
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import tempfile
import threading
import time

import proxy


def legacy(directory):
    directory.mkdir(mode=0o700, parents=True)
    (directory / "settings-v1.json").write_text(json.dumps({
        "version": 1, "revision": 42, "monitor": True, "selected": 0, "wallet_ref": None,
        "policy": {"rules": [{"domain": "blocked.example", "action": "block"}], "fallback": "proxy"}}))
    today = int(time.time()) // 86400
    with sqlite3.connect(directory / "quota.sqlite") as db:
        db.executescript("""
            CREATE TABLE policy(id INTEGER PRIMARY KEY CHECK(id=1), rate INTEGER NOT NULL,
                quota INTEGER NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE daily(day INTEGER PRIMARY KEY, used INTEGER NOT NULL);
            INSERT INTO policy VALUES(1,0,1000,0);
        """)
        db.execute("INSERT INTO daily VALUES(?,971)", (today,))
    db.close()
    with sqlite3.connect(directory / "history.sqlite") as db:
        db.executescript("""
            CREATE TABLE traffic(name TEXT NOT NULL,minute INTEGER NOT NULL,rx INTEGER NOT NULL,
                tx INTEGER NOT NULL, mask INTEGER NOT NULL,PRIMARY KEY(name,minute)) WITHOUT ROWID;
            CREATE INDEX retention ON traffic(minute);
        """)
        for key in ["", "legacy0"]:
            db.execute("INSERT INTO traffic VALUES(?,?,641,51,3)", (key, int(time.time()) // 60 * 60 - 60))
    db.close()


def seed_v1(directory, today):
    with sqlite3.connect(directory / "quota.sqlite") as db:
        db.executescript("""
            CREATE TABLE app_policy(app TEXT PRIMARY KEY, rate INTEGER NOT NULL,
                quota INTEGER NOT NULL, expires INTEGER NOT NULL) WITHOUT ROWID;
            CREATE TABLE app_daily(app TEXT NOT NULL, day INTEGER NOT NULL,
                used INTEGER NOT NULL, PRIMARY KEY(app,day)) WITHOUT ROWID;
            ALTER TABLE policy ADD COLUMN upload_rate INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE policy ADD COLUMN period TEXT NOT NULL DEFAULT 'day';
            ALTER TABLE app_policy ADD COLUMN upload_rate INTEGER NOT NULL DEFAULT 0;
            ALTER TABLE app_policy ADD COLUMN period TEXT NOT NULL DEFAULT 'day';
            INSERT INTO app_policy VALUES('/opt/legacy',0,1500,0,500,'month');
            PRAGMA user_version=1;
        """)
        db.execute("INSERT INTO app_daily VALUES('/opt/legacy',?,1001)", (today,))
    db.close()
    (directory / "quota-v1.ready").touch(mode=0o600)


def run(folder, fixture, previous):
    os.umask(0o077)
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    directory = folder / "state/flow"
    legacy(directory)
    if previous:
        seed_v1(directory, int(time.time()) // 86400)
    ledger = directory / "quota.sqlite"
    backup = directory / f"quota-before-v{previous + 1}.sqlite"
    url = f"socks5://127.0.0.1:{fixture.server_address[1]}#Synthetic"
    with socket.socket() as test:
        test.bind(("127.0.0.1", 0))
        port = test.getsockname()[1]
    daemon = proxy.startup(folder)
    try:
        state = proxy.until("offline")
        assert state["revision"] == 42 and not state["archive_apps"]
        assert state["policy"]["rules"][0]["action"] == "block"
        assert state["limit"]["used"] == 971 and state["limit"]["period"] == "day"
        assert state["limit"]["quota"] == 1000 and state["limit"]["upload_rate"] == 0
        assert state["group_limits"] == {}
        assert (directory / "quota-v2.ready").stat().st_mode & 0o777 == 0o600
        if previous:
            app = state["app_limits"]["/opt/legacy"]
            assert (app["used"], app["quota"], app["upload_rate"], app["period"]) == (1001, 1500, 500, "month")
        assert backup.stat().st_mode & 0o777 == 0o600
        with sqlite3.connect(backup.as_uri() + "?mode=ro", uri=True) as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == previous
            assert db.execute("SELECT used FROM daily").fetchall() == [(971,)]
            if previous:
                assert db.execute("SELECT used FROM app_daily").fetchall() == [(1001,)]
        db.close()
        rows = proxy.control("history", "1h", "legacy0")["history"]
        assert len(rows) == 1 and (rows[0]["rx"], rows[0]["tx"], rows[0]["samples"]) == (641, 51, 2)
        proxy.control("import", text=url)
        proxy.control("connect", "proxy", port)
        proxy.until("proxy")
        with proxy.connect(port) as client:
            client.sendall(b"test")
            assert proxy.exact(client, 4) == b"test"
        proxy.control("disconnect")
        assert proxy.until("offline")["limit"]["used"] == 979
        proxy.control("group-limit", "persist", 0, 130)
    finally:
        proxy.shutdown(daemon)
    # The earlier opening statement cannot ignore an unsupported quota field.
    with sqlite3.connect(ledger) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 2
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        try:
            db.execute("INSERT OR IGNORE INTO policy VALUES(1,0,0,0)")
        except sqlite3.OperationalError:
            pass
        else:
            raise AssertionError("an incompatible old writer accepted the upgraded policy")
    db.close()
    preserved = directory / "current"
    ledger.rename(preserved)
    for data in [None, b"", backup.read_bytes(), b"broken"]:
        if data is not None:
            ledger.write_bytes(data)
        daemon = proxy.startup(folder)
        try:
            assert not proxy.control("doctor")["service"]["budget"]
            proxy.control("import", text=url)
            proxy.control("connect", "proxy", port, error="budget_unavailable")
            assert proxy.control("status")["phase"] == "offline"
        finally:
            proxy.shutdown(daemon)
        if data is None:
            assert not ledger.exists()
        else:
            assert ledger.read_bytes() == data
    preserved.replace(ledger)
    daemon = proxy.startup(folder)
    try:
        assert proxy.until("offline")["limit"]["used"] == 979
        assert proxy.control("status")["group_limits"]["persist"]["quota"] == 130
    finally:
        proxy.shutdown(daemon)
    print(f"PASS: schema {previous}→2 with private snapshot; missing, truncated, old and malformed quota fail closed")


if __name__ == "__main__":
    assert __debug__ and os.geteuid() and Path("/.dockerenv").is_file()
    assert os.listdir("/sys/class/net") == ["lo"]
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), proxy.Fixture) as echo:
        echo.daemon_threads = True
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        for previous in [0, 1]:
            with tempfile.TemporaryDirectory() as home:
                run(Path(home), echo, previous)
