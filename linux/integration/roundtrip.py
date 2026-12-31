#!/usr/bin/env python3
"""Unprivileged stages of roundtrip.sh. Only local CLI/IPC and offline SQLite fixtures."""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time


HOME = Path(os.environ["HOME"])
STATE = HOME / "state/flow"
CONTROL = HOME / "flow/control.sock"
MANIFEST = HOME / "fixture.json"
POLICY = {"rules": [{"domain": "roundtrip.example", "action": "block"}], "fallback": "proxy"}
ROWS = [("fixture0", 641, 51), ("fixture1", 73, 29)]
GROUP = "roundtrip"
OLD_USED = 971
GROUP_USED = 19
NEW_USED = OLD_USED + GROUP_USED


def cli(*args, text="", probe=False):
    p = subprocess.run(["/usr/bin/flowctl", "--json", *map(str, args)], input=text,
                       text=True, capture_output=True, timeout=30)
    if probe:
        return p
    assert p.returncode == 0, (args, p.returncode, p.stderr)
    return json.loads(p.stdout)


@contextmanager
def service(minor, rollback=False):
    # A previous process may leave a stale socket. Require a live status reply.
    p = subprocess.Popen(["/usr/libexec/flow/flowd"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 30
        while p.poll() is None:
            if CONTROL.is_socket():
                reply = cli("status", probe=True)
                if reply.returncode == 0:
                    state = json.loads(reply.stdout)
                    assert state["phase"] == "offline", state["phase"]
                    assert (state["ipc"]["major"], state["ipc"]["minor"]) == (1, minor)
                    yield state
                    assert cli("status")["phase"] == "offline"
                    return
            if time.monotonic() >= deadline:
                raise AssertionError("flowd did not answer status")
            time.sleep(0.05)
        error = p.stderr.read().strip()
        # A crash, loader failure or unrelated startup problem is not a safe refusal.
        if rollback and p.returncode == 1 and error in (
                "flowd: budget_unavailable", "flowd: settings_unavailable",
                "flowd: history_unavailable", "flowd: unsupported_schema"):
            print("ROLLBACK: old service refused startup:", error)
            yield None
            return
        raise AssertionError(("flowd exited", p.returncode, error))
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
                raise
            assert p.returncode == 0, (p.returncode, p.stderr.read())
        p.stderr.close()


def private(path):
    st = path.lstat()
    assert path.is_file() and not path.is_symlink() and st.st_uid == os.getuid()
    assert not st.st_mode & 0o077 and st.st_nlink == 1, path.name
    return path


@contextmanager
def database(name, write=False):
    path = private(STATE / name)
    mode = "rw" if write else "ro"
    with closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True)) as db:
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], name
        with db:
            yield db


def seed(fixture, index):
    # Only after a clean daemon shutdown. Never create or replace a missing ledger.
    day = fixture["day"]
    with database("quota.sqlite", write=True) as db:
        schema = db.execute("PRAGMA user_version").fetchone()[0]
        if index == 0:
            assert schema in (0, 1), schema
            fixture["schema"] = schema
            assert db.execute("SELECT used FROM daily WHERE day=?", (day,)).fetchall() in ([], [(0,)])
            db.execute("INSERT INTO daily(day,used) VALUES(?,?) ON CONFLICT(day) "
                       "DO UPDATE SET used=excluded.used", (day, OLD_USED))
        else:
            assert schema == 2
            assert db.execute("UPDATE daily SET used=used+? WHERE day=? AND used=?",
                              (GROUP_USED, day, OLD_USED)).rowcount == 1
            db.execute("INSERT INTO group_daily(name,day,used) VALUES(?,?,?)",
                       (GROUP, day, GROUP_USED))
    name, rx, tx = ROWS[index]
    with database("history.sqlite", write=True) as db:
        db.execute("INSERT INTO traffic(name,minute,rx,tx,mask) VALUES(?,?,?,?,3)",
                   (name, fixture["minute"], rx, tx))


def settings(data, fixture):
    assert data["monitor"] is False and data["revision"] == fixture["revision"]
    policy = data["policy"]
    rule, = policy["rules"]
    assert policy["fallback"] == "proxy" and rule["domain"] == "roundtrip.example"
    assert rule["action"] == "block"


def verify_disk(fixture, upgraded):
    assert int(time.time()) // 86400 == fixture["day"], "UTC day changed; repeat in fresh container"
    settings(json.loads(private(STATE / "settings-v1.json").read_text()), fixture)
    day = fixture["day"]
    with database("history.sqlite") as db:
        for name, rx, tx in ROWS[:2 if upgraded else 1]:
            assert db.execute("SELECT minute,rx,tx,mask FROM traffic WHERE name=?", (name,)
                              ).fetchall() == [(fixture["minute"], rx, tx, 3)], name
    with database("quota.sqlite") as db:
        version = 2 if upgraded else fixture["schema"]
        assert db.execute("PRAGMA user_version").fetchone() == (version,)
        assert db.execute("SELECT rate,quota,expires FROM policy WHERE id=1").fetchone() == (0, 1000, 0)
        assert db.execute("SELECT used FROM daily WHERE day=?", (day,)).fetchone() == (
            NEW_USED if upgraded else OLD_USED,)
        if upgraded:
            assert db.execute("SELECT name,rate,quota,expires,upload_rate,period FROM group_policy"
                              ).fetchall() == [(GROUP, 0, 130, 0, 0, "day")]
            assert db.execute("SELECT name,day,used FROM group_daily").fetchall() == [(GROUP, day, GROUP_USED)]
    if upgraded:
        private(STATE / "quota-v2.ready")
        with database(f"quota-before-v{fixture['schema'] + 1}.sqlite") as db:
            assert db.execute("PRAGMA user_version").fetchone() == (fixture["schema"],)
            assert db.execute("SELECT used FROM daily WHERE day=?", (day,)).fetchone() == (OLD_USED,)


def check_limit(limit, used, quota=1000):
    assert (limit["rate"], limit["quota"], limit["expires"], limit["used"]) == (0, quota, 0, used)


def verify_new(fixture, complete):
    with service(5) as state:
        settings(state, fixture)
        check_limit(state["limit"], NEW_USED if complete else OLD_USED)
        assert state["limit"]["period"] == "day" and state["limit"]["upload_rate"] == 0
        for name, rx, tx in ROWS[:2 if complete else 1]:
            row, = cli("history", "1h", name)["history"]
            assert (row["rx"], row["tx"], row["samples"]) == (rx, tx, 2)
        if complete:
            check_limit(state["group_limits"][GROUP], GROUP_USED, 130)
        else:
            assert state["group_limits"] == {}
            check_limit(cli("group-limit", GROUP, 0, 130)["group_limits"][GROUP], 0, 130)


def rollback():
    with service(2, rollback=True) as state:
        if state is None:
            return
        # IPC 1.2 only. The same-value probe cannot intentionally grant more credit.
        limit = state.get("limit")
        if limit is not None:
            check_limit(limit, NEW_USED)
        probe = cli("limit", 0, 1000, probe=True)
        if probe.returncode == 0:
            assert limit is not None, "old service accepted a write with no visible budget"
            check_limit(cli("status")["limit"], NEW_USED)
            print("ROLLBACK: offline IPC 1.2 accepted the same global limit; group enforcement untested")
        else:
            assert probe.returncode > 0 and any(code in probe.stderr for code in (
                "budget_unavailable", "settings_unavailable", "limit_not_saved", "recovery_only"
            )), (probe.returncode, probe.stderr)
            print("ROLLBACK: offline IPC 1.2 refused the global limit write:", probe.stderr.strip())


def run(stage):
    if not (__debug__ and os.getuid() == os.geteuid() == 10001 and Path("/.dockerenv").is_file()
            and os.listdir("/sys/class/net") == ["lo"] and HOME.parent == Path("/tmp")
            and HOME.name.startswith("flow-roundtrip.") and not HOME.is_symlink()
            and HOME.stat().st_uid == os.getuid() and HOME.stat().st_mode & 0o777 == 0o700):
        raise SystemExit("use roundtrip.sh in a fresh offline Docker container")
    os.umask(0o077)
    os.environ.update(XDG_RUNTIME_DIR=str(HOME), XDG_STATE_HOME=str(HOME / "state"))
    if stage == "preflight":
        assert not any(HOME.iterdir())
        return
    if stage == "initial":
        assert not any(HOME.iterdir())
        with service(2):
            current = cli("monitor", "off")
            saved = cli("apply", current["revision"], text=json.dumps(POLICY))
            check_limit(cli("limit", 0, 1000)["limit"], 0)
        now = int(time.time())
        fixture = {"day": now // 86400, "minute": now // 60 * 60 - 60, "revision": saved["revision"]}
        seed(fixture, 0)
        MANIFEST.write_text(json.dumps(fixture))
        verify_disk(fixture, False)
        with service(2) as old:
            check_limit(old["limit"], OLD_USED)
        verify_disk(fixture, False)
        print("Initial quota schema:", fixture["schema"])
        return
    fixture = json.loads(private(MANIFEST).read_text())
    verify_disk(fixture, stage != "upgrade")
    if stage == "upgrade":
        verify_new(fixture, False)
        seed(fixture, 1)
        verify_disk(fixture, True)
        verify_new(fixture, True)
    elif stage == "rollback":
        rollback()
    elif stage == "return":
        verify_new(fixture, True)
    elif stage != "removed":
        raise SystemExit("unknown stage")
    verify_disk(fixture, True)
    print(f"PASS: {stage}, global {NEW_USED}/1000, group {GROUP_USED}/130, both history rows and settings")


if __name__ == "__main__":
    run(sys.argv[1])
