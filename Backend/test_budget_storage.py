import fcntl
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from relay import Budget, Rule
from service import QUOTA_READ_ERROR, main


class ServiceStartupTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.path = self.root / "budget.sqlite3"
        self.lock = self.path.with_suffix(".lock")

    def events(self, commands=b""):
        result = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("service.py")),
                                 "--state", str(self.path)], input=commands + b'{"op":"stop"}\n',
                                capture_output=True, timeout=5)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertNotIn(os.fsencode(self.root), result.stdout)
        return [json.loads(line) for line in result.stdout.splitlines()]

    def rejected(self, message=QUOTA_READ_ERROR):
        self.assertEqual(self.events(), [dict(event="status", state="error", message=message)])
        self.assertFalse(self.path.exists())
        self.assertFalse(Path(str(self.path) + ".initialized").exists())

    def test_bad_directory_and_symlink(self):
        target = self.root / "target"
        target.mkdir()
        parent = self.root / "state"
        self.path = parent / self.path.name
        parent.touch()
        self.rejected()
        parent.rename(self.root / "saved")
        parent.symlink_to(target)
        self.rejected()
        self.assertFalse(list(target.iterdir()))

    def test_unusual_lock(self):
        target = self.root / "target"
        target.touch(mode=0o600)

        def public_lock():
            self.lock.touch()
            self.lock.chmod(0o666)

        for name, create in {
                "directory": self.lock.mkdir, "symlink": lambda: self.lock.symlink_to(target),
                "hardlink": lambda: self.lock.hardlink_to(target), "fifo": lambda: os.mkfifo(self.lock),
                "nonempty": lambda: self.lock.write_bytes(b"unexpected"), "public": public_lock}.items():
            with self.subTest(name=name):
                create()
                self.rejected()
                self.lock.rename(self.root / name)
        self.assertEqual(target.read_bytes(), b"")

    def test_lock_replaced_during_acquisition(self):
        self.lock.touch(mode=0o600)
        flock = fcntl.flock

        def replace(fd, flags):
            flock(fd, flags)
            self.lock.rename(self.root / "old")
            self.lock.touch(mode=0o600)

        with patch("service.fcntl.flock", replace), patch("service.send") as send, \
                patch("service.Control") as control:
            main(self.path)
            control.assert_not_called()
            send.assert_called_once_with(dict(event="status", state="error", message=QUOTA_READ_ERROR))

    def test_busy_then_released(self):
        self.lock.touch(mode=0o600)
        with self.lock.open("r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.rejected("Управление сетью уже запущено.")
        self.assertEqual([e["state"] for e in self.events()], ["ready", "stopped"])
        self.assertEqual(stat.S_IMODE(self.lock.stat().st_mode), 0o600)

    def test_unexpected_old_lock_permissions_need_review(self):
        self.lock.touch(mode=0o600)
        self.lock.chmod(0o644)
        self.rejected()
        self.assertEqual(stat.S_IMODE(self.lock.stat().st_mode), 0o644)

    def test_denied_lock_and_flock_are_not_contention(self):
        for name in ("service.os.open", "service.fcntl.flock"):
            with self.subTest(name=name), patch(name, side_effect=PermissionError(str(self.root))), \
                    patch("service.send") as send, patch("service.Control") as control:
                main(self.path)
                control.assert_not_called()
                send.assert_called_once_with(dict(event="status", state="error", message=QUOTA_READ_ERROR))

    def test_read_only_store(self):
        Budget(self.path).db.close()
        self.path.chmod(0o400)
        self.assertEqual(self.events(), [dict(event="status", state="error", message=QUOTA_READ_ERROR)])

    def test_invalid_commands_keep_revision_and_public_validation(self):
        commands = (b'{"op":"rules","revision":4,"rules":[{}]}\n'
                    b'{"op":"rules","revision":5,"rules":[{"id":"","appPath":"/Test.app"}]}\n')
        ready, bad, invalid, stopped = self.events(commands)
        self.assertEqual((ready["state"], stopped["state"]), ("ready", "stopped"))
        self.assertEqual(bad, dict(event="ruleError", revision=4, message="Сетевой модуль отклонил правило."))
        self.assertEqual(invalid, dict(event="ruleError", revision=5, message="Некорректный идентификатор правила."))


class BudgetStorageTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "budget.sqlite3"
        self.marker = Path(str(self.path) + ".initialized")
        self.rule = Rule.parse(dict(id="fixture", appPath="/Fixture.app", quotaBytes=1000))
        clock = patch("relay.time.time", return_value=1700000000)
        clock.start()
        self.addCleanup(clock.stop)

    def spend(self):
        budget = Budget(self.path)
        with closing(budget.db):
            budget.charge(self.rule, 120)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT used FROM usage").fetchall(), [(120,)])

    def reject(self):
        with self.assertRaises(sqlite3.Error):
            Budget(self.path).db.close()

    def test_missing_after_commit_fails_before_ready(self):
        self.spend()
        self.path.rename(self.path.with_suffix(".saved"))
        result = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("service.py")),
                                 "--state", str(self.path)], input=b'{"op":"stop"}\n',
                                capture_output=True, timeout=5)
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        self.assertEqual([json.loads(line) for line in result.stdout.splitlines()],
                         [dict(event="status", state="error", message=QUOTA_READ_ERROR)])
        self.assertFalse(self.path.exists())

    def test_truncated_after_commit(self):
        self.spend()
        self.path.write_bytes(b"")
        self.reject()
        self.assertEqual(self.path.stat().st_size, 0)

    def test_committed_spend_survives_abrupt_exit_without_wal(self):
        self.spend()
        src = Path(__file__).resolve().parent
        program = """
import os, sys
sys.path.insert(0, sys.argv[1])
from relay import Budget, Rule
budget = Budget(sys.argv[2])
rule = Rule.parse(dict(id="fixture", appPath="/Fixture.app", quotaBytes=1000))
import relay
relay.time.time = lambda: 1700000000
assert budget.current(rule).used == 120
budget.charge(rule, 70)
assert budget.current(rule).used == 190
os._exit(0)
"""
        subprocess.run([sys.executable, "-IB", "-c", program, src, self.path], check=True, timeout=10)
        for suffix in ("-wal", "-shm"):
            side = Path(str(self.path) + suffix)
            if side.exists():
                side.rename(Path(str(side) + ".saved"))
        budget = Budget(self.path)
        with closing(budget.db):
            self.assertEqual(budget.current(self.rule).used, 190)
            self.assertEqual(budget.db.execute("PRAGMA journal_mode").fetchone(), ("delete",))
            self.assertEqual(budget.db.execute("PRAGMA synchronous").fetchone(), (3,))

    def test_upgrade_recovers_previous_wal_before_switching(self):
        self.spend()
        # Emulate the previous writer exiting without closing SQLite.
        program = """
import sqlite3, os, sys
db = sqlite3.connect(sys.argv[1])
assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
with db:
    db.execute("UPDATE usage SET used=199")
os._exit(0)
"""
        subprocess.run([sys.executable, "-IB", "-c", program, self.path], check=True, timeout=10)
        self.assertGreater(Path(str(self.path) + "-wal").stat().st_size, 0)
        budget = Budget(self.path)
        with closing(budget.db):
            self.assertEqual(budget.current(self.rule).used, 199)
            self.assertEqual(budget.db.execute("PRAGMA journal_mode").fetchone(), ("delete",))

    def test_extra_trigger_rejected_on_reopen(self):
        self.spend()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TRIGGER unexpected AFTER UPDATE ON usage BEGIN SELECT 1; END")
        self.reject()

    def test_dropped_table_is_not_recreated(self):
        self.spend()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("DROP TABLE usage")
        self.reject()

    def test_existing_empty_file_and_orphan_journal(self):
        self.path.touch()
        self.reject()
        self.path.rename(Path(str(self.path) + "-wal"))
        self.reject()
        self.assertFalse(self.path.exists())
        self.assertFalse(self.marker.exists())

    def test_database_replaced_with_valid_empty_store(self):
        self.spend()
        other = self.path.with_suffix(".other")
        Budget(other).db.close()
        self.path.rename(self.path.with_suffix(".saved"))
        other.rename(self.path)
        self.reject()

    def test_database_symlink(self):
        self.spend()
        target = self.path.rename(self.path.with_suffix(".saved"))
        self.path.symlink_to(target)
        self.reject()

    def test_truncated_marker(self):
        self.spend()
        self.marker.write_bytes(b"")
        self.reject()

    def test_missing_while_cached(self):
        self.spend()
        budget = Budget(self.path)
        with closing(budget.db):
            item = budget.current(self.rule)
            self.path.rename(self.path.with_suffix(".saved"))
            with self.assertRaises(sqlite3.Error):
                budget.charge(self.rule, 20, item)
            self.assertEqual(item.used, 120)

    def test_corrupt_header(self):
        self.spend()
        with self.path.open("r+b") as db:
            db.write(b"broken")
        self.reject()

    def test_invalid_before_cache_load(self):
        self.spend()
        budget = Budget(self.path)
        with closing(budget.db):
            for value in (-1, 1.5, "invalid", b"bytes"):
                with self.subTest(value=value), budget.db:
                    budget.db.execute("UPDATE usage SET used=?", (value,))
                    with self.assertRaises(sqlite3.Error):
                        budget.current(self.rule)
                    self.assertFalse(budget.rows)

    def test_invalid_after_cache_load(self):
        self.spend()
        budget = Budget(self.path)
        with closing(budget.db):
            item = budget.current(self.rule)
            with budget.db:
                budget.db.execute("UPDATE usage SET used=-1")
            with self.assertRaises(sqlite3.Error):
                budget.charge(self.rule, 20, item)
            self.assertEqual(item.used, 120)

    def test_legacy_validation_precedes_marker_and_preserves_rollback(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE usage (id TEXT, period TEXT, day TEXT, "
                       "used INTEGER NOT NULL, PRIMARY KEY (id,period,day))")
            db.execute("INSERT INTO usage VALUES ('fixture','day','2020-01-01',-1)")
        self.reject()
        self.assertFalse(self.marker.exists())
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE usage SET used=120")
        Budget(self.path).db.close()
        self.assertEqual(stat.S_IMODE(self.marker.stat().st_mode), 0o600)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute("SELECT used FROM usage").fetchone(), (120,))
            db.execute("UPDATE usage SET used=140")
        Budget(self.path).db.close()

    def test_marker_symlink(self):
        target = self.path.with_suffix(".target")
        target.touch()
        self.marker.symlink_to(target)
        self.reject()
        self.assertFalse(self.path.exists())
        self.assertEqual(target.stat().st_size, 0)

    def test_memory(self):
        budget = Budget(":memory:")
        with closing(budget.db):
            budget.charge(self.rule, 120)
            self.assertEqual(budget.current(self.rule).used, 120)
