import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

from relay import Blocked, Budget, Policy, tcp_copy
from service import Control


class QuotaBatchTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name) / "usage.db"
        self.events = []
        with patch("relay.local_prefixes", return_value=set()):
            self.policy = Policy(self.path, self.events.append)
        self.db = self.policy.budget.db
        self.addCleanup(self.db.close)
        self.raw = dict(id="fixture", appPath=str(Path(root.name) / "Test.app"), quotaBytes=2000)
        self.rule, = self.policy.set_rules([self.raw])
        self.process = self.rule.path + "/Contents/MacOS/Test"
        self.policy.live = {asyncio.Future(): (self.process, True, "tcp") for _ in range(2)}
        self.trace = []
        self.db.set_trace_callback(self.trace.append)

    async def request(self, n, udp=True, direction="up"):
        try:
            return await self.policy.admit(self.process, True, direction, n, udp)
        except Blocked:
            return 0

    def reopened(self):
        budget = Budget(self.path)
        try:
            return budget.current(self.rule).used
        finally:
            budget.db.close()

    async def test_mixed_directions_and_whole_datagrams_share_one_commit(self):
        amounts = await asyncio.gather(self.request(1200), self.request(1200),
                                       self.request(1000, False, "down"), self.request(8))
        self.assertEqual(amounts, [1200, 0, 800, 0])
        self.assertEqual(self.trace.count("COMMIT"), 1)
        self.assertEqual(self.reopened(), 2000)

    async def test_tcp_writer_observes_committed_group_before_first_byte(self):
        balances = []
        writer = Mock()
        writer.drain = AsyncMock()
        writer.write.side_effect = lambda _: balances.append(self.reopened())

        async def copy(direction):
            source = Mock()
            source.read = AsyncMock(side_effect=[bytes(100), b""])
            await tcp_copy(source, writer, direction, self.process, True, self.policy)

        await asyncio.gather(copy("up"), copy("down"))
        self.assertEqual(balances, [200, 200])
        self.db.execute("PRAGMA query_only=ON")
        with self.assertRaises(Blocked):
            await copy("up")
        self.assertEqual(balances, [200, 200])

    async def test_control_stops_after_write_error(self):
        with patch("relay.local_prefixes", return_value=set()):
            control = Control(self.path.with_name("control.db"))
        control.policy.set_rules([self.raw])
        control.policy.budget.db.execute("PRAGMA query_only=ON")

        async def commands():
            with self.assertRaises(Blocked):
                await control.policy.admit(self.process, True, "up", 100, True)
            await asyncio.Event().wait()

        events = []
        with patch("service.send", events.append), patch.object(control, "commands", commands), \
             patch.object(asyncio.get_running_loop(), "add_signal_handler"):
            await asyncio.wait_for(control.run(), 2)
        self.assertEqual([e["state"] for e in events if e["event"] == "status"],
                         ["ready", "error", "stopped"])
        with self.assertRaises(sqlite3.ProgrammingError):
            control.policy.budget.db.execute("SELECT 1")

    async def test_bounded_groups_and_single_session_no_scheduling_delay(self):
        amounts = await asyncio.gather(*(self.request(10) for _ in range(33)))
        self.assertEqual(sum(amounts), 330)
        self.assertEqual(self.trace.count("COMMIT"), 3)
        self.policy.live.popitem()
        asyncio.get_running_loop().call_soon(self.policy.stop)
        self.assertEqual(await self.request(10), 10)
        self.assertEqual(self.reopened(), 340)

    async def test_failed_commit_rolls_back_and_stops_admission(self):
        self.policy.budget.charge(self.rule, 50)

        def deny_commit(action, arg, *_):
            if action == sqlite3.SQLITE_TRANSACTION and arg == "COMMIT":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        self.db.set_authorizer(deny_commit)
        amounts = await asyncio.gather(*(self.request(20) for _ in range(32)))
        self.assertEqual(sum(amounts), 0)
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.policy.budget.current(self.rule).used, 50)
        self.db.set_authorizer(None)
        self.assertEqual(await self.request(20), 0)
        self.assertEqual(self.reopened(), 50)
        self.assertEqual([e.get("state") for e in self.events if e["event"] == "status"], ["error"])

    async def test_single_session_write_failure_is_terminal(self):
        self.policy.live.popitem()
        self.db.execute("PRAGMA query_only=ON")
        self.assertEqual(await self.request(100), 0)
        self.db.execute("PRAGMA query_only=OFF")
        self.assertEqual(await self.request(100), 0)
        self.assertEqual(self.reopened(), 0)

    async def test_sqlite_full_preserves_prior_commit(self):
        self.policy.budget.charge(self.rule, 50)
        # Bound only this fixture's page count, without filling the volume.
        self.db.execute("CREATE TABLE padding (data BLOB)")
        self.db.execute("CREATE TRIGGER grow AFTER UPDATE ON usage BEGIN "
                        "INSERT INTO padding VALUES (zeroblob(1048576)); END")
        pages = self.db.execute("PRAGMA page_count").fetchone()[0]
        self.db.execute(f"PRAGMA max_page_count={pages}")
        with self.assertRaises(sqlite3.OperationalError) as fault:
            self.policy.budget.charge(self.rule, 10)
        self.assertEqual(fault.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
        self.assertEqual(await asyncio.gather(self.request(100), self.request(200)), [0, 0])
        self.assertTrue(self.policy.stopped)
        # Inspect the persisted balance before removing the fault injector.
        with self.assertRaises(sqlite3.DatabaseError):
            self.reopened()
        reader = sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)
        try:
            self.assertEqual(reader.execute("SELECT used FROM usage").fetchall(), [(50,)])
        finally:
            reader.close()
        self.db.executescript("DROP TRIGGER grow; DROP TABLE padding;")
        self.assertEqual(self.reopened(), 50)

    async def test_cancel_after_commit_does_not_restore_credit(self):
        task = asyncio.create_task(self.request(500))
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(self.reopened(), 500)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(await self.request(2000, False), 1500)
        self.assertEqual(self.reopened(), 2000)

    async def test_cancel_before_commit_and_stop_with_pending_requests(self):
        a = asyncio.create_task(self.request(500))
        b = asyncio.create_task(self.request(400))
        await asyncio.sleep(0)
        a.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await a
        self.assertEqual(await b, 400)
        c = asyncio.create_task(self.request(300))
        await asyncio.sleep(0)
        self.policy.stop()
        self.db.close()
        self.assertEqual(await c, 0)
        self.assertEqual(self.reopened(), 400)

    async def test_changed_rule_before_and_after_commit(self):
        for committed in (False, True):
            self.policy.set_rules([self.raw])
            task = asyncio.create_task(self.request(100))
            await asyncio.sleep(0)
            if committed:
                await asyncio.sleep(0)
            self.policy.set_rules([dict(self.raw, quotaBytes=10)])
            self.assertEqual(await task, 0)
            self.assertEqual(self.reopened(), 100 if committed else 0)

    async def test_new_period_before_commit_and_stale_grant_after_commit(self):
        with patch("relay.time.time", return_value=1_700_000_000) as clock:
            today = self.policy.budget.current(self.rule)
            task = asyncio.create_task(self.request(100))
            await asyncio.sleep(0)
            clock.return_value = today.resets
            self.assertEqual(await task, 100)
            tomorrow = self.policy.budget.current(self.rule)
            self.assertEqual((today.used, tomorrow.used), (0, 100))
            task = asyncio.create_task(self.request(200))
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            clock.return_value = tomorrow.resets
            self.assertEqual(await task, 0)
            self.assertEqual(tomorrow.used, 300)
            self.assertEqual(self.reopened(), 0)
