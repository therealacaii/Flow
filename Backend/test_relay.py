"""Actual stream/datagram relay tests over isolated loopback sockets."""
import asyncio
import datetime as dt
import ipaddress
import os
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from relay import Blocked, Policy, period_bounds, relay
from service import Control, QUOTA_READ_ERROR


class WrappedTCP:
    def __init__(self, reader, writer, dest):
        self.read = reader.read
        self.write = writer.write
        self.drain = writer.drain
        self.write_eof = writer.write_eof
        self.close = writer.close
        self.dest = dest

    def get_extra_info(self, name, default=None):
        return {"process_name":"/tmp/Controlled Probe.app/Contents/MacOS/Probe",
                "remote_endpoint":self.dest}.get(name, default)


class WrappedUDP:
    def __init__(self, connection, dest):
        self.sock = connection
        self.dest = dest

    async def read(self, n):
        return await asyncio.get_running_loop().sock_recv(self.sock, n)

    def write(self, data):
        self.sock.send(data)

    async def drain(self):
        pass

    def close(self):
        self.sock.close()

    def get_extra_info(self, name, default=None):
        return {"process_name":"/tmp/Controlled Probe.app/Contents/MacOS/Probe", "sockname":self.dest}.get(name, default)


class ControlTests(unittest.TestCase):
    def test_local_selection_is_reported_as_submitted(self):
        with tempfile.TemporaryDirectory() as temp:
            control = Control(Path(temp) / "usage.db")
            self.addCleanup(control.policy.budget.db.close)
            control.revision = 4
            control.server = Mock()
            app = Path(temp).resolve() / "Fixture.app"
            control.policy.set_rules([{"id": "fixture", "appPath": str(app), "block": True}])
            with patch("service.send") as send:
                control.sync_spec()
                control.rules_submitted()
            control.server.set_intercept.assert_called_once_with(f"{app}/")
            send.assert_called_once_with({"event": "rulesSubmitted", "revision": 4})

    def test_public_addresses_exclude_private_and_attached_networks(self):
        with tempfile.TemporaryDirectory() as temp:
            policy = Policy(Path(temp) / "usage.db", lambda _: None)
            self.addCleanup(policy.budget.db.close)
            policy.local = {ipaddress.ip_network("1.2.3.0/24")}
            for address in ("127.0.0.1", "100.64.0.1", "10.88.0.1", "1.2.3.4", "ff02::1", "::ffff:192.168.1.1"):
                self.assertFalse(policy.external(address), address)
            self.assertTrue(policy.external("1.1.1.1"))
            self.assertTrue(policy.external("2606:4700:4700::1111"))


class QuotaControlTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "usage.sqlite"
        self.rules = [{"id": "fixture", "appPath": str(Path(temp.name) / "Fixture.app"), "quotaBytes": 1000}]

    async def test_unavailable_quota_storage_reports_error_during_tick(self):
        control = Control(self.db)
        self.addCleanup(control.policy.budget.db.close)
        control.policy.set_rules(self.rules)
        control.policy.budget.db.execute("DROP TABLE usage")
        with patch("service.send") as send:
            await control.control_worker(control.tick)
        send.assert_called_once_with({"event": "status", "state": "error", "message": QUOTA_READ_ERROR})
        self.assertTrue(control.closed.is_set())

    async def test_rules_command_reports_storage_error_then_reload_preserves_quota(self):
        budget = Policy(self.db, lambda _: None)
        rule, = budget.set_rules(self.rules)
        budget.budget.charge(rule, 120)
        budget.budget.db.close()

        service = Path(__file__).with_name("service.py")
        packet = {"op": "rules", "rules": self.rules, "revision": 1}
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-B", str(service), "--state", str(self.db),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            ready = await asyncio.wait_for(process.stdout.readline(), 5)
            self.assertEqual(json.loads(ready)["state"], "ready")
            with sqlite3.connect(self.db) as db:
                db.execute("ALTER TABLE usage RENAME TO temporarily_unavailable")
            process.stdin.write((json.dumps(packet) + "\n").encode())
            await process.stdin.drain()
            fault = await asyncio.wait_for(process.stdout.readline(), 5)
            stopped = await asyncio.wait_for(process.stdout.readline(), 5)
            self.assertEqual(json.loads(fault), {"event": "status", "state": "error", "message": QUOTA_READ_ERROR})
            self.assertEqual(json.loads(stopped)["state"], "stopped")
            self.assertEqual(await asyncio.wait_for(process.wait(), 5), 0)
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()

        with sqlite3.connect(self.db) as db:
            db.execute("ALTER TABLE temporarily_unavailable RENAME TO usage")
        retry = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-B", str(service), "--state", str(self.db),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            commands = (json.dumps(packet) + '\n{"op":"stop"}\n').encode()
            output, error = await asyncio.wait_for(retry.communicate(commands), 5)
            ready, usage, stopped = [json.loads(line) for line in output.splitlines()]
            self.assertEqual(ready["state"], "ready")
            self.assertEqual((usage["event"], usage["used"]), ("usage", 120))
            self.assertEqual(stopped["state"], "stopped")
            self.assertEqual((retry.returncode, error), (0, b""))
        finally:
            if retry.returncode is None:
                retry.kill()
                await retry.wait()


class RelayTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "usage.db"
        self.events = []
        self.policy = Policy(self.path, self.events.append)
        self.addCleanup(self.policy.budget.db.close)
        self.rule = {"id":"test-rule", "appPath":"/tmp/Controlled Probe.app"}
        self.active = set()
        # The production classifier always bypasses loopback. Only this fixture
        # treats its own isolated sockets as an external internet connection.
        self.assertFalse(self.policy.external("127.0.0.1"))
        self.assertFalse(self.policy.external("::ffff:192.168.10.1"))
        self.policy.external = lambda ip: True

        async def echo(r,w):
            try:
                while data := await r.read(16_384):
                    w.write(data)
                    await w.drain()
            except ConnectionError:
                pass
            finally:
                w.close()

        self.remote = await asyncio.start_server(echo, "127.0.0.1", 0)
        dest = self.remote.sockets[0].getsockname()

        async def accept(r,w):
            task = asyncio.current_task()
            self.active.add(task)
            try: await relay(WrappedTCP(r,w,dest), self.policy, "tcp")
            finally: self.active.discard(task)
        self.edge = await asyncio.start_server(accept, "127.0.0.1", 0)

    async def asyncTearDown(self):
        for server in (self.edge, self.remote):
            server.close()
            await server.wait_closed()
        tasks = list(self.active)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def roundtrip(self,n):
        r,w = await asyncio.open_connection(*self.edge.sockets[0].getsockname())
        try:
            w.write(b"a"*n)
            await w.drain()
            return await asyncio.wait_for(r.readexactly(n), 5)
        finally:
            w.close()
            await w.wait_closed()

    async def test_real_tcp_concurrent_flows_share_upload_cap(self):
        self.policy.set_rules([dict(self.rule, upBps=8_000)])
        start = time.monotonic()
        result = await asyncio.gather(self.roundtrip(4_000), self.roundtrip(4_000))
        self.assertEqual(list(map(len,result)), [4000,4000])
        self.assertGreaterEqual(time.monotonic()-start, .90)

    async def test_live_swap_to_block_then_unblock(self):
        self.policy.set_rules([self.rule])
        r,w = await asyncio.open_connection(*self.edge.sockets[0].getsockname())
        w.write(b"x"); await w.drain()
        self.assertEqual(await r.readexactly(1), b"x")
        self.policy.set_rules([dict(self.rule, block=True)])
        self.assertEqual(await asyncio.wait_for(r.read(1),1), b"")
        w.close(); await w.wait_closed()
        self.policy.set_rules([dict(self.rule, block=True, expiresAt=time.time()-1)])
        self.assertEqual(await self.roundtrip(6), b"aaaaaa")

    async def test_upload_and_download_share_the_remaining_quota(self):
        rule, = self.policy.set_rules([dict(self.rule, quotaBytes=1_000, downBps=100_000, upBps=100_000)])
        self.policy.budget.charge(rule, 900)

        async def admit(direction):
            try:
                return await self.policy.admit(rule.path + "/Contents/MacOS/Probe", True, direction, 80, False)
            except Blocked:
                return 0

        directions = ("up", "down") * 16
        admitted = await asyncio.gather(*(admit(direction) for direction in directions))
        self.assertEqual(sum(admitted), 100)
        self.assertEqual(self.policy.budget.current(rule).used, 1_000)

    async def test_persistent_quota_and_after_quota_speed(self):
        self.policy.set_rules([dict(self.rule, quotaBytes=2_000, quotaPeriod="month", afterQuotaBps=1_000)])
        start = time.monotonic()
        self.assertEqual(len(await self.roundtrip(1_500)),1_500)
        self.assertGreaterEqual(time.monotonic()-start,.9)
        restored = Policy(self.path, lambda _: None)
        try:
            rule, = restored.set_rules([dict(self.rule, quotaBytes=2_000, quotaPeriod="month")])
            self.assertEqual(restored.budget.current(rule).used,3_000)
            self.assertTrue(restored.is_blocked(rule))
        finally:
            restored.budget.db.close()

    async def test_udp_datagrams_preserved_and_quota_rejects_oversize(self):
        loop = asyncio.get_running_loop()
        remote = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        remote.bind(("127.0.0.1",0)); remote.setblocking(False)
        incoming, client = socket.socketpair(type=socket.SOCK_DGRAM)
        incoming.setblocking(False); client.setblocking(False)
        self.policy.set_rules([dict(self.rule, upBps=4000, quotaBytes=4000)])
        task = asyncio.create_task(relay(WrappedUDP(incoming,remote.getsockname()),self.policy,"udp"))
        try:
            start = time.monotonic()
            await loop.sock_sendall(client,b"q"*1200)
            data,addr=await asyncio.wait_for(loop.sock_recvfrom(remote,65535), 2)
            self.assertEqual(data,b"q"*1200)
            self.assertGreaterEqual(time.monotonic()-start,.25)
            await loop.sock_sendto(remote,b"r"*1200,addr)
            self.assertEqual(await asyncio.wait_for(loop.sock_recv(client,65535),2),b"r"*1200)
            await loop.sock_sendall(client,b"X"*1700)
            await asyncio.wait_for(task,2)
            self.assertEqual(self.policy.budget.current(self.policy.rules["test-rule"]).used,2400)
        finally:
            task.cancel()
            await asyncio.gather(task,return_exceptions=True)
            client.close(); remote.close()

    async def test_ownership_expiry_and_calendar(self):
        rule, = self.policy.set_rules([self.rule])
        self.assertIsNone(self.policy.match("/tmp/prefix/tmp/Controlled Probe.app/Contents/MacOS/Probe"))
        self.assertIsNone(self.policy.match("/tmp/Controlled Probe.app2/Contents/MacOS/Probe"))
        self.assertEqual(self.policy.match(rule.path + "/Contents/XPCServices/test"), rule)
        t = dt.datetime(2024,2,29,23,59).timestamp()
        self.assertEqual(period_bounds("day",t)[1], dt.datetime(2024,3,1).timestamp())
        self.assertEqual(period_bounds("month",t)[1], dt.datetime(2024,3,1).timestamp())


class CalendarQuotaTests(unittest.TestCase):
    def test_midnight_gap_and_fold_reset_at_the_first_instant_of_the_new_day(self):
        # Isolate TZ from concurrent relay tests and other users of local time.
        for date, expected_utc in [
            ("2024-03-10", "2024-03-10T05:00:00+00:00"),
            ("2024-11-03", "2024-11-03T04:00:00+00:00"),
        ]:
            with self.subTest(date=date):
                reset = dt.datetime.fromisoformat(expected_utc).timestamp()
                subprocess.run([
                    sys.executable, "-B", "-c",
                    """import sys, tempfile
from pathlib import Path
from unittest.mock import patch
from relay import Budget, Rule
label, reset = sys.argv[1], float(sys.argv[2])
rule = Rule('fixture', '/tmp/Fixture.app', None, None, 1000, 'day', None, False, None)
with tempfile.TemporaryDirectory() as folder:
    budget = Budget(Path(folder) / 'usage.db')
    try:
        with patch('relay.time.time', return_value=reset - 1):
            budget.charge(rule, 900)
            assert budget.current(rule).resets == reset
        with patch('relay.time.time', return_value=reset):
            assert budget.current(rule).label == label
            assert budget.current(rule).used == 0
    finally:
        budget.db.close()
""", date, str(reset),
                ], cwd=Path(__file__).parent, env=dict(os.environ, TZ="America/Havana"), check=True)


if __name__ == "__main__":
    unittest.main()
