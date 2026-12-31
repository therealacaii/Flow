import asyncio
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from service import Control, DISABLED_SPEC, START_ERROR, SUBMISSION_ERROR


class RedirectorShutdownTests(unittest.IsolatedAsyncioTestCase):
    async def test_late_approval_requires_one_disable_receipt_before_close(self):
        for successful in (True, False):
            with self.subTest(successful=successful), tempfile.TemporaryDirectory() as root:
                control = Control(Path(root) / "usage.db")
                closed = asyncio.Event()
                requested = asyncio.Event()
                commands = []

                async def wait_submitted():
                    commands.append("receipt")
                    if not successful:
                        raise OSError("synthetic refused submission")

                async def native(*_):
                    requested.set()
                    while not control.stopping:
                        await asyncio.sleep(.005)
                    return SimpleNamespace(set_intercept=commands.append, wait_submitted=wait_submitted,
                                           close=lambda: (commands.append("close"), closed.set()), wait_closed=closed.wait)

                async def begin():
                    control.start_task = asyncio.create_task(control.open())
                    await requested.wait()

                modules = {"mitmproxy_rs": SimpleNamespace(),
                           "mitmproxy_rs.local": SimpleNamespace(start_local_redirector=native)}
                with patch.dict("sys.modules", modules), patch("service.send") as send, \
                     patch("service.prepare_host"), patch.object(control, "commands", begin):
                    await asyncio.wait_for(control.run(), 2)
                self.assertEqual(commands, [DISABLED_SPEC, "receipt", "close"])
                states = [call.args[0]["state"] for call in send.call_args_list]
                self.assertNotIn("active", states)
                self.assertEqual(states[-1], "stopped" if successful else "stopError")

    async def test_full_selection_queue_reports_a_control_error(self):
        with tempfile.TemporaryDirectory() as root:
            control = Control(Path(root) / "usage.db")
            self.addCleanup(control.policy.budget.db.close)

            def refuse(_):
                raise RuntimeError(root)

            control.server = SimpleNamespace(set_intercept=refuse)

            async def submit():
                control.sync_spec()

            with patch("service.send") as send:
                await control.control_worker(submit)
            send.assert_called_once_with({"event": "status", "state": "error", "message": SUBMISSION_ERROR})
            self.assertTrue(control.closed.is_set())
            self.assertIsNone(control.spec)

    async def test_native_selection_release_failure_is_not_acknowledged(self):
        with tempfile.TemporaryDirectory() as root:
            control = Control(Path(root) / "usage.db")
            closed = asyncio.Event()
            app = Path(root) / "Test.app"
            control.policy.set_rules([{"id": "test", "appPath": str(app), "block": True}])

            def set_intercept(spec):
                if spec == DISABLED_SPEC:
                    raise OSError("test control write failure")

            native = AsyncMock(return_value=SimpleNamespace(
                set_intercept=set_intercept, close=closed.set, wait_closed=closed.wait))
            modules = {
                "mitmproxy_rs": SimpleNamespace(),
                "mitmproxy_rs.local": SimpleNamespace(start_local_redirector=native),
            }

            async def begin():
                control.start_task = asyncio.create_task(control.open())
                await native_started.wait()

            native_started = asyncio.Event()
            events = []

            def send(payload):
                events.append(payload["state"])
                if payload["state"] == "active":
                    native_started.set()

            with patch.dict("sys.modules", modules), patch("service.send", send), \
                 patch("service.prepare_host"), patch.object(control, "commands", begin):
                await asyncio.wait_for(control.run(), 2)
            self.assertTrue(closed.is_set())
            self.assertEqual(events[-1], "stopError")

    async def test_native_start_failure_leaves_stop_unconfirmed(self):
        for fail_before_native_start in (True, False):
            with self.subTest(fail_before_native_start=fail_before_native_start):
                with tempfile.TemporaryDirectory() as root:
                    control = Control(Path(root) / "usage.db")
                    native = AsyncMock(side_effect=RuntimeError("test native channel failure"))
                    modules = {
                        "mitmproxy_rs": SimpleNamespace(),
                        "mitmproxy_rs.local": SimpleNamespace(start_local_redirector=native),
                    }
                    prepare_error = ValueError(root) if fail_before_native_start else None
                    with patch.dict("sys.modules", modules), patch("service.send") as send, \
                         patch("service.prepare_host", side_effect=prepare_error), \
                         patch.object(control, "commands", control.open):
                        await asyncio.wait_for(control.run(), 2)
                    self.assertEqual(native.await_count, 0 if fail_before_native_start else 1)
                    states = [call.args[0]["state"] for call in send.call_args_list]
                    self.assertIn(dict(event="status", state="error", message=START_ERROR),
                                  [call.args[0] for call in send.call_args_list])
                    self.assertEqual(states[-1], "stopped" if fail_before_native_start else "stopError")

    async def test_stop_waits_for_native_closure(self):
        with tempfile.TemporaryDirectory() as root:
            control = Control(Path(root) / "usage.db")
            close_requested = asyncio.Event()
            closed = asyncio.Event()
            native = AsyncMock(return_value=SimpleNamespace(
                set_intercept=lambda _: None, wait_submitted=AsyncMock(), close=close_requested.set, wait_closed=closed.wait))
            modules = {
                "mitmproxy_rs": SimpleNamespace(),
                "mitmproxy_rs.local": SimpleNamespace(start_local_redirector=native),
            }

            async def begin():
                control.start_task = asyncio.create_task(control.open())
                await asyncio.Event().wait()

            with patch.dict("sys.modules", modules), patch("service.send") as send, \
                 patch("service.prepare_host"), patch.object(control, "commands", begin):
                run = asyncio.create_task(control.run())
                try:
                    while control.server is None and not run.done():
                        await asyncio.sleep(.01)
                    control.closed.set()
                    await asyncio.wait_for(close_requested.wait(), 2)
                    self.assertFalse(run.done())
                    self.assertNotIn("stopped", [call.args[0]["state"] for call in send.call_args_list])
                    closed.set()
                    await asyncio.wait_for(run, 2)
                    self.assertEqual(send.call_args.args[0]["state"], "stopped")
                finally:
                    if not run.done():
                        run.cancel()
                        await asyncio.gather(run, return_exceptions=True)

    async def test_unwritten_disable_and_failed_shutdown_do_not_report_stopped(self):
        for failure in ("timeout", "write", "shutdown"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as root:
                control = Control(Path(root) / "usage.db")
                closed = asyncio.Event()
                active = asyncio.Event()

                async def wait_submitted():
                    if failure == "timeout":
                        await asyncio.Event().wait()
                    if failure == "write":
                        raise OSError("synthetic write failure")

                async def wait_closed():
                    await closed.wait()
                    if failure == "shutdown":
                        raise RuntimeError("synthetic task failure")

                server = SimpleNamespace(set_intercept=lambda _: active.set(), close=closed.set,
                                         wait_submitted=wait_submitted, wait_closed=wait_closed)
                modules = {"mitmproxy_rs": SimpleNamespace(),
                           "mitmproxy_rs.local": SimpleNamespace(start_local_redirector=AsyncMock(return_value=server))}

                async def begin():
                    control.start_task = asyncio.create_task(control.open())
                    await active.wait()

                with patch.dict("sys.modules", modules), patch("service.send") as send, \
                     patch("service.SUBMISSION_TIMEOUT", .04), patch("service.prepare_host"), \
                     patch.object(control, "commands", begin):
                    await asyncio.wait_for(control.run(), 2)
                states = [call.args[0]["state"] for call in send.call_args_list]
                self.assertIn("active", states)
                self.assertEqual(states[-1], "stopError")
                self.assertNotIn("stopped", states)
