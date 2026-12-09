import asyncio
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from service import Control, DISABLED_SPEC


class RedirectorShutdownTests(unittest.IsolatedAsyncioTestCase):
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
                    prepare_error = RuntimeError("test preparation failure") if fail_before_native_start else None
                    with patch.dict("sys.modules", modules), patch("service.send") as send, \
                         patch("service.prepare_host", side_effect=prepare_error), \
                         patch.object(control, "commands", control.open):
                        await asyncio.wait_for(control.run(), 2)
                    self.assertEqual(native.await_count, 0 if fail_before_native_start else 1)
                    states = [call.args[0]["state"] for call in send.call_args_list]
                    self.assertEqual(states[-1], "stopped" if fail_before_native_start else "stopError")

    async def test_stop_waits_for_native_closure(self):
        with tempfile.TemporaryDirectory() as root:
            control = Control(Path(root) / "usage.db")
            close_requested = asyncio.Event()
            closed = asyncio.Event()
            native = AsyncMock(return_value=SimpleNamespace(
                set_intercept=lambda _: None, close=close_requested.set, wait_closed=closed.wait))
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
