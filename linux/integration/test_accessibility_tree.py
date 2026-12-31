"""Exercise the AT-SPI search without loading GI or opening a display."""
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


def node(*children, pid=42, role="container", name=""):
    return SimpleNamespace(
        get_child_count=lambda: len(children),
        get_child_at_index=children.__getitem__,
        get_process_id=lambda: pid,
        get_role=lambda: role,
        get_name=lambda: name,
    )


class AccessibilityTreeTests(unittest.TestCase):
    def setUp(self):
        self.desktop = Mock()
        context = SimpleNamespace(iteration=lambda block: False)
        glib = SimpleNamespace(Error=type("GLibError", (Exception,), {}),
                               MainContext=SimpleNamespace(default=lambda: context))
        repo = SimpleNamespace(Atspi=SimpleNamespace(get_desktop=self.desktop), GLib=glib)
        with patch.dict(sys.modules, {"gi": SimpleNamespace(require_version=Mock()),
                                      "gi.repository": repo, "proxy": SimpleNamespace()}):
            script = runpy.run_path(str(Path(__file__).with_name("accessibility.py")))
        self.find = script["find"]
        self.wait = script["wait"]
        self.proc = SimpleNamespace(pid=42, poll=lambda: None)

    def locate(self):
        return self.find(self.proc, "Открыть окно", ("button",))

    def test_missing_child_before_matching_sibling(self):
        button = node(role="button", name="Открыть окно")
        self.desktop.return_value = node(node(node(button, None)))
        self.assertIs(self.locate(), button)

    def test_retry_missing_desktop_and_application(self):
        button = node(role="button", name="Открыть окно")
        self.desktop.side_effect = [None, node(None), node(None, node(button))]
        with patch("time.monotonic", side_effect=[0, 0, 1, 2]), patch("time.sleep"):
            self.assertIs(self.wait(self.locate, "missing"), button)

    def test_missing_control_times_out(self):
        other = node(node(role="button", name="Открыть окно"), pid=99)
        self.desktop.return_value = node(other, node(node(name="Открыть окно"), None))
        with patch("time.monotonic", side_effect=[0, 0, 1, 14]), patch("time.sleep"):
            with self.assertRaisesRegex(AssertionError, "missing control"):
                self.wait(self.locate, "missing control")
        self.assertEqual(self.desktop.call_count, 2)

    def test_cycle_is_bounded(self):
        app = node(None)
        app.get_child_at_index = lambda index: app
        self.desktop.return_value = node(app)
        with self.assertRaisesRegex(AssertionError, "excessive number of widgets"):
            self.locate()

    def test_unexpected_error_propagates(self):
        app = node()
        app.get_role = Mock(side_effect=AttributeError("broken role"))
        self.desktop.return_value = node(app)
        with self.assertRaisesRegex(AttributeError, "broken role"):
            self.wait(self.locate, "missing")


if __name__ == "__main__":
    unittest.main()
