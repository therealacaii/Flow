from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import summary_tables as tables


class TableTests(unittest.TestCase):
    def setUp(self):
        self.layout = {("Execution", "Count", "Delay, ms", "Change"): "delay"}
        self.rows = {("delay", "ARM64", "4,096"): ("1.20", "2.50 → 1.20"),
                     ("delay", "Rosetta", "4,096"): ("0.70", "1.90 → 0.70")}
        self.guide = (
            "Context: version 2.7.2\n\n"
            "| Execution | Count | Delay, ms | Change |\n"
            "|---|---:|---:|---:|\n"
            "| [ARM64](raw.json) | 4,096 | 1.20 | 2.50 → 1.20 |\n"
            "| Rosetta | 4,096 | 0.70 | 1.90 → 0.70 |\n"
        )

    def test_numeric_changes_fail_even_if_both_languages_were_edited(self):
        self.assertEqual(tables.reconcile(self.guide, self.layout, self.rows), self.guide)
        edited = self.guide.replace("1.20", "11.20")
        with self.assertRaisesRegex(ValueError, "line 5, column 3"):
            tables.reconcile(edited, self.layout, self.rows)
        self.assertEqual(tables.reconcile(edited, self.layout, self.rows, refresh=True), self.guide)
        for old, new in (("4,096", "409"), ("Rosetta", "ARM64"), ("ms", "s"),
                         ("Delay, ms | Change", "Change | Delay, ms"), ("0.70", "[0.70](unrelated)")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                tables.reconcile(self.guide.replace(old, new), self.layout, self.rows, refresh=True)
        with self.assertRaisesRegex(ValueError, "missing 1"):
            tables.reconcile("\n".join(self.guide.splitlines()[:-1]), self.layout, self.rows)

    def test_refresh_requires_new_directory_and_preserves_input(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            for name in ("PERFORMANCE.md", "PERFORMANCE.en.md"):
                (root / name).write_text(self.guide.replace("1.20", "8.00"))
            dest = root / "new"
            with patch.object(tables, "Study"), patch.object(tables, "headers", return_value=self.layout), \
                    patch.object(tables, "expected", return_value=self.rows), redirect_stdout(StringIO()) as output:
                tables.verify(root, root, dest)
                self.assertEqual(output.getvalue().count("2 rows, 4 measurement cells"), 2)
                self.assertEqual((dest / "PERFORMANCE.en.md").read_text(), self.guide)
                self.assertIn("8.00", (root / "PERFORMANCE.md").read_text())
                with self.assertRaises(FileExistsError):
                    tables.verify(root, root, dest)

    def test_sign_locale_and_missing_values(self):
        self.assertEqual(tables.formatted(-4321.125, True, 3, True), "−4 321,125")
        self.assertEqual(tables.formatted(4321.125, False, 3, True), "+4,321.125")
        for value in (None, float("nan"), True, float("inf")):
            with self.assertRaises(ValueError):
                tables.formatted(value, False)

    def test_duplicate_series_and_ambiguous_revision_labels(self):
        with self.assertRaisesRegex(ValueError, "Ambiguous"):
            tables.indexed([dict(case="a"), dict(case="a")], ("case",))
        meta = SimpleNamespace(current={"Linux": "0.1.0-12", "macOS": "2.7.3"},
                               old={"Linux": "0.1.0-9", "macOS": "2.7.2"})
        heading, = [k for k, v in tables.headers(meta, False).items() if v == "startup"]
        self.assertIn("9 → 12", heading[2])
        self.assertTrue(all(k.endswith("revision 12") for k in heading[3:]))
