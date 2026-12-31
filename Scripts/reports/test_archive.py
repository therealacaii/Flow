import json
from pathlib import Path
import hashlib
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import archive
import generate


class ArchiveTests(unittest.TestCase):
    def test_only_files_of_the_reported_commit_are_added(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)

            page = root / "Результаты.md"
            page.write_text("test data")
            page.chmod(0o755)
            sha = "a" * 40
            oid = hashlib.sha1(b"blob 9\0test data").hexdigest()

            def git(*args):
                if args == ("rev-parse", "HEAD"):
                    return (sha + "\n").encode()
                self.assertEqual(args, ("ls-tree", "-r", "-z", sha))
                return f"100755 blob {oid}\t{page.name}\0".encode()
            (root / "private.txt").write_text("excluded")
            version = generate.versions()
            name = version["version"] + "-" + version["build"]
            path = root / f"Flow-report-{name}.zip"
            with ZipFile(path, "x") as bundle:
                bundle.writestr(name + "/report.json", json.dumps(dict(kind="ci", workflow=dict(sha=sha))))
            with patch.object(generate, "ROOT", root), patch.object(generate, "versions", return_value=version), \
                    patch.object(generate, "git", side_effect=git):
                with self.assertRaisesRegex(ValueError, "commit"):
                    archive.append_sources(path, "0"*40)
                page.write_text("modified")
                with self.assertRaisesRegex(ValueError, "checkout differs"):
                    archive.append_sources(path, sha)
                page.write_text("test data")
                archive.append_sources(path, sha)
            with ZipFile(path) as bundle:
                entry = "source/" + page.name
                self.assertEqual(set(bundle.namelist()), {name + "/report.json", entry})
                self.assertEqual(bundle.read(entry), b"test data")
                self.assertEqual((bundle.getinfo(entry).external_attr >> 16) & 0o777, 0o755)
