#!/usr/bin/env python3
"""Verify every report and protect existing version directories across Git revisions."""
import argparse
import re
import subprocess
from pathlib import Path

import generate

VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-[0-9]+")


def versioned(tree):
    entries = {}
    for row in tree.split(b"\0"):
        if not row:
            continue
        signature, path = row.split(b"\t", 1)
        parts = path.split(b"/", 3)
        if len(parts) == 4 and VERSION.fullmatch(parts[2].decode("utf-8")):
            entries.setdefault(parts[2], {})[parts[3]] = signature
    return entries


def unchanged(before, now):
    for name, entries in before.items():
        generate.require(now.get(name) == entries, "existing build report changed or removed: " + name.decode())


def tree(commit):
    return versioned(subprocess.check_output(
        ["git", "--no-optional-locks", "ls-tree", "-r", "-z", "--full-tree", commit, "--", "Docs/reports"],
        cwd=generate.ROOT))


def verify(root, base, require_previous=False, require_version=None):
    generate.require(root.is_dir() and not root.is_symlink(), "missing reports directory")
    if require_version is not None:
        generate.require(VERSION.fullmatch(require_version) and (root / require_version).is_dir(),
                         "missing required report version")
    if require_previous and (not base or base == "0" * 40):
        # Manual dispatch, reusable workflows and schedules have no push base.
        # A shallow checkout must fail here rather than skip the comparison.
        base = generate.git("rev-parse", "--verify", "HEAD^1").decode().strip()
        generate.require(base and base != "0" * 40, "missing parent commit")
    if base and base != "0" * 40:
        generate.require(re.fullmatch("[0-9a-f]{40}", base), "expected a full base commit SHA")
        unchanged(tree(base), tree("HEAD"))
    for folder in sorted(root.iterdir()):
        generate.require(not folder.is_symlink(), "linked report path")
        if folder.is_file():
            generate.require(folder.name in ("README.md", "README.en.md", "DESIGN.md"), "unexpected report index")
            continue
        generate.require(VERSION.fullmatch(folder.name) and (folder / "report-files.sha256").is_file(),
                         "each version directory requires a report manifest")
        generate.verify(folder)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--base", default="")
    cli.add_argument("--require-previous", action="store_true")
    cli.add_argument("--require-version", help="also require this version-build directory, even without Git")
    args = cli.parse_args()
    verify(generate.ROOT / "Docs/reports", args.base, args.require_previous, args.require_version)
