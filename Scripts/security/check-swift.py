#!/usr/bin/env python3
"""Verify the SwiftPM lock and checkout. Require review of any matching SwiftURL advisory."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import zipfile


YAMS = {"identity": "yams", "kind": "remoteSourceControl",
        "location": "https://github.com/jpsim/Yams.git",
        "state": {"revision": "a27b21e0c81c5bf42049b897a62aaf387e80f279", "version": "6.2.2"}}
SOURCE_HASHES = {"Sources": "a0dcb0554c1a2fcb4d1231e040e2355cfce9cabcf7655b49970b2a9667a15b4c",
                 "Sources/CYaml": "db2bf2b5e6e155eedabf84bcb281e749b05e909150b82214b102a179c7e00689"}
OSV = "https://osv-vulnerabilities.storage.googleapis.com/SwiftURL/all.zip"


def checkout(path):
    def git(*args):
        return subprocess.check_output(["git", "-C", path, *args])

    if git("rev-parse", "HEAD").decode().strip() != YAMS["state"]["revision"] or git("status", "--porcelain"):
        raise ValueError("dirty or incorrect SwiftPM dependency checkout")
    for folder, expected in SOURCE_HASHES.items():
        digest = hashlib.sha256()
        for entry in sorted(git("ls-files", "-z", folder).rstrip(b"\0").split(b"\0")):
            file = path / entry.decode()
            if file.is_symlink() or not file.is_file():
                raise ValueError("invalid Yams source")
            digest.update(entry + b"\0" + hashlib.sha256(file.read_bytes()).digest())
        if digest.hexdigest() != expected:
            raise ValueError(f"unverified Yams {folder}")
    print("Verified Yams 6.2.2 revision, sources and bundled CYaml")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path)
    parser.add_argument("--database", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if json.loads(Path("Package.resolved").read_text())["pins"] != [YAMS]:
        raise SystemExit("Review all new SwiftPM pins and update the audited dependency list")
    if args.checkout:
        checkout(args.checkout)
        if not args.output:
            return
    data = args.database.read_bytes() if args.database else subprocess.check_output([
        "curl", "--disable", "-fsS", "--proto", "=https", "--max-filesize", str(16 << 20),
        "--max-time", "90", "--retry", "2", OSV])
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if sum(item.file_size for item in archive.infolist()) > 128 << 20:
            raise ValueError("unexpected OSV database size")
        entries = [json.loads(archive.read(entry)) for entry in archive.namelist() if entry.endswith(".json")]
    if not entries:
        raise ValueError("empty SwiftURL snapshot")
    # Match the entire package rather than guessing how to interpret a new
    # version range, Git interval or source alias. Triage any hit manually.
    matches = sorted({entry["id"] for entry in entries if not entry.get("withdrawn")
                      for dep in entry["affected"] if "jpsim/yams" in dep["package"]["name"].lower()})
    summary = {"package": YAMS, "sources_sha256": SOURCE_HASHES, "database": OSV,
               "sha256": hashlib.sha256(data).hexdigest(), "records": len(entries),
               "last_modified": max(e["modified"] for e in entries), "matches": matches}
    print(json.dumps(summary))
    if args.output:
        with args.output.open("x") as f:
            json.dump(summary, f, indent=2)
    if matches:
        raise SystemExit("Review matching SwiftURL advisories")


if __name__ == "__main__":
    main()
