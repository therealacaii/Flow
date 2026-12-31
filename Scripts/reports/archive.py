#!/usr/bin/env python3
"""Include the exact public checkout beside the fresh CI report, preserving both histories."""
import hashlib
import os
from pathlib import Path
import stat
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import generate


def append_sources(path, commit):
    root = generate.ROOT
    version = generate.versions()
    edition = f"{version['version']}-{version['build']}"
    generate.require(path.name == f"Flow-report-{edition}.zip" and path.is_file() and not path.is_symlink(),
                     "expected the newly generated CI archive")
    generate.require(generate.git("rev-parse", "HEAD").decode().strip() == commit, "wrong release commit")
    tree = generate.git("ls-tree", "-r", "-z", commit)
    with ZipFile(path, "a", compression=ZIP_DEFLATED) as bundle:
        report = generate.checked_json(bundle.read(f"{edition}/report.json").decode())
        generate.require(report["kind"] == "ci" and report["workflow"]["sha"] == commit
                         and all(p.startswith(edition + "/") for p in bundle.namelist()), "wrong report archive")
        for entry in tree.split(b"\0"):
            if not entry:
                continue
            info, raw_name = entry.split(b"\t", 1)
            mode, kind, oid = info.split()
            name = raw_name.decode()
            generate.require(kind == b"blob" and mode in (b"100644", b"100755")
                             and not Path(name).is_absolute() and ".." not in name.split("/")
                             and "\\" not in name and not (root / name).is_symlink(), "invalid tracked path")
            data = (root / name).read_bytes()
            blob = b"blob %d\0" % len(data) + data
            generate.require(hashlib.sha1(blob).hexdigest().encode() == oid, "checkout differs from commit: " + name)
            member = ZipInfo("source/" + name)
            member.create_system = 3
            member.external_attr = (stat.S_IFREG | (int(mode, 8) & 0o777)) << 16
            bundle.writestr(member, data, compress_type=ZIP_DEFLATED)
    with ZipFile(path) as bundle:
        generate.require(bundle.testzip() is None and len(set(bundle.namelist())) == len(bundle.namelist()),
                         "corrupt or repeated ZIP entry")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Pass one CI report ZIP")
    append_sources(Path(sys.argv[1]), os.environ["GITHUB_SHA"])
