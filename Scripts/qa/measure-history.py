#!/usr/bin/env python3
"""Time a single Release macOS HistoryStore on an isolated SQLite fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
BASE = "c5b567f2732f6de1ee439fc08d74ce998b92ab06"


def measure(arch, output, prior):
    if sys.platform != "darwin" or not os.geteuid() or not __debug__:
        raise SystemExit("use unprivileged macOS Python with assertions enabled")
    output = output.parent.resolve(strict=True) / output.name
    if os.path.lexists(output) or output.suffix != ".json":
        raise SystemExit("use a new JSON path")
    with tempfile.TemporaryDirectory(dir=output.parent, prefix=".flow-history-") as directory:
        work = Path(directory)
        program = work / "history"
        store = ROOT / "Sources/FlowMeter/HistoryStore.swift"
        if prior:
            data = subprocess.check_output(["git", "show", f"{BASE}:{store.relative_to(ROOT)}"], cwd=ROOT)
            store = work / "HistoryStore.swift"
            store.write_bytes(data)
        subprocess.run(["swiftc", "-target", arch + "-apple-macosx15.0", "-DQA_HISTORY_LOAD",
                        "-parse-as-library", "-O", *(["-DQA_HISTORY_271"] if prior else []), store,
                        "Scripts/qa/HistoryRoundtrip.swift", "Scripts/qa/HistoryLoad.swift", "-o", program],
                       check=True, cwd=ROOT)
        assert subprocess.check_output(["lipo", "-archs", program], text=True).strip() == arch
        report = json.loads(subprocess.check_output([program], env=dict(os.environ, TMPDIR=str(work))))
        assert report["arch"] == arch and report["rows"] == 518400
        for key in ("15m", "24h", "7d", "30d", "30d_app"):
            assert all(len(report[key][metric]) == 101 for metric in ("fresh", "repeated"))
        report.update(emulated=report["translated"], source_sha256=hashlib.sha256(store.read_bytes()).hexdigest(),
                      test_sha256=hashlib.sha256(program.read_bytes()).hexdigest())
    with output.open("x") as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write("\n")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("arch", choices=("arm64", "x86_64"))
    cli.add_argument("output", type=Path)
    cli.add_argument("--prior", action="store_true")
    args = cli.parse_args()
    measure(args.arch, args.output, args.prior)
