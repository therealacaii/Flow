#!/usr/bin/env python3
"""Time one committed quota debit in private SQLite files on the test Mac."""
import argparse
import ctypes
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tempfile
import time
import types


ROOT = Path(__file__).resolve().parents[2]
BASE = "c5b567f2732f6de1ee439fc08d74ce998b92ab06"
SIZE = 16384
CASES = ("previous", "previous-strict", "current")


def module(name, source):
    item = types.ModuleType(name)
    sys.modules[name] = item
    exec(compile(source, name, "exec"), item.__dict__)
    return item


def trial(code, case):
    with tempfile.TemporaryDirectory(prefix="flow-debits-") as directory:
        path = Path(directory) / "fixture.sqlite"
        rule = code.Rule.parse({"id": "test", "appPath": str(path.parent / "Test.app"), "quotaBytes": 10**12})
        budget = code.Budget(path)
        try:
            if case == "previous-strict":
                # The sole experimental change is to use the candidate's
                # journal and synchronization on a new 2.7.1 fixture.
                budget.db.execute("PRAGMA journal_mode=DELETE")
                budget.db.execute("PRAGMA synchronous=EXTRA")
            journal, = budget.db.execute("PRAGMA journal_mode").fetchone()
            sync, = budget.db.execute("PRAGMA synchronous").fetchone()
            assert journal == "wal" if case == "previous" else (journal, sync) == ("delete", 3)
            for _ in range(16):
                budget.charge(rule, SIZE)
            elapsed = []
            for _ in range(101):
                start = time.perf_counter_ns()
                budget.charge(rule, SIZE)
                elapsed.append(time.perf_counter_ns() - start)
        finally:
            budget.db.close()
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
        try:
            charged, = db.execute("SELECT sum(used) FROM usage").fetchone()
            assert charged == (16 + 101) * SIZE
        finally:
            db.close()
    return dict(case=case, journal=journal, synchronous=sync, charged_B=charged, elapsed_ns=elapsed)


def run(app, output):
    app = app.resolve(strict=True)
    output = output.parent.resolve(strict=True) / output.name
    python = app / "Contents/Resources/Backend/runtime/bin/python3"
    if (sys.platform != "darwin" or not sys.flags.isolated or not sys.dont_write_bytecode or not __debug__
            or not os.geteuid() or app.name != "Flow.app" or app.is_relative_to("/Applications")
            or not python.samefile(sys.executable) or not python.resolve().is_relative_to(app)
            or os.path.lexists(output) or output.is_relative_to(app) or output.suffix != ".json"):
        raise SystemExit("use the trusted test bundle's Python with -IB and a new output file")
    translated = ctypes.c_int()
    size = ctypes.c_size_t(ctypes.sizeof(translated))
    assert ctypes.CDLL(None).sysctlbyname(b"sysctl.proc_translated", ctypes.byref(translated),
                                        ctypes.byref(size), None, 0) == 0
    sources = {"previous": subprocess.check_output(["git", "--no-lazy-fetch", "show", BASE + ":Backend/relay.py"],
                                                   cwd=ROOT),
               "current": (ROOT / "Backend/relay.py").read_bytes()}
    assert sources["current"] == (app / "Contents/Resources/Backend/relay.py").read_bytes()
    code = {k: module("debits_" + k, b) for k, b in sources.items()}
    rows = []
    start = dt.datetime.now(dt.timezone.utc).isoformat()
    for repeat in range(9):
        i = repeat % len(CASES)
        for case in CASES[i:] + CASES[:i]:
            rows.append(dict(repeat=repeat + 1, **trial(code["current" if case == "current" else "previous"], case)))
    result = dict(schema=1, arch=platform.machine(), translated=bool(translated.value), python=platform.python_version(),
                  sqlite=sqlite3.sqlite_version, baseline=BASE, rows=rows, size_B=SIZE, warmups=16, start=start,
                  finished=dt.datetime.now(dt.timezone.utc).isoformat(),
                  script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  python_sha256=hashlib.sha256(python.read_bytes()).hexdigest(),
                  relay_sha256={k: hashlib.sha256(b).hexdigest() for k, b in sources.items()},
                  scope="Fresh temporary databases. Single Budget.charge call, no networking, UI, "
                        "concurrent grants or crash injection. The previous-strict case uses experimental settings.")
    with output.open("x") as file:
        json.dump(result, file, separators=(",", ":"), allow_nan=False)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("app", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    run(args.app, args.output)
