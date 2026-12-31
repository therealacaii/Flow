#!/usr/bin/env python3
"""Use the actual 2.7.1 and working-tree stores against synthetic local data."""
import argparse
import importlib.util
import json
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
PREVIOUS = "c5b567f2732f6de1ee439fc08d74ce998b92ab06"


def previous(name):
    return subprocess.check_output(["git", "show", PREVIOUS + ":" + name], cwd=ROOT)


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    instance = importlib.util.module_from_spec(spec)
    sys.modules[name] = instance
    spec.loader.exec_module(instance)
    return instance


def integrity(db):
    with sqlite3.connect(db.as_uri() + "?mode=ro", uri=True) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
    conn.close()


def run(work, arch):
    store = "Sources/FlowMeter/HistoryStore.swift"
    old_history = work / "HistoryStore.swift"
    old_history.write_bytes(previous(store))
    for label, src, flags in [("prior", old_history, []), ("current", ROOT / store, ["-DQA_CURRENT"])]:
        subprocess.run(["swiftc", "-target", arch + "-apple-macosx15.0", "-O", "-parse-as-library",
                        *flags, src, ROOT / "Scripts/qa/HistoryRoundtrip.swift", "-o", work / label], check=True)
    old_relay = work / "relay.py"
    old_relay.write_bytes(previous("Backend/relay.py"))
    old_service = work / "service.py"
    old_service.write_bytes(previous("Backend/service.py"))
    relays = {"prior": module(old_relay, "old_relay"), "current": module(ROOT / "Backend/relay.py", "new_relay")}
    for step, label in enumerate(["prior", "current", "prior", "current"], start=1):
        subprocess.run([work / label, work / "history.sqlite", str(step)], check=True)
        integrity(work / "history.sqlite")
        service = old_service if label == "prior" else ROOT / "Backend/service.py"
        # Start only the control protocol, never the network extension.
        output = subprocess.check_output([sys.executable, "-IB", service, "--state", work / "usage.sqlite"],
                                         input=b'{"op":"stop"}\n', timeout=10)
        assert [json.loads(row)["state"] for row in output.splitlines()] == ["ready", "stopped"]
        assert stat.S_IMODE((work / "usage.lock").stat().st_mode) == 0o600
        relay = relays[label]
        budget = relay.Budget(work / "usage.sqlite")
        try:
            with patch.object(relay.time, "time", return_value=1_798_632_000):
                for period in ("day", "month"):
                    rule = relay.Rule.parse({"id": "test-" + period, "appPath": str(work / "Test.app"),
                                             "quotaBytes": 1000, "quotaPeriod": period})
                    assert rule.period == period
                    assert budget.current(rule).used == (step - 1) * 247
                    budget.charge(rule, 247)
                    assert budget.current(rule).used == step * 247
        finally:
            budget.db.close()
        integrity(work / "usage.sqlite")
    vault = "Sources/FlowMeter/VPNStore.swift"
    assert previous(vault) == (ROOT / vault).read_bytes(), "review vault changes before assuming compatibility"
    print(f"PASS: {arch} 2.7.1 → current → 2.7.1 → current: history, adapter clocks, service lock 0600, daily and monthly quotas")


if __name__ == "__main__":
    if sys.platform != "darwin" or not __debug__:
        raise SystemExit("use the bundled macOS Python without -O")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=("arm64", "x86_64"))
    target = parser.parse_args().arch
    import platform
    assert platform.machine() == target
    with tempfile.TemporaryDirectory(prefix="flow-upgrade-") as directory:
        run(Path(directory), target)
