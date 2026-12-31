#!/usr/bin/env python3
"""Verify that cached profiles cannot survive an import or a daemon restart."""
import json
import os
from pathlib import Path
import tempfile

import proxy


def run(folder):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    daemon = proxy.startup(folder)
    try:
        def watch(**options):
            reply = proxy.frame(folder, {"major": 1, "id": 13, "body": {
                "op": "subscribe_status", "after": 0, **options}})
            return reply["Ok"]

        assert not watch()["profiles"]
        rows = [f"socks5://127.0.0.1:{10000+i}#Lab-{i}-" + "A" * 115 for i in range(4096)]
        state = proxy.control("import", text="\n".join(rows))
        assert len(state["profiles"]) == len(rows) and state["capabilities"]["status_layout"]
        assert len({p["id"] for p in state["profiles"]}) == len(rows)
        full = watch()
        assert full["profiles"] == state["profiles"] and full["layout"] == state["layout"]
        compact = watch(known_layout=full["layout"])
        assert compact["layout_unchanged"] is True and "profiles" not in compact and "policy" not in compact
        assert len(json.dumps(compact)) * 100 < len(json.dumps(full))
        assert set(watch(indicator=True)) == {"sequence", "phase"}
        proxy.control("import", text="\n".join(rows + [rows[0]]), error="invalid_profile")
        assert watch(known_layout=full["layout"])["layout_unchanged"] is True
        selected = proxy.control("select", len(rows))
        assert selected["selected"] == 4095
        changed = watch(known_layout=full["layout"])
        assert changed["profiles"] == full["profiles"] and changed["layout"] != full["layout"]
        replaced = proxy.control("import", text=rows[-1])
        latest = watch(known_layout=changed["layout"])
        assert len(latest["profiles"]) == 1 and latest["profiles"] == replaced["profiles"]
        assert latest["profiles"][0]["id"] != full["profiles"][-1]["id"]
        proxy.shutdown(daemon)
        daemon = proxy.startup(folder)
        restarted = watch(known_layout=latest["layout"])
        assert restarted["revision"] == latest["revision"]
        assert restarted["layout"] != latest["layout"] and not restarted["profiles"]
        print("PASS: 4096 profiles, full/compact status bytes", len(json.dumps(full)),
              len(json.dumps(compact)), "selection, import failure, restart, private indicator")
    finally:
        if daemon.poll() is None:
            proxy.shutdown(daemon)


if __name__ == "__main__":
    assert __debug__ and os.geteuid() and Path("/.dockerenv").is_file()
    assert os.listdir("/sys/class/net") == ["lo"]
    with tempfile.TemporaryDirectory() as home:
        run(Path(home))
