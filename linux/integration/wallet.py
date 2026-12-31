#!/usr/bin/env python3
"""Use GNOME Keyring's in-memory session collection on a private D-Bus."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shlex
import signal
import subprocess
import tempfile
import time

import proxy


def only_item(bus):
    # Search by public attributes only. Include locked items in the count.
    result = subprocess.run([*bus, "SearchItems", "a{ss}", "1", "application", "flowvpn"],
                            capture_output=True, text=True, timeout=5)
    assert result.returncode == 0
    fields = shlex.split(result.stdout)
    assert len(fields) == 4 and fields[:2] == ["aoao", "1"] and fields[3] == "0"
    return fields[2]


def supersede(provider, daemon, data):
    # While the provider is stopped, flowd's wallet helper cannot finish.
    # Its creation proves the import already captured its mutation epoch.
    with ThreadPoolExecutor(1) as pool:
        provider.send_signal(signal.SIGSTOP)
        try:
            assert os.WIFSTOPPED(os.waitpid(provider.pid, os.WUNTRACED)[1])
            pending = pool.submit(proxy.control, "import", "--remember", text=data,
                                  error="operation_superseded")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                children = Path(f"/proc/{daemon.pid}/task").glob("*/children")
                try:
                    if any(path.read_text().strip() for path in children):
                        break
                except FileNotFoundError:
                    pass
                time.sleep(0.03)
            else:
                raise AssertionError("wallet helper did not start")
            assert proxy.control("select", 1)["selected"] == 0
        finally:
            provider.send_signal(signal.SIGCONT)
        pending.result()


def main():
    assert Path("/.dockerenv").is_file() and os.geteuid()
    assert os.listdir("/sys/class/net") == ["lo"]
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"].startswith("unix:")
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        os.environ.update(HOME=tmp, XDG_RUNTIME_DIR=tmp, XDG_STATE_HOME=str(folder / "state"))
        provider = subprocess.Popen(["gnome-keyring-daemon", "--foreground", "--components=secrets"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            bus = ["busctl", "--user", "call", "org.freedesktop.secrets", "/org/freedesktop/secrets",
                   "org.freedesktop.Secret.Service"]
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                # Avoid auto-activating another provider before ours owns the name.
                owner = subprocess.run(["busctl", "--user", "call", "org.freedesktop.DBus",
                                        "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                        "GetConnectionUnixProcessID", "s", bus[3]],
                                       capture_output=True, text=True, timeout=5)
                if owner.stdout.strip() == f"u {provider.pid}":
                    break
                time.sleep(0.1)
            else:
                raise AssertionError("private Secret Service did not start")
            subprocess.run([*bus, "SetAlias", "so", "default",
                            "/org/freedesktop/secrets/collection/session"],
                           capture_output=True, check=True, timeout=5)
            p = proxy.startup(folder)
            try:
                data = "\n".join(f"socks5://u:synthetic-token@127.0.0.1:{port}#Sample"
                                 for port in (15001, 15002))
                snapshot = proxy.control("import", "--remember", text=data)
                assert snapshot["remembered"] and len(snapshot["profiles"]) == 2
                assert "synthetic-token" not in repr(snapshot)
                original = proxy.control("select", 2)
                item = only_item(bus)
                settings = folder / "state/flow/settings-v1.json"
                before = settings.read_bytes()
                replacement = "\n".join(f"socks5://u:synthetic-token-new@127.0.0.1:{port}#New{port}"
                                        for port in (15003, 15004))
                settings.parent.chmod(0o500)
                try:
                    proxy.control("import", "--remember", text=replacement, error="settings_write_failed")
                finally:
                    settings.parent.chmod(0o700)
                assert settings.read_bytes() == before and only_item(bus) == item
                current = proxy.control("status")
                assert current["remembered"] and current["revision"] == original["revision"]
                assert current["profiles"] == original["profiles"] and current["selected"] == 1
            finally:
                proxy.shutdown(p)
            for path in (folder / "state/flow").iterdir():
                assert b"synthetic-token" not in path.read_bytes()
            p = proxy.startup(folder)
            try:
                snapshot = proxy.control("status")
                assert snapshot["locked"] and not snapshot["profiles"]
                restored = proxy.control("unlock")
                assert restored["profiles"] == original["profiles"] and restored["selected"] == 1
                assert "synthetic-token" not in repr(restored)
                supersede(provider, p, replacement)
                assert only_item(bus) == item
                current = proxy.control("unlock")
                assert current["profiles"] == original["profiles"] and current["selected"] == 0
                saved = proxy.control("import", "--remember", text=replacement)
                assert saved["remembered"] and not saved["error"] and len(saved["profiles"]) == 2
                assert saved["profiles"] != original["profiles"] and saved["selected"] == 0
                reference = json.loads(settings.read_bytes())["wallet_ref"]
                assert reference and reference != json.loads(before)["wallet_ref"]
                new_item = only_item(bus)
                assert new_item != item
                binding = saved["profiles"][1]["id"]
                policy = {"rules": [{"domain": "example.test", "action": "proxy", "server": binding}]}
                proxy.control("apply", saved["revision"], text=json.dumps(policy))
                temporary = proxy.control("import", text=data)
                assert not temporary["remembered"]
                assert [p["name"] for p in temporary["profiles"]] == [p["name"] for p in original["profiles"]]
                assert temporary["capabilities"]["proxy_error"] == "rule_server_missing"
                assert temporary["profiles"][1]["id"] != binding
                chosen = proxy.control("select", 2)
                assert chosen["selected"] == 1
                ephemeral = chosen["profiles"][0]["id"]
                edited = {"rules": [{"domain": "example.test", "action": "proxy", "server": ephemeral}]}
                applied = proxy.control("apply", chosen["revision"], text=json.dumps(edited))
                assert applied["policy"]["rules"][0]["server"] == ephemeral
                assert not applied["capabilities"]["proxy_error"]
                plan = proxy.control("plan", text=json.dumps({"query": {"domain": "example.test"}}))
                assert plan["decision"]["server"] == ephemeral
                proxy.control("monitor", "off")
                assert only_item(bus) == new_item
                persisted = json.loads(settings.read_bytes())
                assert persisted["wallet_ref"] == reference and persisted["selected"] == 0
                assert persisted["policy"]["rules"][0]["server"] == binding
                assert applied["temporary_policy"] and ephemeral not in settings.read_text()
                active = proxy.control("unlock")
                assert not active["temporary_policy"] and active["policy"]["rules"][0]["server"] == binding
                temporary = proxy.control("import", text=data)
                edited["rules"][0]["server"] = temporary["profiles"][1]["id"]
                transient = proxy.control("apply", temporary["revision"], text=json.dumps(edited))
                assert transient["temporary_policy"] and transient["temporary_catalog"]
                old_rev = transient["revision"]
            finally:
                proxy.shutdown(p)
            p = proxy.startup(folder)
            try:
                locked = proxy.control("status")
                assert locked["locked"] and locked["temporary_catalog"] is None
                no_bindings = '{"rules":[{"domain":"example.test","action":"block"}]}'
                proxy.control("apply", old_rev, text=no_bindings, error="wallet_locked")
                assert json.loads(settings.read_bytes())["policy"]["rules"][0]["server"] == binding
                restored = proxy.control("unlock")
                proxy.control("apply", old_rev, text=no_bindings, error="stale_revision")
                assert restored["remembered"] and restored["profiles"] == saved["profiles"]
                assert restored["selected"] == 0 and only_item(bus) == new_item
                assert not restored["capabilities"]["proxy_error"]
                plan = proxy.control("plan", text=json.dumps({"query": {"domain": "example.test"}}))
                assert plan["decision"]["server"] == binding
                assert "synthetic-token" not in repr(restored)
            finally:
                proxy.shutdown(p)
            for path in settings.parent.iterdir():
                assert b"synthetic-token" not in path.read_bytes()
            print("PASS: Secret Service rollback, superseded import, replacement and temporary profiles")
        finally:
            provider.terminate()
            provider.wait(timeout=5)


if __name__ == "__main__":
    main()
