#!/usr/bin/env python3
"""Observe two independent loopback SOCKS servers. No network outside Docker."""
import copy
import json
import os
from pathlib import Path
import socket
import socketserver
import tempfile
import threading

import proxy
import udp


def tcp(port, data):
    with proxy.connect(port) as client:
        client.sendall(data)
        assert proxy.exact(client, len(data)) == data


def run(folder, primary, other):
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"))
    daemon = proxy.startup(folder)
    try:
        data = "\n".join(f"socks5://127.0.0.1:{s.server_address[1]}#Same" for s in (primary, other))
        with socket.socket() as test:
            test.bind((udp.LOCAL, 0))
            port = test.getsockname()[1]
        imported = proxy.control("import", text=data)
        target = imported["profiles"][1]["id"]
        assert imported["profiles"][0]["id"] != target
        proxy.control("connect", "proxy", port)
        proxy.until("proxy")
        tcp(port, b"baseline")
        app, = [name for name, usage in proxy.control("status")["applications"].items()
                if name and usage["tx"] == 8]
        proxy.control("disconnect")
        proxy.until("offline")
        rules = [
            {"app": app, "network": "tcp", "domain": "echo.example", "ports": "443",
             "action": "proxy", "server": target},
            {"app": app, "network": "udp", "cidr": "198.51.100.91/32", "ports": "9128",
             "action": "proxy", "server": target},
            {"app": app, "network": "udp", "ports": "9129", "action": "block"},
        ]
        policy = {"rules": rules, "fallback": "proxy"}
        saved = proxy.control("apply", imported["revision"], text=json.dumps(policy))
        document = proxy.control("routes", "export")
        serialized = json.dumps(document)
        assert target not in serialized and app not in serialized and "Same" not in serialized
        pending = proxy.control("routes", "inspect", text=serialized)
        assert pending["bindings"] == [{"id": "app-1", "value": None}, {"id": "server-1", "value": None}]
        proxy.control("routes", "replace", saved["revision"], "--confirm",
                      text=json.dumps(pending), error="invalid_route_document")
        assert proxy.control("status")["revision"] == saved["revision"]
        pending["bindings"][0]["value"] = app
        pending["bindings"][1]["value"] = target
        alias = folder / "test-link"
        alias.symlink_to(app)
        script = folder / "synthetic.sh"
        script.write_text("#!/bin/sh\nexit 0\n")
        script.chmod(0o700)
        for invalid in [alias, folder / "missing", folder, script]:
            changed = copy.deepcopy(pending)
            changed["bindings"][0]["value"] = str(invalid)
            proxy.control("routes", "resolve", text=json.dumps(changed), error="invalid_app_path")
            proxy.control("routes", "replace", saved["revision"], "--confirm",
                          text=json.dumps(changed), error="invalid_app_path")
            invalid_policy = {"rules": [{"action": "block", "app": str(invalid)}]}
            proxy.control("apply", saved["revision"], text=json.dumps(invalid_policy), error="invalid_app_path")
        for invalid in [folder / "missing", folder, script]:
            proxy.control("app-limit", invalid, 0, 100, error="invalid_app_path")
        canonical = proxy.control("app-limit", alias, 0, 100)
        assert list(canonical["app_limits"]) == [app]
        assert not proxy.control("app-limit", alias, 0, 0)["app_limits"]
        duplicate = copy.deepcopy(pending)
        duplicate["bindings"][1]["id"] = "app-1"
        proxy.control("routes", "replace", saved["revision"], "--confirm",
                      text=json.dumps(duplicate), error="route_binding_required")
        proxy.control("routes", "replace", saved["revision"], text=json.dumps(pending), error="invalid_command")
        assert proxy.control("status")["revision"] == saved["revision"]
        resolved = proxy.control("routes", "resolve", text=json.dumps(pending))
        assert resolved == saved["policy"]
        proxy.control("routes", "replace", imported["revision"], "--confirm",
                      text=json.dumps(pending), error="stale_revision")
        saved = proxy.control("routes", "replace", saved["revision"], "--confirm", text=json.dumps(pending))
        assert saved["rules"] == 3 and proxy.control("status")["revision"] == saved["revision"]
        print("PASS: private portable rules, mandatory local bindings and revision-checked replacement")
        plan = proxy.control("plan", text=json.dumps({"query": {
            "app": app, "network": "tcp", "domain": "echo.example", "port": 443}}))
        assert plan["decision"]["server"] == target
        assert plan["examples"]["other_app"]["kind"] == "default"
        assert plan["examples"]["subdomain"]["server"] == target
        proxy.control("connect", "proxy", port)
        proxy.until("proxy")
        tcp(port, b"selected")
        state = proxy.control("status")
        usage = state["applications"][app]
        assert usage["last_server"] == target and usage["last_rule"] == 0
        assert usage["last_generation"] == state["generation"] and usage["last_at"] > 0
        assert usage["last_outcome"] == "accepted"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
                socket.create_connection((udp.LOCAL, port), timeout=12) as control:
            sender.bind((udp.LOCAL, 0))
            addr = udp.association(control, sender.getsockname()[1])
            udp.round_trip(sender, addr, udp.request(9128, b"second"))
            usage = proxy.control("status")["applications"][app]
            assert usage["last_server"] == target and usage["last_rule"] == 1
            udp.round_trip(sender, addr, udp.request(9127, b"default"))
            sender.sendto(udp.request(9129, b"blocked"), addr)
            udp.no_reply(sender)
            last = proxy.control("status")["applications"][app]
            assert last["last_outcome"] == "rejected" and last["last_rule"] == 2
        assert primary.received == [("tcp", b"baseline"), ("udp", b"default")]
        assert other.received == [("tcp", b"selected"), ("udp", b"second")]
        proxy.control("disconnect")
        proxy.until("offline")
        # A combined input is useful to reason about policy. SOCKS5 carries
        # only one address type; missing evidence must not authorize a match.
        joint = {"rules": [{"domain": "echo.example", "cidr": "198.51.100.91/32",
                            "action": "proxy", "server": target}]}
        query = {"domain": "echo.example", "ip": "198.51.100.91", "port": 443, "network": "tcp"}
        sample = proxy.control("plan", text=json.dumps({"query": query, "policy": joint}))
        assert sample["decision"]["server"] == target
        assert sample["examples"]["domain_only"]["kind"] == sample["examples"]["ip_only"]["kind"] == "uncertain"
        snapshot = proxy.control("apply", saved["revision"], text=json.dumps(joint))
        proxy.control("connect", "proxy", port)
        proxy.until("proxy")
        for host in (b"echo.example", b"198.51.100.91"):
            with proxy.connect(port, host=host, blocked=True):
                pass
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender, \
                socket.create_connection((udp.LOCAL, port), timeout=12) as control:
            sender.bind((udp.LOCAL, 0))
            addr = udp.association(control, sender.getsockname()[1])
            sender.sendto(udp.request(9128, b"cannot-identify"), addr)
            udp.no_reply(sender)
        record = proxy.control("status")["applications"][app]
        assert record["last_outcome"] == "rejected" and record["rejected"] == 3
        assert primary.received == [("tcp", b"baseline"), ("udp", b"default")]
        assert other.received == [("tcp", b"selected"), ("udp", b"second")]
        proxy.control("disconnect")
        proxy.until("offline")
        assert sample["preview"]["separate_addresses"] is True
        assert sample["preview"]["tunnel_error"] == "tunnel_unsupported_rule"
        assert sample["preview"]["proxy_actions"] == {"domain_only": "block", "ip_only": "block"}
        assert snapshot["policy"]["rules"][0]["server"] == target
        print("PASS: combined input kept hypothetical; TCP and UDP match the one-address decisions")
        replaced = proxy.control("import", text="\n".join(reversed(data.splitlines())))
        assert replaced["revision"] > saved["revision"]
        assert replaced["capabilities"]["proxy_error"] == "rule_server_missing"
        proxy.control("connect", "proxy", port, error="rule_server_missing")
        proxy.control("apply", replaced["revision"], text=json.dumps(policy), error="rule_server_missing")
        proxy.control("apply", replaced["revision"], text='{"rules":[]}')
        assert not proxy.control("status")["capabilities"]["proxy_error"]
        print("PASS: verified TCP + UDP app routes to two servers; stale targets refused")
    finally:
        proxy.shutdown(daemon)


if __name__ == "__main__":
    assert os.geteuid() and Path("/.dockerenv").is_file() and os.listdir("/sys/class/net") == ["lo"]
    with socketserver.ThreadingTCPServer((udp.LOCAL, 0), udp.Gateway) as first, \
            socketserver.ThreadingTCPServer((udp.LOCAL, 0), udp.Gateway) as second, \
            tempfile.TemporaryDirectory() as home:
        for server in (first, second):
            server.daemon_threads = True
            server.received = []
            threading.Thread(target=server.serve_forever, daemon=True).start()
        run(Path(home), first, second)
