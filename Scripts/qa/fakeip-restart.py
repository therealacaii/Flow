#!/usr/bin/env python3
"""Verify that replacement sing-box processes preserve previously issued site addresses."""

import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time


DOMAINS = ("first.fixture.invalid", "second.fixture.invalid")
FRESH_DOMAIN = "fresh.fixture.invalid"
RANGES = ("198.18.0.0/15", "2001:2::/48")


class FixtureOrigin(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.server.fixture_domain.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@contextlib.contextmanager
def origin(domain):
    with ThreadingHTTPServer(("127.0.0.1", 0), FixtureOrigin) as server:
        server.fixture_domain = domain
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join()


def local_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def router(core, directory, origins, cache_mode, crash=False):
    dns_port = local_port(socket.SOCK_DGRAM)
    proxy_port = local_port(socket.SOCK_STREAM)
    config = {
        "log": {"disabled": True},
        "inbounds": [
            {"type": "direct", "tag": "site-dns", "listen": "127.0.0.1", "listen_port": dns_port, "network": "udp"},
            {"type": "mixed", "tag": "proxy", "listen": "127.0.0.1", "listen_port": proxy_port},
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "dns": {
            "servers": [
                {"type": "hosts", "tag": "unused"},
                {"type": "fakeip", "tag": "site", "inet4_range": RANGES[0], "inet6_range": RANGES[1]},
            ],
            "rules": [{"inbound": ["site-dns"], "query_type": ["A", "AAAA"], "action": "route", "server": "site"}],
            "final": "unused",
        },
        "route": {
            "rules": [{"inbound": ["site-dns"], "action": "hijack-dns"}] + [
                {"domain": [domain], "action": "route-options",
                 "override_address": "127.0.0.1", "override_port": port}
                for domain, port in origins.items()
            ],
            "final": "direct",
            "default_domain_resolver": "unused",
        },
    }
    if cache_mode != "memory":
        config["experimental"] = {
            "cache_file": {"enabled": True, "store_fakeip": True, "path": "flow-fakeip.db"},
        }
        if cache_mode == "durable":
            config["experimental"]["cache_file"]["flow_durable_fakeip"] = True
    with subprocess.Popen([core, "run", "-c", "stdin"], cwd=directory, stdin=subprocess.PIPE,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
        process.stdin.write(json.dumps(config).encode())
        process.stdin.close()
        try:
            deadline = time.monotonic() + 5
            while process.poll() is None and time.monotonic() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", proxy_port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.025)
            else:
                details = process.stderr.read().decode().strip() if process.poll() is not None else ""
                raise RuntimeError(f"The loopback sing-box fixture did not start. {details}")
            started = time.monotonic()
            yield dns_port, proxy_port
            if crash and time.monotonic() - started >= 8:
                raise RuntimeError("The first router must die before the core's 10-second periodic metadata save.")
        finally:
            if process.poll() is None:
                if crash:
                    process.kill()
                else:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise


def lookup(port, domain, family):
    query_type = 1 if family == 4 else 28
    identifier = int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(label)]) + label.encode() for label in domain.split("."))
    question = labels + b"\0" + struct.pack("!2H", query_type, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect(("127.0.0.1", port))
        sock.send(header + question)
        response = sock.recv(512)
    reply_id, flags, _, answers, _, _ = struct.unpack_from("!6H", response)
    if reply_id != identifier or not flags & 0x8000 or flags & 0x000F or answers != 1:
        raise RuntimeError(f"No IPv{family} DNS answer for {domain}.")
    address = ipaddress.ip_address(response[-(4 if family == 4 else 16):])
    if address not in ipaddress.ip_network(RANGES[0 if family == 4 else 1]):
        raise RuntimeError(f"The DNS answer for {domain} was outside the synthetic range: {address}.")
    return address


def fetch(port, address):
    host = f"[{address}]" if address.version == 6 else str(address)
    result = subprocess.run(
        ["/usr/bin/curl", "--silent", "--show-error", "--fail", "--max-time", "2",
         "--noproxy", "", "--socks5", f"127.0.0.1:{port}", f"http://{host}/"],
        capture_output=True, text=True,
    )
    return result.stdout if result.returncode == 0 else f"HTTP request failed (curl {result.returncode})"


def check_cached(port, addresses, phase):
    failures = []
    for (domain, family), address in addresses.items():
        answer = fetch(port, address)
        if answer != domain:
            failures.append(f"{phase}, IPv{family} {address}: expected {domain}, got {answer}")
    return failures


def check_new_allocation(dns, proxy, cached):
    failures = []
    for family in (4, 6):
        address = lookup(dns, FRESH_DOMAIN, family)
        if address in cached.values() or fetch(proxy, address) != FRESH_DOMAIN:
            failures.append(f"IPv{family} could not allocate a new address without reusing a cached one.")
    return failures + check_cached(proxy, cached, "after allocating a new name")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True, help="Path to the bundled sing-box used by Flow.")
    parser.add_argument("--crash", action="store_true", help="Kill routers before any periodic metadata save.")
    cache = parser.add_mutually_exclusive_group()
    cache.add_argument("--without-cache", dest="cache_mode", action="store_const", const="memory",
                       help="Reproduce the previous in-memory configuration.")
    cache.add_argument("--legacy-cache", dest="cache_mode", action="store_const", const="legacy",
                       help="Use the shared database without the Flow durability setting.")
    parser.set_defaults(cache_mode="durable")
    args = parser.parse_args()
    core = args.core.resolve(strict=True)

    with contextlib.ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="flow-fakeip-qa-"))
        origins = {domain: stack.enter_context(origin(domain)) for domain in (*DOMAINS, FRESH_DOMAIN)}
        with router(core, directory, origins, args.cache_mode, args.crash) as (dns, proxy):
            cached = {(domain, family): lookup(dns, domain, family) for family in (4, 6) for domain in DOMAINS}
            failures = check_cached(proxy, cached, "initial router")
            if failures:
                parser.exit(1, "\n".join(failures) + "\n")
        with router(core, directory, origins, args.cache_mode, args.crash) as (dns, proxy):
            failures = check_cached(proxy, cached, "replacement before any new DNS lookup")
            for family in (4, 6):
                for domain in reversed(DOMAINS):
                    address = lookup(dns, domain, family)
                    if address != cached[domain, family]:
                        failures.append(f"IPv{family} DNS reassigned {domain} to {address} after replacement")
            failures += check_cached(proxy, cached, "replacement after reverse-order DNS lookups")
            if not args.crash:
                failures += check_new_allocation(dns, proxy, cached)
        if failures:
            parser.exit(1, "\n".join(failures) + "\n")
        if args.crash:
            with router(core, directory, origins, args.cache_mode) as (dns, proxy):
                failures = check_cached(proxy, cached, "second replacement before any new DNS lookup")
                failures += check_new_allocation(dns, proxy, cached)
            if failures:
                parser.exit(1, "\n".join(failures) + "\n")
    print("Previously issued IPv4 and IPv6 addresses reached the same two origins after router replacement.")


if __name__ == "__main__":
    main()
