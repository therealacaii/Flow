#!/usr/bin/env python3
"""Observe Flow TUN recovery in one host-only Tart VM."""
import argparse
import asyncio
import base64
from collections import Counter
from contextlib import asynccontextmanager, contextmanager, suppress
import ctypes
import hashlib
import io
import ipaddress
import itertools
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import uuid

VM = "flow-killswitch-qa"
HOST_NETWORK = ipaddress.ip_network("192.168.128.0/24")
HOST_V6 = ipaddress.ip_network("fc00::/7")
FIXTURE = re.compile(r"/private/tmp/flow-killswitch-qa\.[A-Za-z0-9]{8}")
ROOT_STAGE = re.compile(r"/private/tmp/flow-vpn-root\.[A-Za-z0-9]{8}")
DOMAIN = "guarded.flow-qa.invalid"
REPLACEMENT_DOMAIN = "updated.flow-qa.invalid"
GUARD_SOCKET = Path("/private/var/run/io.github.therealacaii.Flow.guard")
ROUTER_FAILURES = ("crash", "restart")
HOST_FAILURES = ("host-kill", "host-term")
CLIENT_FAILURES = ("client-eof", "main-eof")
PROBE_SOURCE_PORTS = range(25000, 27000)
probe_ports = itertools.cycle(PROBE_SOURCE_PORTS)
CONJUNCTION_MATRIX = {
    "before": {("first", "guarded"): "proxy", ("first", "updated"): "direct",
               ("second", "guarded"): "direct", ("second", "updated"): "direct"},
    "after": {("first", "guarded"): "direct", ("first", "updated"): "direct",
              ("second", "guarded"): "direct", ("second", "updated"): "proxy-replacement"},
}
CONJUNCTION_DOMAINS = {"guarded": DOMAIN, "updated": REPLACEMENT_DOMAIN}
CONJUNCTION_FAKE_IPV6 = "2001:2::/48"
CONJUNCTION_CLIENT = r"""
#include <curl/curl.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 6 || curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 2;
    CURL *request = curl_easy_init();
    if (!request) return 2;
    char url[1024], pin[1024];
    snprintf(url, sizeof(url), "%s://%s:%s/flow-qa/%s", argv[4][0] ? "https" : "http", argv[1], argv[2], argv[3]);
    curl_easy_setopt(request, CURLOPT_URL, url);
    curl_easy_setopt(request, CURLOPT_IPRESOLVE, CURL_IPRESOLVE_V6);
    curl_easy_setopt(request, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    curl_easy_setopt(request, CURLOPT_NOPROXY, "*");
    curl_easy_setopt(request, CURLOPT_TIMEOUT_MS, 6000L);
    curl_easy_setopt(request, CURLOPT_FAILONERROR, 1L);
    if (argv[4][0]) curl_easy_setopt(request, CURLOPT_CAINFO, argv[4]);
    curl_easy_setopt(request, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(request, CURLOPT_SSL_VERIFYHOST, 2L);
    struct curl_slist *resolve = NULL;
    if (argv[5][0]) {
        snprintf(pin, sizeof(pin), "%s:%s:[%s]", argv[1], argv[2], argv[5]);
        resolve = curl_slist_append(NULL, pin);
        if (!resolve) return 2;
        curl_easy_setopt(request, CURLOPT_RESOLVE, resolve);
    }
    CURLcode result = curl_easy_perform(request);
    char *address = NULL;
    if (result == CURLE_OK && curl_easy_getinfo(request, CURLINFO_PRIMARY_IP, &address) == CURLE_OK && address) {
        fprintf(stderr, "%s\n", address);
    } else {
        long socket_error = 0;
        curl_easy_getinfo(request, CURLINFO_OS_ERRNO, &socket_error);
        fprintf(stderr, "%s (socket errno %ld)\n", curl_easy_strerror(result), socket_error);
    }
    curl_slist_free_all(resolve);
    curl_easy_cleanup(request);
    curl_global_cleanup();
    return result == CURLE_OK ? 0 : 1;
}
"""


def expect(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def command(*args):
    return subprocess.check_output(args, text=True, timeout=20)


def vm_exec(tart, *args):
    return (str(tart), "exec", VM, *args)


def addresses(text):
    return [ipaddress.ip_address(line.split()[1].split("%")[0])
            for line in text.splitlines() if line.lstrip().startswith(("inet ", "inet6 "))]


def host_and_guest(tart):
    model = command(*vm_exec(tart, "/usr/sbin/sysctl", "-n", "hw.model"))
    expect(model.startswith("VirtualMac"), "The target must be a virtual Mac.")
    command(*vm_exec(tart, "/usr/bin/sudo", "-n", "/usr/bin/true"))
    host4 = next(line.split()[-1] for line in command(
        *vm_exec(tart, "/usr/sbin/ipconfig", "getpacket", "en0")).splitlines() if "server_identifier " in line)
    guest_addrs = addresses(command(*vm_exec(tart, "/sbin/ifconfig", "en0")))
    expect(ipaddress.ip_address(host4) in HOST_NETWORK, "Expected Tart host-only networking.")
    guest4 = next(str(address) for address in guest_addrs if address in HOST_NETWORK)
    bridge = next(block for block in re.split(r"(?=^\w[^:\n]*: flags=)", command("/sbin/ifconfig"), flags=re.M)
                  if re.match(r"^bridge\d+:", block) and ipaddress.ip_address(host4) in addresses(block))
    def ula(items):
        return next(str(address) for address in items if address in HOST_V6)
    return [host4, ula(addresses(bridge))], [guest4, ula(guest_addrs)]


class Observer:
    def __init__(self, host, guest, check_udp, guard_review):
        self.host, self.guest = host, guest
        self.check_udp = check_udp
        self.origins, self.proxies, self.servers = [], [], []
        self.replacements = [] if guard_review else None
        self.datagram_transports = []
        self.hits = Counter()
        self.phase = ["bootstrap", "bootstrap"]
        self.direct_by_phase = [Counter(), Counter()]
        self.direct_from_probe = [Counter(), Counter()]

    async def listener(self, reader, writer, kind, family):
        try:
            peer = writer.get_extra_info("peername")
            if peer[0] not in self.guest:
                return
            if kind.startswith("proxy"):
                async def read(n):
                    return await asyncio.wait_for(reader.readexactly(n), 2)
                version, count = await read(2)
                if version != 5 or 0 not in await read(count):
                    return
                writer.write(b"\x05\x00")
                await writer.drain()
                version, method, _, address_type = await read(4)
                if version != 5 or method != 1 or address_type not in (1, 4):
                    return
                family = 0 if address_type == 1 else 1
                target = str(ipaddress.ip_address(await read(4 if family == 0 else 16)))
                if target != self.host[family] or struct.unpack("!H", await read(2))[0] != self.origins[family]:
                    return
                self.hits[family, "socks-connect", self.phase[family]] += 1
                writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
            else:
                self.hits[family, kind, "tcp"] += 1
                self.direct_by_phase[family][self.phase[family]] += 1
                if peer[1] in PROBE_SOURCE_PORTS:
                    self.direct_from_probe[family][self.phase[family]] += 1
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
            path = header.split(b" ", 2)[1].decode("ascii")
            if re.fullmatch(r"/flow-qa/[a-z0-9-]+", path) is None:
                return
            if kind == "direct" and path.startswith("/flow-qa/stage-"):
                self.phase[1-family] = path.removeprefix("/flow-qa/stage-")
            self.hits[family, kind, path.removeprefix("/flow-qa/")] += 1
            writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(kind)}\r\nConnection: close\r\n\r\n{kind}".encode())
            await writer.drain()
        except (OSError, EOFError, ValueError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    async def __aenter__(self):
        for i, address in enumerate(self.host):
            listeners = [("direct", self.origins), ("proxy", self.proxies)]
            if self.replacements is not None:
                listeners.append(("proxy-replacement", self.replacements))
            for kind, ports in listeners:
                server = await asyncio.start_server(
                    lambda rd, wr, mode=kind, family=i: self.listener(rd, wr, mode, family), address, 0)
                ports.append(server.sockets[0].getsockname()[1])
                self.servers.append(server)
            if self.check_udp:
                loop = asyncio.get_running_loop()
                transport, _ = await loop.create_datagram_endpoint(
                    lambda family=i: DatagramObserver(self, family),
                    local_addr=(address, self.origins[i]))
                self.datagram_transports.append(transport)
        return self

    async def __aexit__(self, *exc):
        for transport in self.datagram_transports:
            transport.close()
        for server in self.servers:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in self.servers))


def conjunction_tls(directory):
    ca, ca_key, cert, key = (directory / name for name in ("ca.pem", "ca.key", "site.pem", "site.key"))
    request, extensions = (directory / name for name in ("request.pem", "extensions.conf"))
    san = ",".join("DNS:" + domain for domain in CONJUNCTION_DOMAINS.values())
    extensions.write_text(f"basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n")
    for args in (
        ("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=Flow isolated QA root",
         "-addext", "basicConstraints=critical,CA:TRUE", "-keyout", ca_key, "-out", ca),
        ("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + DOMAIN,
         "-keyout", key, "-out", request),
        ("x509", "-req", "-days", "1", "-in", request, "-CA", ca, "-CAkey", ca_key,
         "-CAcreateserial", "-extfile", extensions, "-out", cert),
    ):
        subprocess.run(("/usr/bin/openssl", *args), check=True, timeout=15, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    return context, ca.read_bytes()


class ConjunctionObserver:
    def __init__(self, host, guest, context):
        self.host, self.guest, self.context = host, guest, context
        self.servers, self.proxy_ports = [], {}
        self.names, self.requests = {}, Counter()
        self.direct_tls = 0
        context.set_servername_callback(lambda conn, name, _: self.names.update({conn: name}))

    async def page(self, reader, writer, route):
        ssl_object = writer.get_extra_info("ssl_object")
        server_name = self.names.pop(ssl_object, None)
        try:
            if route == "direct":
                if writer.get_extra_info("peername")[0] != self.guest[1]:
                    return
                self.direct_tls += 1
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 4)
            path = header.split(b" ", 2)[1].decode("ascii")
            if re.fullmatch(r"/flow-qa/[a-z0-9-]+", path) is None:
                return
            hosts = tuple(line.partition(b":")[2].strip().decode("ascii").lower()
                          for line in header.split(b"\r\n")[1:] if line.partition(b":")[0].lower() == b"host")
            self.requests[path.removeprefix("/flow-qa/"), route, server_name, hosts] += 1
            writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(route)}\r\nConnection: close\r\n\r\n{route}".encode())
            await writer.drain()
        except (OSError, EOFError, ValueError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    async def proxy(self, reader, writer, port):
        backend = None
        try:
            if writer.get_extra_info("peername")[0] != self.guest[0]:
                return

            async def read(size):
                return await asyncio.wait_for(reader.readexactly(size), 3)

            version, count = await read(2)
            if version != 5 or 0 not in await read(count):
                return
            writer.write(b"\x05\x00")
            await writer.drain()
            version, operation, reserved, address_type = await read(4)
            if (version, operation, reserved) != (5, 1, 0):
                return
            if address_type == 4:
                target = str(ipaddress.ip_address(await read(16)))
                valid_target = target == self.host[1]
            elif address_type == 3:
                (size,) = await read(1)
                target = (await read(size)).decode("ascii").lower()
                valid_target = target in CONJUNCTION_DOMAINS.values()
            else:
                return
            if not valid_target or int.from_bytes(await read(2), "big") != self.origin_port:
                return
            inbound, backend = await asyncio.open_connection("::1", port)
            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()

            async def transfer(source, destination):
                while True:
                    data = await source.read(16384)
                    if not data:
                        if destination.can_write_eof():
                            destination.write_eof()
                        return
                    destination.write(data)
                    await destination.drain()

            await asyncio.wait_for(asyncio.gather(transfer(reader, backend), transfer(inbound, writer)), 8)
        except (OSError, EOFError, ValueError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()
            if backend:
                backend.close()

    async def __aenter__(self):
        origin = await asyncio.start_server(lambda r, w: self.page(r, w, "direct"), self.host[1], 0, ssl=self.context)
        self.origin_port = origin.sockets[0].getsockname()[1]
        self.servers.append(origin)
        for route in ("proxy", "proxy-replacement"):
            backend = await asyncio.start_server(lambda r, w, name=route: self.page(r, w, name), "::1", 0, ssl=self.context)
            port = backend.sockets[0].getsockname()[1]
            proxy = await asyncio.start_server(lambda r, w, destination=port: self.proxy(r, w, destination), self.host[0], 0)
            self.servers.extend((backend, proxy))
            self.proxy_ports[route] = proxy.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        for server in self.servers:
            server.close()
        await asyncio.gather(*(server.wait_closed() for server in self.servers))


class DatagramObserver(asyncio.DatagramProtocol):
    def __init__(self, observer, family):
        self.observer, self.family = observer, family

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        if peer[0] not in self.observer.guest:
            return
        if not re.fullmatch(rb"flow-qa-udp:[a-z-]+", data):
            return
        phase = data.decode().removeprefix("flow-qa-udp:")
        direction = "direct" if peer[1] in PROBE_SOURCE_PORTS else "relayed"
        self.observer.hits[self.family, "udp-" + direction, phase] += 1
        self.transport.sendto(direction.encode(), peer)


def stage(tart, folder, bundle, include_production_script, public_files=None):
    paths = [bundle / "Contents/Helpers" / name for name in ("FlowVPNHost", "sing-box")]
    paths.append(Path(__file__).resolve())
    extra = dict(public_files or {})
    if include_production_script:
        ipc = Path(__file__).resolve().parents[2] / "Sources/FlowVPNIPC/FlowVPNIPC.swift"
        script = re.search(r'(?ms)^    public static let stageAndRun = #"""\n(.*?)^    """#$', ipc.read_text())
        expect(script is not None, "Could not extract FlowVPNIPC.stageAndRun verbatim.")
        extra["stage-and-run.sh"] = textwrap.dedent(script[1]).removesuffix("\n").encode()
    with tempfile.TemporaryFile() as archive:
        with tarfile.open(fileobj=archive, mode="w") as writer:
            for path in paths:
                writer.add(path, arcname=path.name, recursive=False)
            for name, body in extra.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(body)
                entry.mode = 0o600
                writer.addfile(entry, io.BytesIO(body))
        archive.seek(0)
        subprocess.run((str(tart), "exec", "-i", VM, "/usr/bin/tar", "-xf", "-", "-C", folder),
                       stdin=archive, timeout=60, check=True)
    names = [p.name for p in paths] + list(extra)
    local_hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]
    local_hashes += [hashlib.sha256(body).hexdigest() for body in extra.values()]
    remote = command(*vm_exec(tart, "/usr/bin/shasum", "-a", "256", *(f"{folder}/{name}" for name in names)))
    expect([line.split()[0] for line in remote.splitlines()] == local_hashes, "Fixture hashes differ.")
    if include_production_script:
        print(f"Production staging script SHA-256={hashlib.sha256(extra['stage-and-run.sh']).hexdigest()}", flush=True)


async def host_conjunction_test(args, tart, hosts, guests):
    folder = command(*vm_exec(tart, "/usr/bin/mktemp", "-d", "/private/tmp/flow-killswitch-qa.XXXXXXXX")).strip()
    expect(FIXTURE.fullmatch(folder), "Unexpected guest fixture directory.")
    with tempfile.TemporaryDirectory(prefix="flow-conjunction-tls-") as temporary:
        context, certificate = conjunction_tls(Path(temporary))
        await asyncio.to_thread(stage, tart, folder, args.bundle, True, {"conjunction-ca.pem": certificate})
        async with ConjunctionObserver(hosts, guests, context) as observer:
            settings = dict(target=hosts[1], port=observer.origin_port, upstream=hosts[0],
                            upstream_port=observer.proxy_ports["proxy"], replacement_port=observer.proxy_ports["proxy-replacement"],
                            scope="rules", rule_kind="conjunction", udp=False, strict=True)
            test = await asyncio.create_subprocess_exec(*vm_exec(tart, "/usr/bin/python3",
                f"{folder}/{Path(__file__).name}", "--guest", folder, json.dumps(settings)))
            if await test.wait() != 0:
                raise RuntimeError(f"Guest HTTPS conjunction failed. Host saw {dict(observer.requests)}.")
            for phase, matrix in CONJUNCTION_MATRIX.items():
                for (client, site), route in matrix.items():
                    probe = f"conjunction-{phase}-{client}-{site}"
                    domain = CONJUNCTION_DOMAINS[site]
                    observed = Counter({(observed_route, name, headers): count for
                                        (label, observed_route, name, headers), count in observer.requests.items() if label == probe})
                    expect(observed == {(route, domain, (f"{domain}:{observer.origin_port}",)): 1},
                           f"{probe}: observer saw {observed}; expected one {route} request with matching TLS SNI and HTTP Host.")
            expect(observer.requests["after-conjunction-stop", "direct", DOMAIN, (f"{DOMAIN}:{observer.origin_port}",)] == 1,
                   "Direct HTTPS did not recover after the conjunction fixture.")
            expect(observer.requests["before-conjunction-start", "direct", DOMAIN, (f"{DOMAIN}:{observer.origin_port}",)] == 1,
                   "The direct control did not reach HTTPS before starting the conjunction fixture.")
            expect(observer.direct_tls == 8,
                   "Expected six unpaired direct HTTPS requests, one before TUN and one after release.")
            print("IPv6 independent TLS observer verified both sites and apps before and after commit, and direct HTTPS after stop.", flush=True)


class OnLinkDatagrams(asyncio.DatagramProtocol):
    def __init__(self, hits, path):
        self.hits, self.path = hits, path

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        if re.fullmatch(rb"[a-z0-9-]+", data):
            label = data.decode()
            self.hits["udp", self.path, label] += 1
            if self.path == "direct" and not label.startswith("ordinary-released"):
                if not ipaddress.ip_address(peer[0].split("%")[0]).is_link_local:
                    self.hits["udp", "unexpected-source", label] += 1
            self.transport.sendto(self.path.encode(), peer)


@asynccontextmanager
async def onlink_observer(host, proxy_host, core):
    hits = Counter()
    streams, datagrams = [], []
    process = None

    async def serve(reader, writer, path):
        hits["tcp", path, "connect"] += 1
        try:
            request = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
            match = re.match(rb"GET /flow-qa/([a-z0-9-]+) HTTP/1\.1\r\n", request)
            if match:
                label = match[1].decode()
                hits["tcp", path, label] += 1
                if path == "direct" and not label.startswith("ordinary-released"):
                    address = writer.get_extra_info("peername")[0].split("%")[0]
                    if not ipaddress.ip_address(address).is_link_local:
                        hits["tcp", "unexpected-source", label] += 1
                writer.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(path)}\r\nConnection: close\r\n\r\n{path}".encode())
                await writer.drain()
        except (OSError, EOFError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    async def dual_listener(address, path):
        stream = await asyncio.start_server(lambda r, w: serve(r, w, path), address, 0)
        streams.append(stream)
        port = stream.sockets[0].getsockname()[1]
        transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: OnLinkDatagrams(hits, path), local_addr=(address, port))
        datagrams.append(transport)
        return port

    try:
        ports = [await dual_listener(host, "direct") for _ in range(3)]
        conjunction_port = await dual_listener(host, "direct")
        proxy_target = await dual_listener("::1", "vpn")
        # A standalone, authenticated test exit listens solely on the Tart bridge.
        # Its fixed loopback destination gives the observer independent evidence for
        # TCP and UDP even though both Flow paths target the same guest-visible IPv6.
        with socket.socket() as reserve:
            reserve.bind((proxy_host, 0))
            proxy_port = reserve.getsockname()[1]
        key = base64.b64encode(os.urandom(16)).decode()
        shadowsocks = dict(type="shadowsocks", method="2022-blake3-aes-128-gcm", password=key)
        exit_config = dict(inbounds=[dict(**shadowsocks, listen=proxy_host, listen_port=proxy_port, tag="fixture")],
                           route=dict(rules=[dict(inbound=["fixture"], ip_cidr=[host + "/128"],
                                                  port=[*ports, conjunction_port],
                                                  action="route", outbound="direct", override_address="::1",
                                                  override_port=proxy_target)], final="reject"),
                           outbounds=[dict(type="direct", tag="direct"), dict(type="block", tag="reject")])
        process = await asyncio.create_subprocess_exec(core, "run", "-c", "stdin", stdin=asyncio.subprocess.PIPE,
                                                       stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        process.stdin.write(json.dumps(exit_config).encode())
        await process.stdin.drain()
        process.stdin.close()
        settings = dict(target=host, ports=ports, conjunction_port=conjunction_port)
        upstream = dict(**shadowsocks, tag="selected", server=proxy_host, server_port=proxy_port)
        try:
            yield settings, upstream, hits
            expect(process.returncode is None, "The authenticated QA VPN exit stopped during the test.")
        except Exception:
            if process.returncode is None:
                process.terminate()
                await asyncio.wait_for(process.wait(), 10)
            print("Host fixture VPN exit:", (await process.stdout.read()).decode(), flush=True)
            raise
    finally:
        if process is not None and process.returncode is None:
            process.terminate()
            await asyncio.wait_for(process.wait(), 10)
        for transport in datagrams:
            transport.close()
        for stream in streams:
            stream.close()
        await asyncio.gather(*(stream.wait_closed() for stream in streams))


def onlink_expectations():
    initial = ("direct", "vpn", "")
    swapped = ("vpn", "direct", "")
    blocked = ("", "", "")
    return {
        "ordinary": initial, "ordinary-released": ("direct",) * 3,
        "strict": initial, "strict-idle": initial, "strict-applied": swapped, "strict-held": blocked,
        "strict-recovered": swapped,
    }


ONLINK_CONJUNCTION = {
    ("first", DOMAIN): "direct",
    ("first", REPLACEMENT_DOMAIN): "vpn",
    ("second", DOMAIN): "vpn",
    ("second", REPLACEMENT_DOMAIN): "vpn",
}


def conjunction_label(client, domain):
    return f"onlink-{client}-{domain.split('.')[0]}"


async def host_onlink_test(args, tart, hosts):
    folder = command(*vm_exec(tart, "/usr/bin/mktemp", "-d", "/private/tmp/flow-killswitch-qa.XXXXXXXX")).strip()
    expect(FIXTURE.fullmatch(folder), "Unexpected guest fixture directory.")
    async with onlink_observer(hosts[1], hosts[0], args.bundle / "Contents/Helpers/sing-box") as (settings, upstream, hits):
        await asyncio.to_thread(stage, tart, folder, args.bundle, True,
                                {"onlink-upstream.json": json.dumps(upstream).encode()})
        settings["onlink_ipv6"] = True
        test = await asyncio.create_subprocess_exec(*vm_exec(tart, "/usr/bin/python3",
            f"{folder}/{Path(__file__).name}", "--guest", folder, json.dumps(settings)))
        expect(await test.wait() == 0, f"Guest on-link test failed. Observer saw {dict(hits)}.")
        expected = Counter()
        for phase, destinations in onlink_expectations().items():
            for index, path in enumerate(destinations):
                if path:
                    expected["tcp", path, "connect"] += 1
                    for transport in ("tcp", "udp"):
                        expected[transport, path, f"{phase}-{index}"] += 1
        for (client, domain), path in ONLINK_CONJUNCTION.items():
            expected["tcp", path, "connect"] += 1
            expected["tcp", path, conjunction_label(client, domain)] += 1
        expect(hits == expected, f"Unexpected on-link observer traffic. Missing: {expected - hits}; extra: {hits - expected}.")
        print("Independent observers confirmed direct/VPN/block policy for TCP and UDP, including hot apply, guard hold, and release.", flush=True)


def onlink_payload(config, upstream, strict, changed, conjunction_bundle):
    target = config["target"]
    # This is the same one-host split capture that Flow generates from an
    # entered literal /128. Its strict version defaults to the VPN exit.
    tunnel = dict(type="tun", tag="tun-in", auto_route=True, stack="gvisor" if strict else "system", mtu=1400, dns_mode="disabled",
                  address=["fd42:706f:746f:6b::1/126"], route_address=[target + "/128"])
    direct_port, vpn_port, block_port = config["ports"]
    if changed:
        direct_port, vpn_port = vpn_port, direct_port
    rules = [dict(ip_cidr=[target + "/128"], port=[port], action="route", outbound=outbound)
             for port, outbound in ((direct_port, "direct"), (vpn_port, "selected"))]
    rules.append(dict(ip_cidr=[target + "/128"], port=[block_port], action="reject"))
    if strict:
        # Restrict sniffing to the conjunction port. The other paths continue
        # exercising IP + port routing for both TCP and UDP.
        conjunction_match = dict(inbound=["tun-in"], ip_cidr=[target + "/128"], port=[config["conjunction_port"]])
        rules.append(dict(**conjunction_match, action="sniff", sniffer=["http"], timeout="300ms"))
        rules.append(dict(type="logical", mode="and", rules=[conjunction_match, dict(domain=[DOMAIN]),
                           dict(process_path_regex=["^" + re.escape(str(conjunction_bundle) + "/")])],
                          action="route", outbound="direct"))
    relay_port, _ = fixture_ports()
    link = dict(type="shadowsocks", method="2022-blake3-aes-128-gcm",
                password=base64.b64encode(os.urandom(16)).decode())
    router = dict(log=dict(level="debug", output=config["router_log"]), inbounds=[tunnel],
                  outbounds=[dict(**link, tag="selected", server="127.0.0.1", server_port=relay_port, bind_interface="lo0"),
                             dict(type="direct", tag="direct", flow_onlink_ipv6=[target])],
                  route=dict(auto_detect_interface=True, find_process=strict, rules=rules, final="selected"))
    relay = dict(log=dict(level="debug", output=config["relay_log"]),
                 inbounds=[dict(**link, listen="127.0.0.1", listen_port=relay_port)],
                 outbounds=[upstream], route=dict(auto_detect_interface=True, final="selected"))
    return plistlib.dumps(dict(configuration=json.dumps(router).encode(), dnsPort=0, domains=[],
                                relayConfiguration=json.dumps(relay).encode(),
                                retainProtection=strict, captureGeometry=json.dumps(tunnel, sort_keys=True).encode()),
                          fmt=plistlib.FMT_BINARY)


async def guest_onlink_probe(target, port, phase, transport, timeout):
    kind = socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET6, kind) as wire:
        wire.setblocking(False)
        loop = asyncio.get_running_loop()
        async def exchange():
            await loop.sock_connect(wire, (target, port, 0, 0))
            if transport == "udp":
                await loop.sock_sendall(wire, phase.encode())
                return (await loop.sock_recv(wire, 32)).decode()
            await loop.sock_sendall(wire, (f"GET /flow-qa/{phase} HTTP/1.1\r\nHost: fixture.invalid\r\n"
                                          "Connection: close\r\n\r\n").encode())
            response = bytearray()
            while chunk := await loop.sock_recv(wire, 1024):
                response.extend(chunk)
            return response.partition(b"\r\n\r\n")[2].decode()
        try:
            return await asyncio.wait_for(exchange(), timeout)
        except (OSError, asyncio.TimeoutError):
            return ""


async def guest_onlink_session(folder, config):
    expect(os.geteuid() != 0, "The on-link probe client must be an unprivileged user.")
    target = config["target"]
    expect(ipaddress.IPv6Address(target) in HOST_V6, "Expected one host-only on-link IPv6 destination.")
    expect(route_interface(target) == "en0", "The observer must start out on en0.")
    neighbors = command("/usr/sbin/ndp", "-an").splitlines()
    expect(not any(row.split()[0].split("%")[0] == target for row in neighbors if row.split()),
           "The observer already has a neighbor-cache entry. Restart the test VM for a cold run.")
    expect(not os.path.lexists(GUARD_SOCKET), "A guardian already owns the guest.")
    host, core, script = folder / "FlowVPNHost", folder / "sing-box", folder / "stage-and-run.sh"
    upstream = json.loads((folder / "onlink-upstream.json").read_text())
    config["router_log"] = str(folder / "router.log")
    config["relay_log"] = str(folder / "relay.log")
    bundles, clients = compile_conjunction_clients(folder)

    async def probe(label, port, transport, expected):
        result = await guest_onlink_probe(target, port, label, transport, 5 if expected else .65)
        expect(result == expected, f"{label} {transport}: expected {expected or 'blocked'}, got {result or 'no reply'}.")

    async def check(phase):
        choices = tuple(enumerate(onlink_expectations()[phase]))
        if phase == "strict":
            # Inspect the VPN port before any direct connection can resolve the neighbor.
            choices = (choices[1], choices[0], choices[2])
        for index, expected in choices:
            for transport in ("tcp", "udp"):
                await probe(f"{phase}-{index}", config["ports"][index], transport, expected)
                if phase != "ordinary-released":
                    check_capture(phase)

    def check_capture(phase):
        rows = [line.split() for line in command("/usr/sbin/netstat", "-nr", "-f", "inet6").splitlines()]
        on_target = [row for row in rows if len(row) >= 4 and row[0].split("/")[0].split("%")[0] == target]
        expect(not any(row[3] == "en0" for row in on_target),
               f"{phase}: macOS created a physical host route to the captured address.")
        expect(any(re.fullmatch(r"utun[0-9]+", row[3]) for row in on_target),
               f"{phase}: the tunnel no longer owns the captured address.")

    async def check_conjunction():
        for (client, domain), expected in ONLINK_CONJUNCTION.items():
            label = conjunction_label(client, domain)
            process = await asyncio.create_subprocess_exec(clients[client], domain, str(config["conjunction_port"]),
                label, "", target, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            response, detail = await process.communicate()
            expect(process.returncode == 0 and response == expected.encode(),
                   f"{label}: expected {expected}, got {response or detail}.")

    for strict in (True, False):
        name = "strict" if strict else "ordinary"
        primary = None
        try:
            payload = onlink_payload(config, upstream, strict, False, bundles["first"])
            async with helper_connection(host, core, payload, script) as (peer, _, original):
                if strict:
                    await expect_frame(peer, b"\x80")
                stage_path, argv = await asyncio.to_thread(staged_identity, original)
                main = await asyncio.to_thread(owned_main, None, argv)
                primary = main, argv
                staged_core = stage_path / "core"
                for _ in range(100):
                    utun = await asyncio.to_thread(route_interface, target)
                    if re.fullmatch(r"utun\d+", utun):
                        break
                    await asyncio.sleep(.05)
                else:
                    with suppress(asyncio.TimeoutError):
                        status = await asyncio.wait_for(asyncio.get_running_loop().sock_recv(peer, 1), .2)
                        raise RuntimeError(f"IPv6 /128 not captured. Helper status: {status.hex() or 'EOF'}.")
                    raise RuntimeError("The explicit IPv6 /128 was not captured.")
                check_capture(name)
                # The ordinary helper starts its local relay after the router.
                relay = json.loads(plistlib.loads(payload)["relayConfiguration"])
                relay_port = relay["inbounds"][0]["listen_port"]
                for _ in range(100):
                    try:
                        _, ready = await asyncio.open_connection("127.0.0.1", relay_port)
                    except OSError:
                        await asyncio.sleep(.05)
                    else:
                        ready.close()
                        await ready.wait_closed()
                        break
                else:
                    raise RuntimeError("The test VPN relay did not start.")
                await check(name)
                check_capture(name)
                expect(await asyncio.to_thread(route_interface, target) == utun, "Direct egress removed the global /128 capture.")
                if strict:
                    await check_conjunction()
                    # Check again after the peer's reachable entry can become stale.
                    await asyncio.sleep(50)
                    await check("strict-idle")
                    await asyncio.sleep(7)
                    check_capture("strict-idle")
                    candidate = onlink_payload(config, upstream, True, True, bundles["first"])
                    wrapper = plistlib.dumps(dict(session=argv[3], payload=candidate), fmt=plistlib.FMT_BINARY)
                    async with helper_connection(host, core, wrapper, script) as (secondary, _, _):
                        await expect_frame(peer, b"\x81")
                        await expect_frame(secondary, b"\x82")
                        await send_command(secondary, b"C")
                        await expect_frame(peer, b"\x83")
                        await expect_frame(peer, b"\x82")
                        await expect_frame(secondary, b"\x00")
                    await check("strict-applied")
                    pids = await asyncio.to_thread(core_children, main, staged_core)
                    expect(pids, "Expected the live router before simulating a failure.")
                    await asyncio.to_thread(signal_primary, None, argv, main, "KILL")
                    await expect_frame(peer, b"\x84", interim=(b"\x81",))
                    await wait_for_cores_to_exit(pids, staged_core)
                    expect(await asyncio.to_thread(route_interface, target) == utun, "The guardian lost the IPv6 /128.")
                    check_capture("strict-held")
                    await check("strict-held")
                    await send_command(peer, b"R")
                    await expect_frame(peer, b"\x82")
                    await check("strict-recovered")
                    await send_command(peer, b"S")
                else:
                    peer.shutdown(socket.SHUT_WR)
                await expect_frame(peer, b"\x00")
            await check_fixture_owners_exited(primary)
            expect(await asyncio.to_thread(route_interface, target) == "en0", "The original IPv6 route was not restored.")
            if not strict:
                # Run the live direct control after both sessions so it cannot
                # warm the ordinary session’s neighbor entry before capture.
                await check("ordinary-released")
        except Exception:
            with suppress(OSError, subprocess.SubprocessError):
                print("Guest fixture router:", command("/usr/bin/sudo", "-n", "/bin/cat", config["router_log"]), flush=True)
                print("Guest fixture relay:", command("/usr/bin/sudo", "-n", "/bin/cat", config["relay_log"]), flush=True)
            raise
        finally:
            if strict:
                await cleanup_fixture_guard(host, core, primary, script)


async def host_test(args):
    tart = args.tart.resolve()
    hosts, guests = host_and_guest(tart)
    if args.onlink_ipv6:
        await host_onlink_test(args, tart, hosts)
        return
    if args.rule_kind == "conjunction":
        await host_conjunction_test(args, tart, hosts, guests)
        return
    if args.site_cache:
        folder = command(*vm_exec(tart, "/usr/bin/mktemp", "-d", "/private/tmp/flow-killswitch-qa.XXXXXXXX")).strip()
        expect(FIXTURE.fullmatch(folder), "Unexpected guest fixture directory.")
        await asyncio.to_thread(stage, tart, folder, args.bundle, True)
        async with Observer(hosts, guests, False, False) as observer:
            settings = dict(site_cache=True, apple_authorized=args.apple_authorized,
                            direct=dict(target=hosts[0], port=observer.origins[0]))
            test = await asyncio.create_subprocess_exec(*vm_exec(tart, "/usr/bin/python3",
                f"{folder}/{Path(__file__).name}", "--guest", folder, json.dumps(settings)))
            expect(await test.wait() == 0, "Ordinary TUN cache handoff failed in the guest.")
            expect(observer.hits[0, "direct", "cache-released"] >= 3,
                   "External HTTP observer did not confirm the restored direct route.")
        return
    async with Observer(hosts, guests, args.udp, args.guard_review) as observer:
        if not args.baseline_only:
            folder = command(*vm_exec(tart, "/usr/bin/mktemp", "-d", "/private/tmp/flow-killswitch-qa.XXXXXXXX")).strip()
            expect(FIXTURE.fullmatch(folder), "Unexpected guest fixture directory.")
            await asyncio.to_thread(stage, tart, folder, args.bundle, args.staged_smoke)
            print(f"Guest fixture hashes checked at {folder}.", flush=True)
        for family in args.families:
            label = ("IPv4", "IPv6")[family]
            address = f"[{hosts[family]}]" if family else hosts[family]
            port = observer.origins[family]
            result = await asyncio.to_thread(command, *vm_exec(tart, "/usr/bin/curl", "-fsS",
                "--noproxy", "*", "--max-time", "4", f"http://{address}:{port}/flow-qa/baseline"))
            expect(result == "direct" and observer.hits[family, "direct", "baseline"] == 1,
                   f"{label} control must reach the observer directly.")
            print(f"{label} host-only direct baseline passed.", flush=True)
            if args.baseline_only:
                continue
            settings = dict(target=hosts[family], port=port, upstream=hosts[1-family],
                            upstream_port=observer.proxies[1-family], direct_port=observer.origins[1-family],
                            scope=args.scope, rule_kind=args.rule_kind, udp=args.udp, strict=args.strict,
                            rearm=args.rearm)
            if args.staged_smoke:
                settings["staged_smoke"] = True
                settings["apple_authorized"] = args.apple_authorized
            elif args.guard_review:
                settings["replacement_port"] = observer.replacements[1-family]
            first = observer.hits[family, "direct", "tcp"]
            test = await asyncio.create_subprocess_exec(*vm_exec(tart, "/usr/bin/python3",
                f"{folder}/{Path(__file__).name}", "--guest", folder, json.dumps(settings)))
            guest_status = await test.wait()
            if guest_status != 0:
                # Preserve independent evidence even when a guest precondition
                # or protocol assertion fails before the normal verdict.
                failed_stage = observer.phase[family]
                protected_http = (observer.hits[family, "proxy", failed_stage]
                                  + observer.hits[family, "proxy-replacement", failed_stage])
                print(f"{label} failure evidence at {failed_stage}: "
                      f"direct TCP accepts={observer.direct_by_phase[family][failed_stage]}, "
                      f"original-source accepts={observer.direct_from_probe[family][failed_stage]}, "
                      f"SOCKS CONNECT={observer.hits[family, 'socks-connect', failed_stage]}, proxy HTTP={protected_http}, "
                      f"direct UDP={observer.hits[family, 'udp-direct', failed_stage]}, "
                      f"relayed UDP={observer.hits[family, 'udp-relayed', failed_stage]}.", flush=True)
            expect(guest_status == 0, f"{label} guest test failed.")
            if args.staged_smoke:
                failures = ("staged-kill", "staged-eof")
                proxied = ("staged-initial", "staged-fresh-initial", "after-staged-kill")
                if args.rearm:
                    extra = ("staged-owner-term", "staged-fresh-kill", "staged-fresh-owner-term")
                    failures += extra
                    proxied += tuple("after-" + phase for phase in extra)
                switched = ()
                releases = ("after-staged-stop", "after-staged-fresh-stop")
                held = failures
            elif args.guard_review:
                failures = ("policy-staged", "policy-host-kill", "commit-edge", "backup-loss")
                proxied = ("initial-policy", "after-policy-reject", "initial-edge", "initial-backup")
                switched = ("after-policy-commit", "after-policy-host-kill", "after-commit-edge")
                releases = ("after-policy-stop", "after-edge-stop", "after-backup-stop")
                held = failures
                if args.rearm:
                    extra = ("policy-restaged", "policy-owner-term")
                    failures += extra
                    held += extra
                    proxied += ("after-policy-recommit", "after-policy-owner-term")
            else:
                failures = ROUTER_FAILURES + (HOST_FAILURES + CLIENT_FAILURES if args.strict else ())
                recoveries = ROUTER_FAILURES + (HOST_FAILURES if args.strict else ())
                initial = ("initial", "initial-term", "initial-eof") if args.strict else ("initial",)
                proxied = initial + tuple("after-" + phase for phase in recoveries)
                switched = ()
                releases = ("after-live-stop", "after-fresh-stop", "after-main-eof-stop") if args.strict else ("after-stop",)
                held = HOST_FAILURES + CLIENT_FAILURES if args.strict else ()
                if args.rearm:
                    failures += ("rearmed-owner-term",)
                    held += ("rearmed-owner-term",)
                    proxied += ("after-rearmed-owner-term",)
            for phase in proxied:
                expect(observer.hits[family, "proxy", phase] > 0, f"{label} {phase} did not use the proxy.")
            for phase in switched:
                expect(observer.hits[family, "proxy-replacement", phase] > 0
                       and observer.hits[family, "proxy", phase] == 0,
                       f"{label} {phase} did not use only the committed replacement proxy.")
            for phase in proxied + switched + failures:
                expect(observer.hits[family, "direct", phase] == 0, f"{label} {phase} escaped directly.")
            for phase in failures:
                expect(observer.hits[1-family, "direct", "ordinary-" + phase] > 0,
                       f"{label} lost the unrelated direct control during {phase}.")
            for phase in held:
                parked = "parked-" + phase
                expect(observer.hits[family, "proxy", parked] == 0
                       and observer.hits[family, "proxy-replacement", parked] == 0,
                       f"{label} {phase} still dispatched through a proxy while held.")
            shared_ip_direct = observer.hits[family, "direct", "same-ip-control"]
            if args.guard_review and args.scope == "rules":
                for phase in ("same-ip-before-policy", "same-ip-after-policy"):
                    count = observer.hits[family, "direct", phase]
                    expect(count == 1, f"{label} {phase} did not preserve the unrelated shared-IP route.")
                    shared_ip_direct += count
            direct_connections = observer.hits[family, "direct", "tcp"] - first
            actual_after_stop = [observer.hits[family, "direct", phase] for phase in releases]
            expect(shared_ip_direct == ((2 if args.guard_review else 1) if args.scope == "rules" else 0)
                   and all(count == 1 for count in actual_after_stop)
                   and direct_connections == len(releases) + shared_ip_direct,
                   f"{label} unexpected TCP controls: total={direct_connections}, "
                   f"same IP={shared_ip_direct}, after release={actual_after_stop}, "
                   f"by stage including baseline={dict(observer.direct_by_phase[family])}, "
                   f"with original probe source port={dict(observer.direct_from_probe[family])}.")
            print(f"{label} zero direct protected TCP handshakes. Recovery and release controls passed.", flush=True)
            if args.udp:
                for phase in ("before",) + releases:
                    expect(observer.hits[family, "udp-direct", phase] > 0,
                           f"{label} UDP {phase} did not reach the observer directly.")
                for phase in proxied + switched:
                    expect(observer.hits[family, "udp-relayed", phase] > 0,
                           f"{label} UDP {phase} did not reach the observer via the fixture relay.")
                for phase in proxied + switched + failures:
                    expect(observer.hits[family, "udp-direct", phase] == 0,
                           f"{label} protected UDP {phase} escaped directly.")
                for phase in held:
                    parked = "parked-" + phase
                    expect(observer.hits[family, "udp-relayed", parked] == 0
                           and observer.hits[family, "udp-direct", parked] == 0,
                           f"{label} {phase} dispatched a datagram while held.")
                print(f"{label} UDP direct and relayed controls passed. Zero direct protected datagrams.", flush=True)


def make_payload(config, relay_port, dns_port, dns_domain=DOMAIN):
    v6 = ":" in config["target"]
    user_rules = config["scope"] == "rules"
    conjunction = config["rule_kind"] == "conjunction"
    tunnel = dict(type="tun", tag="tun-in", auto_route=True, mtu=1400,
                  stack="gvisor" if user_rules else "system", dns_mode="disabled",
                  address=["fd42:706f:746f:6b::1/126" if v6 else "172.31.255.253/30"],
                  route_address=[CONJUNCTION_FAKE_IPV6] if conjunction else
                                [config["target"] + ("/128" if v6 else "/32")])
    shadowsocks = dict(type="shadowsocks", method="2022-blake3-aes-128-gcm",
                       password=base64.b64encode(os.urandom(16)).decode())
    common = dict(log={"disabled": True}, route=dict(auto_detect_interface=True, final="selected"))
    listener = dict(type="direct", tag="guard-qa-dns", listen="127.0.0.1", listen_port=dns_port)
    dns = dict(servers=[dict(type="hosts", tag="guard-qa-unused"),
                        dict(type="fakeip", tag="guard-qa-site", inet4_range="198.18.0.0/15",
                             inet6_range="2001:2::/48")],
               rules=[dict(inbound=["guard-qa-dns"], domain_suffix=[dns_domain], query_type=["A", "AAAA"],
                           action="route", server="guard-qa-site", rewrite_ttl=5),
                      dict(inbound=["guard-qa-dns"], action="reject")], final="guard-qa-unused")
    router = dict(**common, inbounds=[tunnel, listener], dns=dns, outbounds=[
        dict(**shadowsocks, tag="selected", server="127.0.0.1", server_port=relay_port, bind_interface="lo0")])
    router["route"] = dict(**common["route"], rules=[dict(inbound=["guard-qa-dns"], action="hijack-dns")])
    domains = [dns_domain]
    if conjunction:
        # Both sites resolve to the same physical origin. Keep DNS scope stable
        # across Apply so only the site/app rule and VPN exit change.
        domains = list(CONJUNCTION_DOMAINS.values())
        dns["servers"][0]["predefined"] = dict.fromkeys(domains, [config["target"]])
        dns["rules"][0].pop("domain_suffix")
        dns["rules"][0]["domain"] = domains
        router["experimental"] = dict(cache_file=dict(enabled=True, store_fakeip=True,
                                                      flow_durable_fakeip=True, path="flow-fakeip.db"))
    if user_rules:
        router["outbounds"].append(dict(type="direct", tag="direct", bind_interface="en0"))
        app_rule = config["rule_kind"] in ("app", "both") or conjunction
        domain_rule = config["rule_kind"] in ("domain", "both") or conjunction
        router["route"].update(find_process=app_rule, final="direct",
                               default_domain_resolver="guard-qa-unused",
                               flow_fail_closed=dict(require_process=app_rule, require_domain=domain_rule))
        if domain_rule and not conjunction:
            router["route"]["rules"].append(dict(inbound=["tun-in"], action="sniff", sniffer=["http"], timeout="300ms"))
        if conjunction:
            bundle_prefix = "^" + re.escape(config["conjunction_client"] + "/")
            router["route"]["rules"].append(dict(type="logical", mode="and", rules=[
                dict(domain=[dns_domain]), dict(process_path_regex=[bundle_prefix])],
                action="route", outbound="selected"))
        elif domain_rule:
            router["route"]["rules"].append(dict(domain_suffix=[DOMAIN], action="route", outbound="selected"))
        if app_rule and not conjunction:
            router["route"]["rules"].append(dict(process_path=["/usr/bin/curl"], action="route", outbound="selected"))
    relay = dict(**common, inbounds=[dict(**shadowsocks, listen="127.0.0.1", listen_port=relay_port)],
                 outbounds=[dict(type="socks", tag="selected", server=config["upstream"],
                                 server_port=config["upstream_port"], version="5")])
    if config["udp"]:
        # The observer stands in for a remote exit. Restore the guest's
        # physical interface only after the authenticated loopback relay.
        relay["outbounds"].append(dict(type="direct", tag="udp-observer", bind_interface="en0"))
        relay["route"] = dict(**common["route"], default_domain_resolver="udp-observer-dns",
                              rules=[dict(network=["udp"], action="route", outbound="udp-observer")])
        relay["dns"] = dict(servers=[dict(type="hosts", tag="udp-observer-dns")], final="udp-observer-dns")
    return plistlib.dumps(dict(configuration=json.dumps(router).encode(),
                                relayConfiguration=json.dumps(relay).encode(),
                                dnsPort=dns_port, domains=domains, retainProtection=True,
                                captureGeometry=json.dumps(tunnel, sort_keys=True).encode()), fmt=plistlib.FMT_BINARY)


def check_supplemental_dns(domain=DOMAIN):
    for resolver in command("/usr/sbin/scutil", "--dns").split("\n\n"):
        if domain in resolver and "127.0.0.1" in resolver:
            return True
    return False


def check_test_domain(phase, domain=DOMAIN):
    answer = command("/usr/bin/dscacheutil", "-q", "host", "-a", "name", f"{phase}.{domain}")
    return "ip_address: 198.18." in answer


def route_interface(address):
    family = "-inet6" if ":" in address else "-inet"
    output = command("/sbin/route", "-n", "get", family, address)
    return next(line.split()[1] for line in output.splitlines() if line.lstrip().startswith("interface:"))


def process_rows():
    rows = {}
    for line in command("/bin/ps", "-ww", "-axo", "pid=,ppid=,uid=,command=").splitlines():
        columns = line.split(None, 3)
        if len(columns) == 4:
            pid, parent, uid, argv = columns
            rows[int(pid)] = (int(parent), int(uid), tuple(argv.split()))
    return rows


def belongs_to(rows, pid, ancestor):
    while pid > 1 and pid in rows:
        if pid == ancestor:
            return True
        pid = rows[pid][0]
    return False


def owned_main(process, argv):
    rows = process_rows()
    matching = {pid for pid, (_, uid, args) in rows.items()
                if uid == 0 and args == argv and (process is None or belongs_to(rows, pid, process.pid))}
    # A worker reaper can inherit its parent's argv. The primary is the
    # top-level match from this particular sudo launch and control socket.
    primary = {pid for pid in matching if rows[pid][0] not in matching}
    expect(len(primary) == 1, "Could not identify the main helper of this fixture.")
    return primary.pop()


def owned_fixture_guards(argv):
    backup_argv = argv[:2] + ("guard-backup",) + argv[3:5]
    result = []
    for line in command("/bin/ps", "-ww", "-axo", "pid=,ppid=,pgid=,uid=,command=").splitlines():
        values = line.split(None, 4)
        if len(values) == 5:
            pid, parent, group, uid, args = values
            # The guardian creates its own session. Worker reapers may carry
            # the same argv after takeover but stay in the incumbent's group.
            if uid == "0" and pid == group and tuple(args.split()) == backup_argv:
                result.append((int(parent), (int(pid), backup_argv)))
    return result


def owned_backup(main, argv, required=True):
    matches = [owner for parent, owner in owned_fixture_guards(argv) if parent == main]
    if not matches and not required:
        return None
    expect(len(matches) == 1, "Could not identify the independent guardian of this fixture.")
    return matches[0]


def has_backup(backup):
    pid, argv = backup
    entry = process_rows().get(pid)
    return entry is not None and entry[1:] == (0, argv)


def core_children(main, core):
    rows = process_rows()
    return {pid for pid, (_, uid, args) in rows.items()
            if uid == 0 and args == (str(core), "run", "-c", "stdin") and belongs_to(rows, pid, main)}


def router_pid(main, core, relay_port):
    children = core_children(main, core)
    relay = {int(pid) for pid in command("/usr/bin/sudo", "-n", "/usr/sbin/lsof", "-nP", "-a", "-t",
                                        f"-iTCP@127.0.0.1:{relay_port}", "-sTCP:LISTEN").split()}
    routers = children - relay
    expect(len(relay) == len(routers) == 1 and relay <= children,
           "Could not identify the router and relay of this fixture.")
    return routers.pop()


def fixture_relay_is_listening(owners, port):
    with suppress(subprocess.SubprocessError):
        listeners = command("/usr/bin/sudo", "-n", "/usr/sbin/lsof", "-nP", "-a", "-t",
                            f"-iTCP@127.0.0.1:{port}", "-sTCP:LISTEN")
        return bool(owners.intersection(map(int, listeners.split())))
    return False


def fixture_tun_is_listening(owners, ipv6):
    if not owners:
        return False
    fixture_address = "fd42:706f:746f:6b::1" if ipv6 else "172.31.255.253"
    with suppress(subprocess.SubprocessError):
        listeners = command("/usr/bin/sudo", "-n", "/usr/sbin/lsof", "-nP", "-a", "-Fn",
                            "-p", ",".join(map(str, sorted(owners))), "-iTCP", "-sTCP:LISTEN")
        return any(fixture_address in line.lower() for line in listeners.splitlines() if line.startswith("n"))
    return False


async def request(config, phase, seconds):
    request_kind = config.get("kind")
    if request_kind == "app":
        address = config["target"]
        if ":" in address:
            address = f"[{address}]"
        process = await asyncio.create_subprocess_exec("/usr/bin/curl", "-fsS", "--noproxy", "*",
            "--max-time", str(seconds), "--local-port", str(next(probe_ports)),
            f"http://{address}:{config['port']}/flow-qa/{phase}",
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
        try:
            stdout, _ = await process.communicate()
        finally:
            if process.returncode is None:
                with suppress(ProcessLookupError):
                    process.terminate()
                await asyncio.wait_for(process.wait(), 2)
        return stdout
    async def exchange():
        local = None
        if request_kind == "domain":
            local = ("::" if ":" in config["target"] else "0.0.0.0", next(probe_ports))
        reader, writer = await asyncio.open_connection(config["target"], config["port"], local_addr=local)
        try:
            host = DOMAIN if request_kind == "domain" else "ordinary.flow-qa.invalid"
            writer.write(f"GET /flow-qa/{phase} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            await writer.drain()
            await reader.readuntil(b"\r\n\r\n")
            return await reader.read()
        finally:
            writer.close()
    return await asyncio.wait_for(exchange(), seconds)


async def request_until(config, phase, output):
    deadline = asyncio.get_running_loop().time() + 8
    while asyncio.get_running_loop().time() < deadline:
        with suppress(OSError, EOFError, asyncio.TimeoutError):
            if await request(config, phase, 0.4) == output:
                return
        await asyncio.sleep(0.05)
    raise RuntimeError(f"{phase}: no {output.decode()} response from the observer.")


async def datagram(config, phase, seconds):
    target = config["target"]
    family = socket.AF_INET6 if ":" in target else socket.AF_INET
    # Ask the kernel which local address it would select for the current
    # route. Keep the known probe port so the observer can classify it.
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        probe.connect((target, config["port"]))
        source = probe.getsockname()
        expect(not ipaddress.ip_address(source[0]).is_unspecified, "Missing local probe address.")
    with socket.socket(family, socket.SOCK_DGRAM) as wire:
        wire.bind((source[0], next(probe_ports), *source[2:]))
        wire.connect((target, config["port"]))
        wire.setblocking(False)
        loop = asyncio.get_running_loop()
        await loop.sock_sendall(wire, f"flow-qa-udp:{phase}".encode())
        return await asyncio.wait_for(loop.sock_recv(wire, 32), seconds)


async def datagram_until(config, phase, expected):
    deadline = asyncio.get_running_loop().time() + 5
    while asyncio.get_running_loop().time() < deadline:
        with suppress(OSError, asyncio.TimeoutError):
            if await datagram(config, phase, .2) == expected:
                return
    raise RuntimeError(f"{phase}: no UDP {expected.decode()} response from the observer.")


async def traffic_burst(config, phase, stop):
    while not stop.is_set():
        with suppress(OSError, EOFError, asyncio.TimeoutError):
            await request(config, phase, .20)
        await asyncio.sleep(.015)


async def datagram_burst(config, phase, stop):
    while not stop.is_set():
        with suppress(OSError, asyncio.TimeoutError):
            await datagram(config, phase, .02)
        await asyncio.sleep(.005)


def start_probes(probes, phase, stop):
    return [asyncio.create_task(traffic_burst(probe, phase, stop)) for probe in probes
            for _ in range(4 if probe.get("kind") == "app" else 8)]


async def stop_probes(clients, stop):
    stop.set()
    for client in clients:
        client.cancel()
    await asyncio.wait_for(asyncio.gather(*clients, return_exceptions=True), 3)


def protected_probes(config):
    if config["scope"] != "rules":
        return [config]
    kinds = ("app", "domain") if config["rule_kind"] == "both" else (config["rule_kind"],)
    return [dict(config, kind=kind) for kind in kinds]


def ordinary_probe(config):
    return dict(target=config["upstream"], port=config["direct_port"])


async def expect_frame(connection, expected, interim=()):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + 20
    intervening = []
    while True:
        try:
            value = await asyncio.wait_for(loop.sock_recv(connection, 1), max(0, deadline - loop.time()))
        except asyncio.TimeoutError as error:
            raise RuntimeError(f"Timed out waiting for helper event {expected.hex()}.") from error
        if value not in interim:
            expect(value == expected, f"Expected helper event {expected.hex()}, got {value.hex() or 'EOF'}.")
            return intervening
        intervening.append(value)


async def send_command(connection, opcode):
    await asyncio.wait_for(asyncio.get_running_loop().sock_sendall(connection, opcode), 2)


async def expect_no_frame(connection, seconds):
    loop = asyncio.get_running_loop()
    try:
        value = await asyncio.wait_for(loop.sock_recv(connection, 1), seconds)
    except asyncio.TimeoutError:
        return
    raise RuntimeError(f"Expected a quiet helper connection, got {value.hex() or 'EOF'}.")


@asynccontextmanager
async def probe_load(config, phase):
    stop = asyncio.Event()
    clients = start_probes(protected_probes(config), phase, stop)
    if config["udp"]:
        clients.extend(asyncio.create_task(datagram_burst(config, phase, stop)) for _ in range(3))
    try:
        # Give all clients an opportunity to attempt traffic before a fault.
        await asyncio.sleep(.1)
        yield
    finally:
        await stop_probes(clients, stop)


async def check_protected_route(config, utun, phase, dns_domain=DOMAIN):
    expect(await asyncio.to_thread(route_interface, config["target"]) == utun,
           f"{phase}: route lost its guard on {utun}.")
    expect(await asyncio.to_thread(check_supplemental_dns, dns_domain),
           f"{phase}: system lost the registered supplemental resolver.")


async def check_proxy(config, phase, output=b"proxy", dns_domain=DOMAIN):
    for probe in protected_probes(config):
        await request_until(probe, phase, output)
    if config["udp"]:
        await datagram_until(config, phase, b"relayed")
    expect(await asyncio.to_thread(check_test_domain, phase + "-" + uuid.uuid4().hex[:8], dns_domain),
           f"{phase}: native scoped DNS did not answer.")


async def check_initial(config, phase, check_steady):
    await check_proxy(config, phase)
    if check_steady and config["scope"] == "rules":
        ordinary = ordinary_probe(config)
        await request_until(config, "same-ip-control", b"direct")
        await request_until(ordinary, "stage-steady", b"direct")
        for probe in protected_probes(config):
            for _ in range(4):
                await request_until(probe, "steady", b"proxy")
        await request_until(ordinary, "stage-load-without-failure", b"direct")
        async with probe_load(config, "steady-load"):
            await asyncio.sleep(.8)
    utun = await asyncio.to_thread(route_interface, config["target"])
    expect(re.fullmatch(r"utun\d+", utun), f"Expected a registered utun route, got {utun}.")
    await check_protected_route(config, utun, phase)
    return utun


async def check_router_recovery(config, connection, main, core, relay_port, utun):
    ordinary = ordinary_probe(config)
    for phase in ROUTER_FAILURES:
        await request_until(ordinary, "stage-" + phase + "-before-pause", b"direct")
        async with probe_load(config, phase):
            if phase == "crash":
                pid = await asyncio.to_thread(router_pid, main, core, relay_port)
                await asyncio.to_thread(command, "/usr/bin/sudo", "-n", "/bin/kill", "-KILL", str(pid))
            else:
                await send_command(connection, b"R")
            await expect_frame(connection, b"\x81")
            await request_until(ordinary, "stage-" + phase + "-paused", b"direct")
            await check_protected_route(config, utun, phase)
            await request_until(ordinary, "ordinary-" + phase, b"direct")
            await expect_frame(connection, b"\x82")
            await request_until(ordinary, "stage-" + phase + "-recovered", b"direct")
            await check_protected_route(config, utun, phase)
            await check_proxy(config, "after-" + phase)
        print(f"{phase}: route stayed on {utun}; supplemental DNS remained registered; proxy and DNS recovered.", flush=True)


async def wait_for_cores_to_exit(pids, core):
    deadline = asyncio.get_running_loop().time() + 12
    while asyncio.get_running_loop().time() < deadline:
        rows = await asyncio.to_thread(process_rows)
        if all(pid not in rows or rows[pid][2] != (str(core), "run", "-c", "stdin") for pid in pids):
            return
        await asyncio.sleep(.05)
    raise RuntimeError("The previous fixture router or relay is still running.")


async def check_held(config, backup, utun, phase, pids, core, dns_domain=DOMAIN):
    # The guardian can report lost ownership before the old workers have exited.
    # Measure the fully parked state separately from this transition.
    await check_protected_route(config, utun, phase, dns_domain)
    await wait_for_cores_to_exit(pids, core)
    await request_until(ordinary_probe(config), "stage-parked-" + phase, b"direct")
    async with probe_load(config, "parked-" + phase):
        await request_until(ordinary_probe(config), "ordinary-" + phase, b"direct")
        for _ in range(3):
            expect(await asyncio.to_thread(has_backup, backup), f"{phase}: the fixture guardian disappeared.")
            await check_protected_route(config, utun, phase, dns_domain)
            await asyncio.sleep(.25)


def signal_primary(process, argv, main, sig):
    expect(owned_main(process, argv) == main, "Main helper identity changed before the injected signal.")
    command("/usr/bin/sudo", "-n", "/bin/kill", "-" + sig, str(main))


async def check_main_loss(config, connection, process, argv, main, backup, core, utun, sig,
                          phase=None, output=b"proxy", dns_domain=DOMAIN):
    phase = phase or "host-" + sig.lower()
    pids = await asyncio.to_thread(core_children, main, core)
    expect(len(pids) == 2, f"{phase}: the fixture needs the live router and relay.")
    await request_until(ordinary_probe(config), "stage-" + phase, b"direct")
    try:
        async with probe_load(config, phase):
            await asyncio.to_thread(signal_primary, process, argv, main, sig)
            _, new_backup = await recover_after_main_loss(config, connection, process, backup, core, utun, phase, pids,
                                                           output, dns_domain)
    except RuntimeError as error:
        if "Ready event arrived" in str(error):
            resumed = False
            with suppress(OSError, EOFError, asyncio.TimeoutError):
                resumed = await request(protected_probes(config)[0], "diagnostic-" + phase, 2) == output
            print(f"{phase}: protected TCP after stopping the burst={resumed}.", flush=True)
        raise
    print(f"{phase}: guardian retained {utun} and scoped DNS, then restored proxy and DNS on R.", flush=True)
    return new_backup


async def recover_after_main_loss(config, connection, process, backup, core, utun, phase, pids,
                                  output, dns_domain, allow_ready=False):
    interim = (b"\x81", b"\x82") if allow_ready else (b"\x81",)
    events = await expect_frame(connection, b"\x84", interim=interim)
    if process is not None:
        await asyncio.wait_for(process.wait(), 12)
    await check_held(config, backup, utun, phase, pids, core, dns_domain)
    await send_command(connection, b"R")
    await expect_frame(connection, b"\x82")
    require_backup = config.get("rearm", False)
    new_backup = await asyncio.to_thread(owned_backup, *backup, required=require_backup)
    if require_backup:
        expect(new_backup[0] != backup[0], "READY did not arm a distinct standby.")
        print(f"{phase}: a distinct root standby was present when READY arrived.", flush=True)
    await check_protected_route(config, utun, phase, dns_domain)
    recovery = "after-" + phase
    await request_until(ordinary_probe(config), "stage-" + recovery, b"direct")
    try:
        await check_proxy(config, recovery, output, dns_domain)
    except RuntimeError as error:
        owners = await asyncio.to_thread(core_children, backup[0], core)
        relay_listening = await asyncio.to_thread(fixture_relay_is_listening, owners, config["relay_check_port"])
        tun_listening = await asyncio.to_thread(fixture_tun_is_listening, owners, ":" in config["target"])
        dns_answer = False
        with suppress(OSError, subprocess.SubprocessError):
            dns_answer = await asyncio.to_thread(check_test_domain, "fault-" + uuid.uuid4().hex[:8], dns_domain)
        udp_answer = False
        if config["udp"]:
            with suppress(OSError, asyncio.TimeoutError):
                udp_answer = await datagram(config, recovery, .4) == b"relayed"
        raise RuntimeError(f"{error} Ready event arrived; new cores={len(owners)}; relay listener={relay_listening}; "
                           f"system-stack TUN listener={tun_listening}; "
                           f"scoped DNS answer={dns_answer}; relayed UDP answer={udp_answer if config['udp'] else 'untested'}.") from error
    return events, new_backup


async def check_closed_client(config, connection, process, controlling_pid, backup, core, utun, phase):
    pids = await asyncio.to_thread(core_children, controlling_pid, core)
    expect(len(pids) == 2, f"{phase}: the fixture needs the live router and relay.")
    await request_until(ordinary_probe(config), "stage-" + phase, b"direct")
    async with probe_load(config, phase):
        connection.close()
        await asyncio.wait_for(process.wait(), 12)
        await check_held(config, backup, utun, phase, pids, core)
    print(f"{phase}: closing the original client kept {utun} and scoped DNS without a router.", flush=True)


def peer_is_root(peer):
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    return ctypes.CDLL(None).getpeereid(peer.fileno(), ctypes.byref(uid), ctypes.byref(gid)) == 0 and uid.value == 0


def fixture_ports():
    with socket.socket() as relay_socket, socket.socket() as dns_socket:
        relay_socket.bind(("127.0.0.1", 0))
        dns_socket.bind(("127.0.0.1", 0))
        return relay_socket.getsockname()[1], dns_socket.getsockname()[1]


@asynccontextmanager
async def helper_connection(host, core, data, stage_script=None, apple_authorized=False):
    loop = asyncio.get_running_loop()
    path = Path("/private/tmp/flow-vpn-" + str(uuid.uuid4()).upper())
    path.mkdir(mode=0o700)
    control = path / "control"
    argv = (str(host), str(core), "tunnel", str(control), str(os.getuid()), hashlib.sha256(data).hexdigest())
    process = None
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(control))
            control.chmod(0o600)
            listener.listen(1)
            listener.setblocking(False)
            if stage_script is None:
                launch = argv
            else:
                hashes = tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in (host, core))
                launch = ("/bin/sh", str(stage_script), *argv[:2], *hashes, *argv[3:])
            if apple_authorized:
                # Passwordless sudo exists only inside the VM. The actual
                # privileged launch still goes through Authorization Services.
                script = 'on run argv\n do shell script (item 1 of argv) with administrator privileges\nend run'
                launch = ("/usr/bin/osascript", "-e", script, "--", shlex.join(launch))
            process = await asyncio.create_subprocess_exec("/usr/bin/sudo", "-n", *launch)
            peer, _ = await asyncio.wait_for(loop.sock_accept(listener), 10)
            with peer:
                expect(peer_is_root(peer), "The fixture requires the root helper inside the guest.")
                await asyncio.wait_for(loop.sock_sendall(peer, struct.pack("!I", len(data)) + data), 4)
                yield peer, process, argv
    finally:
        if process is not None and process.returncode is None:
            with suppress(asyncio.TimeoutError):
                await asyncio.wait_for(process.wait(), 8)
        control.unlink(missing_ok=True)
        path.rmdir()


async def wait_guard_endpoint(owner):
    deadline = asyncio.get_running_loop().time() + 3
    while not GUARD_SOCKET.is_socket() and asyncio.get_running_loop().time() < deadline:
        await asyncio.sleep(.05)
    expect(await asyncio.to_thread(has_backup, owner), "Cannot contact an unknown guardian.")
    expect(GUARD_SOCKET.is_socket(), "The verified guardian lacks the system release socket.")


async def check_new_client_status(owner):
    expect(os.getuid() != 0, "The discovery client must use the guest's ordinary UID.")
    await wait_guard_endpoint(owner)
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.setblocking(False)
        await asyncio.wait_for(loop.sock_connect(peer, str(GUARD_SOCKET)), 3)
        expect(peer_is_root(peer), "Guardian discovery did not reach a root peer.")
        await expect_frame(peer, b"\x84")
    print("Fresh client discovery: verified root peer, received read-only 0x84.", flush=True)


async def release_as_new_client(host, core, backup, stage_script=None, apple_authorized=False):
    await wait_guard_endpoint(backup)
    data = plistlib.dumps({"releaseGuard": True}, fmt=plistlib.FMT_BINARY)
    async with helper_connection(host, core, data, stage_script, apple_authorized) as (peer, process, _):
        await expect_frame(peer, b"\x00")
        expect(await asyncio.wait_for(process.wait(), 10) == 0, "Fresh authorized release failed.")


async def cleanup_fixture_guard(host, core, primary, stage_script=None):
    if primary is None:
        return
    guards = await asyncio.to_thread(owned_fixture_guards, primary[1])
    # Match the original private control path even after repeated handoffs.
    for owner in [owner for _, owner in guards] + [primary]:
        if await asyncio.to_thread(has_backup, owner):
            with suppress(RuntimeError, OSError, asyncio.TimeoutError, subprocess.SubprocessError):
                await release_as_new_client(host, core, owner, stage_script)
                return


async def check_fixture_owners_exited(primary):
    deadline = asyncio.get_running_loop().time() + 3
    while asyncio.get_running_loop().time() < deadline:
        present = await asyncio.to_thread(has_backup, primary)
        guards = await asyncio.to_thread(owned_fixture_guards, primary[1])
        if not present and not guards:
            return
        await asyncio.sleep(.05)
    raise RuntimeError("An owner of the released fixture is still running.")


async def check_released(config, phase, strict):
    expect(await asyncio.to_thread(route_interface, config["target"]) == "en0",
           f"{phase}: original route did not return after release.")
    expect(not await asyncio.to_thread(check_supplemental_dns)
           and not await asyncio.to_thread(check_supplemental_dns, REPLACEMENT_DOMAIN),
           f"{phase}: scoped resolver survived release.")
    if strict:
        expect(not os.path.lexists(GUARD_SOCKET), f"{phase}: guardian endpoint survived release.")
    expect(await request(config, phase, 3) == b"direct", f"{phase}: missing direct TCP control.")
    if config["udp"]:
        await datagram_until(config, phase, b"direct")


async def check_policy_commit(config, peer, process, argv, main, backup, host, core, utun):
    replacement = dict(config, upstream_port=config["replacement_port"])
    relay_port, dns_port = fixture_ports()
    candidate = make_payload(replacement, relay_port, dns_port, dns_domain=REPLACEMENT_DOMAIN)
    if config["scope"] == "rules":
        expect(await request(config, "same-ip-before-policy", 3) == b"direct",
               "Unrelated traffic to the shared IP needs a direct baseline.")
    rejected = plistlib.loads(candidate)
    rejected["captureGeometry"] = b"incompatible fixture geometry"
    rejection = plistlib.dumps(dict(session=argv[3], payload=plistlib.dumps(rejected, fmt=plistlib.FMT_BINARY)),
                              fmt=plistlib.FMT_BINARY)
    async with helper_connection(host, core, rejection) as (secondary, worker, _):
        await expect_frame(secondary, b"\x15")
        expect(await asyncio.wait_for(worker.wait(), 10) == 21, "Incompatible capture geometry was not rejected.")
    await expect_no_frame(peer, .25)
    await check_protected_route(config, utun, "policy-reject")
    await check_proxy(config, "after-policy-reject")
    print("Policy rejected with status 21; matching traffic and scoped DNS still use the old policy.", flush=True)
    await commit_fixture_policy(config, peer, argv, host, core, utun, candidate, "policy-staged", DOMAIN)
    await check_protected_route(config, utun, "policy-commit", REPLACEMENT_DOMAIN)
    await check_proxy(config, "after-policy-commit", b"proxy-replacement", REPLACEMENT_DOMAIN)
    expect(not await asyncio.to_thread(check_supplemental_dns), "The previous policy resolver survived commit.")
    if config["scope"] == "rules":
        expect(await request(config, "same-ip-after-policy", 3) == b"direct",
               "The new policy changed unrelated traffic to the shared IP.")
    armed = await check_main_loss(dict(config, relay_check_port=relay_port), peer, process, argv, main, backup, core, utun, "KILL",
                                  phase="policy-host-kill", output=b"proxy-replacement", dns_domain=REPLACEMENT_DOMAIN)
    print("policy commit: one 0x83, replacement proxy and DNS, committed policy survived main loss.", flush=True)
    if config.get("rearm", False):
        relay_port, dns_port = fixture_ports()
        candidate = make_payload(config, relay_port, dns_port)
        await commit_fixture_policy(config, peer, argv, host, core, utun, candidate, "policy-restaged", REPLACEMENT_DOMAIN)
        await check_proxy(config, "after-policy-recommit")
        expect(not await asyncio.to_thread(check_supplemental_dns, REPLACEMENT_DOMAIN), "The second commit retained the previous resolver.")
        print("Second policy commit: one 0x83, original test proxy and scoped DNS restored before the next fault.", flush=True)
        return await check_main_loss(dict(config, relay_check_port=relay_port), peer, None, backup[1], backup[0],
                                     armed, core, utun, "TERM", phase="policy-owner-term")
    return backup


async def commit_fixture_policy(config, peer, argv, host, core, utun, candidate, phase, previous_domain):
    wrapper = plistlib.dumps(dict(session=argv[3], payload=candidate), fmt=plistlib.FMT_BINARY)
    async with helper_connection(host, core, wrapper) as (secondary, worker, _):
        await expect_frame(peer, b"\x81")
        await expect_frame(secondary, b"\x82")
        if config["rule_kind"] == "conjunction":
            await check_protected_route(config, utun, phase, previous_domain)
        else:
            await request_until(ordinary_probe(config), "stage-" + phase, b"direct")
            async with probe_load(config, "parked-" + phase):
                await check_protected_route(config, utun, phase, previous_domain)
                await request_until(ordinary_probe(config), "ordinary-" + phase, b"direct")
                await asyncio.sleep(.35)
        await send_command(secondary, b"C")
        await expect_frame(peer, b"\x83")
        await expect_frame(peer, b"\x82")
        await expect_frame(secondary, b"\x00")
        expect(await asyncio.wait_for(worker.wait(), 10) == 0, "Policy commit did not complete successfully.")
    await expect_no_frame(peer, .25)


async def check_commit_edge(config, peer, process, argv, main, backup, host, core, utun):
    phase = "commit-edge"
    loop = asyncio.get_running_loop()
    replacement = dict(config, upstream_port=config["replacement_port"])
    relay_port, dns_port = fixture_ports()
    candidate = make_payload(replacement, relay_port, dns_port, dns_domain=REPLACEMENT_DOMAIN)
    wrapper = plistlib.dumps(dict(session=argv[3], payload=candidate), fmt=plistlib.FMT_BINARY)
    async with helper_connection(host, core, wrapper) as (secondary, worker, _):
        await expect_frame(peer, b"\x81")
        await expect_frame(secondary, b"\x82")
        pids = await asyncio.to_thread(core_children, main, core)
        expect(len(pids) == 2, "Commit edge needs the staged router and relay.")
        await request_until(ordinary_probe(config), "stage-" + phase, b"direct")
        async with probe_load(config, phase):
            await send_command(secondary, b"C")
            await expect_frame(peer, b"\x83")
            committed = loop.time()
            await asyncio.to_thread(signal_primary, process, argv, main, "KILL")
            delay_ms = (loop.time() - committed) * 1000
            events, new_backup = await recover_after_main_loss(dict(config, relay_check_port=relay_port),
                                                               peer, process, backup, core, utun, phase, pids,
                                                               b"proxy-replacement", REPLACEMENT_DOMAIN, allow_ready=True)
        secondary_status = await asyncio.wait_for(loop.sock_recv(secondary, 1), 3)
        expect(secondary_status in (b"\x00", b"\x15"), "Unexpected status of the interrupted update client.")
        expect(await asyncio.wait_for(worker.wait(), 10) == secondary_status[0],
               "The interrupted update process disagreed with its status byte.")
    print(f"commit edge: SIGKILL sent {delay_ms:.1f} ms after 0x83; "
          f"{events.count(bytes([0x82]))} ready event(s) preceded 0x84, update status {secondary_status.hex()}; "
          "the guardian resumed the replacement proxy and DNS.", flush=True)
    return new_backup or backup


def signal_backup(backup):
    expect(has_backup(backup), "Guardian identity changed before the injected signal.")
    command("/usr/bin/sudo", "-n", "/bin/kill", "-KILL", str(backup[0]))


async def check_backup_loss(config, peer, argv, main, backup, core, utun):
    phase = "backup-loss"
    pids = await asyncio.to_thread(core_children, main, core)
    expect(len(pids) == 2, "Guardian loss needs the live router and relay.")
    await request_until(ordinary_probe(config), "stage-" + phase, b"direct")
    async with probe_load(config, phase):
        await asyncio.to_thread(signal_backup, backup)
        try:
            await expect_frame(peer, b"\x85")
        except RuntimeError as error:
            rows = await asyncio.to_thread(process_rows)
            primary_alive = rows.get(main, (None, None, None))[1:] == (0, argv)
            old_cores = pids.intersection(rows)
            route = await asyncio.to_thread(route_interface, config["target"])
            dns = await asyncio.to_thread(check_supplemental_dns)
            raise RuntimeError(f"{error} Backup present={await asyncio.to_thread(has_backup, backup)}; "
                               f"primary present={primary_alive}; old cores present={len(old_cores)}; "
                               f"same route={route == utun}; scoped DNS={dns}.") from error
        print("backup loss: original control received 0x85.", flush=True)
        expect(not await asyncio.to_thread(has_backup, backup), "Killed guardian is still running.")
        primary = (main, argv)
        await check_held(config, primary, utun, phase, pids, core)
        print("backup loss: old workers exited, same TUN and scoped DNS retained.", flush=True)
        await check_new_client_status(primary)
        async with probe_load(config, "parked-" + phase):
            await send_command(peer, b"R")
            await expect_no_frame(peer, 2.5)
            await check_protected_route(config, utun, phase)
    print("backup loss: primary held TUN and scoped DNS, discovery stayed readable, R did not resume traffic.", flush=True)


async def guest_session(folder, config, scenario):
    strict = config.get("strict", False)
    expect(not os.path.lexists(GUARD_SOCKET), "A guardian already owns the guest. Use a clean fixture VM.")
    expect(route_interface(config["target"]) == "en0", "The fixture needs a direct route before starting.")
    if config["udp"]:
        await datagram_until(config, "before", b"direct")
    host, core = folder / "FlowVPNHost", folder / "sing-box"
    relay_port, dns_port = fixture_ports()
    config = dict(config, relay_check_port=relay_port)
    data = make_payload(config, relay_port, dns_port)
    for key in ("configuration", "relayConfiguration"):
        subprocess.run((core, "check", "-c", "stdin"), input=plistlib.loads(data)[key],
                       check=True, timeout=10)
    backup = None
    primary = None
    try:
        async with helper_connection(host, core, data) as (peer, process, argv):
            await expect_frame(peer, b"\x80")
            main = await asyncio.to_thread(owned_main, process, argv)
            primary = main, argv
            backup = await asyncio.to_thread(owned_backup, main, argv, strict)
            if backup is not None and not strict:
                await send_command(peer, b"S")
                await expect_frame(peer, b"\x00")
                raise RuntimeError("This bundle uses the strict guardian. Rerun with --strict.")
            if strict:
                expect(not os.path.lexists(GUARD_SOCKET), "Release discovery was visible during a healthy session.")
            initial = {"routers": "initial", "term": "initial-term", "eof": "initial-eof",
                       "policy": "initial-policy", "edge": "initial-edge", "backup": "initial-backup"}[scenario]
            utun = await check_initial(config, initial, check_steady=scenario == "routers")
            if scenario == "routers":
                await check_router_recovery(config, peer, main, core, relay_port, utun)
                if strict:
                    armed = await check_main_loss(config, peer, process, argv, main, backup, core, utun, "KILL")
                    if config.get("rearm", False):
                        await check_main_loss(config, peer, None, backup[1], backup[0], armed, core, utun, "TERM",
                                              phase="rearmed-owner-term")
                await request_until(ordinary_probe(config), "stage-stop", b"direct")
                if strict:
                    await send_command(peer, b"S")
                else:
                    peer.shutdown(socket.SHUT_WR)
                await expect_frame(peer, b"\x00")
                if not strict:
                    expect(await asyncio.wait_for(process.wait(), 10) == 0, "Helper did not stop cleanly.")
                release_phase = "after-live-stop" if strict else "after-stop"
            elif scenario == "policy":
                await check_policy_commit(config, peer, process, argv, main, backup, host, core, utun)
                await send_command(peer, b"S")
                await expect_frame(peer, b"\x00")
                release_phase = "after-policy-stop"
            elif scenario == "edge":
                await check_commit_edge(config, peer, process, argv, main, backup, host, core, utun)
                await send_command(peer, b"S")
                await expect_frame(peer, b"\x00")
                release_phase = "after-edge-stop"
            elif scenario == "backup":
                await check_backup_loss(config, peer, argv, main, backup, core, utun)
                await send_command(peer, b"S")
                await expect_frame(peer, b"\x00")
                expect(await asyncio.wait_for(process.wait(), 10) == 0, "Primary did not release after guardian loss.")
                release_phase = "after-backup-stop"
            elif scenario == "term":
                armed = await check_main_loss(config, peer, process, argv, main, backup, core, utun, "TERM")
                await check_closed_client(config, peer, process, backup[0], armed or backup, core, utun, "client-eof")
                backup = armed or backup
                release_phase = "after-fresh-stop"
            else:
                await check_closed_client(config, peer, process, main, backup, core, utun, "main-eof")
                release_phase = "after-main-eof-stop"
            if scenario in ("term", "eof"):
                await check_new_client_status(backup)
                await request_until(ordinary_probe(config), "stage-" + release_phase, b"direct")
                await release_as_new_client(host, core, backup)
        await check_released(config, release_phase, strict)
        if config.get("rearm", False):
            await check_fixture_owners_exited(primary)
    finally:
        # Failed assertions may close the old client before release. Only an
        # exact guardian owned by this fixture may be cleaned up automatically.
        await cleanup_fixture_guard(host, core, primary)


def staged_identity(original_argv):
    tail = original_argv[2:]
    matches = set()
    for _, uid, argv in process_rows().values():
        if uid == 0 and argv[2:] == tail:
            path = Path(argv[0]).parent
            if ROOT_STAGE.fullmatch(str(path)) and argv[:2] == (str(path / "host"), str(path / "core")):
                matches.add((path, argv))
    expect(len(matches) == 1, "Could not identify the staged helper for this unique control path.")
    return matches.pop()


def verify_stage(stage_path, host, core):
    expect(ROOT_STAGE.fullmatch(str(stage_path)) and not stage_path.is_symlink(), "Unexpected root staging directory.")
    marker = stage_path / ".guard-owner"
    mode = command("/usr/bin/sudo", "-n", "/usr/bin/stat", "-f", "%u %Lp", str(stage_path), str(marker)).splitlines()
    expect(mode == ["0 700", "0 600"], "Staging directory or ownership marker has unexpected permissions.")
    out = command("/usr/bin/sudo", "-n", "/usr/bin/shasum", "-a", "256", str(stage_path / "host"), str(stage_path / "core"))
    expect([line.split()[0] for line in out.splitlines()]
           == [hashlib.sha256(path.read_bytes()).hexdigest() for path in (host, core)],
           "The stage binaries do not match the shipped helper and core.")


async def abort_authorized_policy(config, owner, argv, host, core, script, utun):
    relay_port, dns_port = fixture_ports()
    candidate = make_payload(config, relay_port, dns_port, dns_domain=REPLACEMENT_DOMAIN)
    wrapper = plistlib.dumps(dict(session=argv[3], payload=candidate), fmt=plistlib.FMT_BINARY)
    async with helper_connection(host, core, wrapper, script, apple_authorized=True) as (secondary, _, _):
        await expect_frame(owner, b"\x81")
        secondary.shutdown(socket.SHUT_WR)
        await expect_frame(secondary, b"\x15", interim=(b"\x82",))
    await expect_frame(owner, b"\x82")
    await check_protected_route(config, utun, "authorization-policy-abort")
    await check_proxy(config, "authorization-policy-abort")
    expect(not await asyncio.to_thread(check_supplemental_dns, REPLACEMENT_DOMAIN), "Aborted policy kept its resolver.")
    print("Immediate authorized policy abort released staged workers and restored the committed route and DNS.", flush=True)


async def staged_session(folder, config, fresh_client):
    expect(not os.path.lexists(GUARD_SOCKET), "A guardian already owns the guest. Use a clean fixture VM.")
    expect(route_interface(config["target"]) == "en0", "The staged fixture needs a direct route before starting.")
    if config["udp"]:
        await datagram_until(config, "before", b"direct")
    host, core, script = folder / "FlowVPNHost", folder / "sing-box", folder / "stage-and-run.sh"
    relay_port, dns_port = fixture_ports()
    config = dict(config, relay_check_port=relay_port)
    data = make_payload(config, relay_port, dns_port)
    primary = None
    try:
        async with helper_connection(host, core, data, script, config.get("apple_authorized", False)) as (peer, bootstrap, original_argv):
            await expect_frame(peer, b"\x80")
            expect(await asyncio.wait_for(bootstrap.wait(), 10) == 0, "Production authorization bootstrap did not detach.")
            stage_path, argv = await asyncio.to_thread(staged_identity, original_argv)
            main = await asyncio.to_thread(owned_main, None, argv)
            primary = main, argv
            backup = await asyncio.to_thread(owned_backup, main, argv)
            staged_core = stage_path / "core"
            await asyncio.to_thread(verify_stage, stage_path, host, core)
            phase = "staged-fresh-initial" if fresh_client else "staged-initial"
            utun = await check_initial(config, phase, check_steady=False)
            if config.get("apple_authorized", False) and not fresh_client:
                await abort_authorized_policy(config, peer, argv, host, core, script, utun)
            controlling = main
            if config.get("rearm", False):
                prefix = "staged-fresh-" if fresh_client else "staged-"
                current = primary
                for sig, case in (("KILL", "kill"), ("TERM", "owner-term")):
                    armed = await check_main_loss(config, peer, None, current[1], current[0], backup,
                                                  staged_core, utun, sig, phase=prefix + case)
                    await asyncio.to_thread(verify_stage, stage_path, host, core)
                    expect(len(await asyncio.to_thread(core_children, backup[0], staged_core)) == 2,
                           "The new primary did not start both cores from production staging.")
                    current, backup = backup, armed
                controlling = current[0]
            if fresh_client:
                await check_closed_client(config, peer, bootstrap, controlling, backup, staged_core, utun, "staged-eof")
                await check_new_client_status(backup)
                await asyncio.to_thread(verify_stage, stage_path, host, core)
                await release_as_new_client(host, core, backup, script, config.get("apple_authorized", False))
                release_phase = "after-staged-fresh-stop"
            else:
                if not config.get("rearm", False):
                    await check_main_loss(config, peer, None, argv, main, backup, staged_core, utun, "KILL", phase="staged-kill")
                    await asyncio.to_thread(verify_stage, stage_path, host, core)
                    expect(len(await asyncio.to_thread(core_children, backup[0], staged_core)) == 2,
                           "The guardian did not restart both cores from production staging.")
                await send_command(peer, b"S")
                await expect_frame(peer, b"\x00")
                release_phase = "after-staged-stop"
        expect(not os.path.lexists(stage_path), "Explicit release did not remove the production staging directory.")
        await check_released(config, release_phase, True)
        if config.get("rearm", False):
            await check_fixture_owners_exited(primary)
        print(f"{release_phase}: verified root staging, copied binary hashes, owner marker and cleanup.", flush=True)
    finally:
        await cleanup_fixture_guard(host, core, primary, script)


def site_cache_payload(session, dns_port, direct_target, route_port=None, resume=False, protected=False):
    tunnel = dict(type="tun", tag="tun-in", auto_route=True, stack="gvisor", mtu=1400, dns_mode="disabled",
                  address=["172.31.255.253/30", "fd42:706f:746f:6b::1/126"],
                  route_address=["198.18.0.0/15", "2001:2::/48", direct_target + "/32"])
    proof = dict(type="direct", tag="scoped", listen="127.0.0.1", listen_port=dns_port)
    rules = [dict(inbound=["scoped"], action="hijack-dns")]
    dns_rules = []
    if route_port:
        rules.append(dict(domain_suffix=[DOMAIN], action="route", outbound="direct", override_port=route_port))
        dns_rules.append(dict(inbound=["scoped"], domain_suffix=[DOMAIN], query_type=["A", "AAAA"],
                              action="route", server="fake", rewrite_ttl=5))
    config = dict(log={"disabled": True}, inbounds=[tunnel, proof],
                  outbounds=[dict(type="direct", tag="direct", bind_interface="lo0")],
                  route=dict(auto_detect_interface=True, default_domain_resolver="hosts", rules=rules, final="direct"),
                  dns=dict(servers=[dict(type="hosts", tag="hosts", predefined={DOMAIN: "127.0.0.1"}),
                                    dict(type="fakeip", tag="fake", inet4_range="198.18.0.0/15", inet6_range="2001:2::/48")],
                           rules=dns_rules, final="hosts"),
                  experimental=dict(cache_file=dict(enabled=True, store_fakeip=True, path="flow-fakeip.db",
                                                    flow_durable_fakeip=True)))
    return plistlib.dumps(dict(configuration=json.dumps(config).encode(), dnsPort=dns_port,
                                domains=[DOMAIN] if route_port else [], siteCacheSession=session,
                                resumeSiteCache=resume, retainProtection=protected), fmt=plistlib.FMT_BINARY)


async def site_cache_address(port, query):
    deadline = asyncio.get_running_loop().time() + 8
    while asyncio.get_running_loop().time() < deadline:
        try:
            answer = await asyncio.to_thread(command, "/usr/bin/dig", "@127.0.0.1", "-p", str(port),
                                             "+time=1", "+tries=1", "+short", DOMAIN, query)
            return str(ipaddress.ip_address(answer.strip()))
        except (ValueError, subprocess.SubprocessError):
            await asyncio.sleep(.1)
    raise RuntimeError(f"Scoped DNS did not issue a fake {query} address.")


async def site_cache_session(folder, apple_authorized, direct):
    async def serve(reader, writer, body):
        try:
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 2)
            writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()

    async def wait_exited(stage_path):
        for _ in range(70):
            workers_exited = not stage_path.exists() and not any(
                args and args[0].startswith(str(stage_path) + "/") for _, _, args in process_rows().values())
            if workers_exited and route_interface(direct["target"]) == "en0" and not check_supplemental_dns():
                await request_until(direct, "cache-released", b"direct")
                return
            await asyncio.sleep(.1)
        raise RuntimeError("The staged helper, worker, route or DNS survived shutdown.")

    host, core, script = folder / "FlowVPNHost", folder / "sing-box", folder / "stage-and-run.sh"
    def connect(data):
        return helper_connection(host, core, data, script, apple_authorized)

    def payload(session, port, route_port=None, resume=False, protected=False):
        return site_cache_payload(session, port, direct["target"], route_port, resume, protected)

    before = await asyncio.start_server(lambda r, w: serve(r, w, b"before"), "127.0.0.1", 0)
    after = await asyncio.start_server(lambda r, w: serve(r, w, b"after"), "127.0.0.1", 0)
    before_port, after_port = (s.sockets[0].getsockname()[1] for s in (before, after))
    session = str(uuid.uuid4()).upper()
    expect(not os.path.lexists(GUARD_SOCKET), "A guardian already owns the guest. Use a clean fixture VM.")
    async with before, after:
        _, dns = fixture_ports()
        data = payload(session, dns, before_port)
        async with connect(data) as (peer, _, original):
            cached = [await site_cache_address(dns, family) for family in ("A", "AAAA")]
            expect(all(route_interface(ip).startswith("utun") for ip in cached), "The fake addresses must reach TUN.")
            expect(route_interface(direct["target"]).startswith("utun"), "TUN must capture the external HTTP endpoint before shutdown.")
            for ip in cached:
                await request_until(dict(target=ip, port=after_port), "cache-before", b"before")
            stage_path, _ = staged_identity(original)
            metadata = command("/usr/bin/sudo", "-n", "/usr/bin/stat", "-f", "%u %Lp %l %z", str(stage_path / "flow-fakeip.db"))
            expect(metadata.split()[:3] == ["0", "600", "1"], f"Unexpected staged database ownership or mode: {metadata.strip()}")
            await send_command(peer, b"P")
            peer.shutdown(socket.SHUT_WR)
            await expect_frame(peer, b"\x00")
        await wait_exited(stage_path)

        data = payload(str(uuid.uuid4()), dns, resume=True)
        async with connect(data) as (peer, _, _):
            await expect_frame(peer, b"\x1b")

        data = payload(session.lower(), dns, resume=True)
        async with connect(data) as (peer, _, original):
            for ip in cached:
                await request_until(dict(target=ip, port=after_port), "cache-after", b"after")
            expect(not check_supplemental_dns(), "The deleted domain's scoped resolver remained registered.")
            stage_path, _ = staged_identity(original)
            peer.shutdown(socket.SHUT_WR)
            await expect_frame(peer, b"\x00")
        await wait_exited(stage_path)
        async with connect(data) as (peer, _, _):
            await expect_frame(peer, b"\x1b")

        data = payload(session, dns, before_port)
        async with connect(data) as (peer, _, original):
            cached = [await site_cache_address(dns, family) for family in ("A", "AAAA")]
            stage_path, _ = staged_identity(original)
            await send_command(peer, b"P")
            peer.shutdown(socket.SHUT_WR)
            await expect_frame(peer, b"\x00")
        await wait_exited(stage_path)

        protected = payload(session, dns, resume=True, protected=True)
        async with connect(protected) as (peer, _, original):
            await expect_frame(peer, b"\x80")
            stage_path, _ = staged_identity(original)
            for ip in cached:
                await request_until(dict(target=ip, port=after_port), "cache-protected", b"after")
            await send_command(peer, b"S")
            await expect_frame(peer, b"\x00")
        await wait_exited(stage_path)

        async with connect(data) as (peer, _, original):
            await site_cache_address(dns, "A")
            stage_path, argv = staged_identity(original)
            main = owned_main(None, argv)
            expect(core_children(main, stage_path / "core"), "A live router is required before killing the helper.")
            signal_primary(None, argv, main, "KILL")
        await wait_exited(stage_path)
        if apple_authorized:
            async with connect(data) as (peer, _, original):
                # Abort as soon as the authorized helper receives its payload.
                stage_path, _ = staged_identity(original)
                peer.shutdown(socket.SHUT_WR)
                status = await asyncio.wait_for(asyncio.get_running_loop().sock_recv(peer, 1), 15)
                expect(status in (b"\x00", b"\x15"), "An immediate stop did not return a helper status.")
            await wait_exited(stage_path)
    print("Ordinary TUN: cached A and AAAA followed the new route with or without Kill switch; shutdown removed route, DNS, and workers and restored external HTTP.", flush=True)


def compile_conjunction_clients(folder):
    bundles = {label: folder / f"FlowConjunctionClient-{label}.app" for label in ("first", "second")}
    clients = {label: bundle / "Contents/MacOS/Client" for label, bundle in bundles.items()}
    for path in clients.values():
        path.parent.mkdir(parents=True)
        subprocess.run(("/usr/bin/clang", "-Os", "-Wall", "-Wextra", "-Werror", "-x", "c", "-", "-o", path, "-lcurl"),
                       input=CONJUNCTION_CLIENT.encode(), check=True, timeout=20)
    return bundles, clients


async def guest_conjunction_session(folder, config):
    expect(":" in config["target"] and route_interface(config["target"]) == "en0",
           "The conjunction fixture needs one directly reachable IPv6 address before starting.")
    expect(not os.path.lexists(GUARD_SOCKET), "A guardian already owns the guest. Use a clean fixture VM.")
    host, core, script = folder / "FlowVPNHost", folder / "sing-box", folder / "stage-and-run.sh"
    bundles, clients = compile_conjunction_clients(folder)

    async def request_from(client, site, label, address=""):
        process = await asyncio.create_subprocess_exec(clients[client], site, str(config["port"]), label,
            folder / "conjunction-ca.pem", address, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            response, detail = await asyncio.wait_for(process.communicate(), 8)
        finally:
            if process.returncode is None:
                with suppress(ProcessLookupError):
                    process.terminate()
                await asyncio.wait_for(process.wait(), 2)
        detail = detail.decode().strip()
        expect(process.returncode == 0, f"{label}: HTTPS failed ({detail}).")
        return response, ipaddress.IPv6Address(detail)

    async def direct_control(label):
        endpoint = f"{DOMAIN}:{config['port']}:[{config['target']}]"
        url = f"https://{DOMAIN}:{config['port']}/flow-qa/{label}"
        result = await asyncio.to_thread(command, "/usr/bin/curl", "-q", "-6", "-fsS", "--noproxy", "*",
                                         "--max-time", "6", "--cacert", str(folder / "conjunction-ca.pem"),
                                         "--resolve", endpoint, url)
        expect(result == "direct", f"{label}: IPv6 HTTPS did not reach the physical origin.")

    cached = {}
    fake_range = ipaddress.IPv6Network(CONJUNCTION_FAKE_IPV6)
    async def probe_matrix(phase):
        for (client, site), route in CONJUNCTION_MATRIX[phase].items():
            label = f"conjunction-{phase}-{client}-{site}"
            pinned = str(cached[site]) if phase == "after" else ""
            result, address = await request_from(client, CONJUNCTION_DOMAINS[site], label, pinned)
            expect(result == route.encode(), f"{label}: expected {route}, got {result}.")
            expect(address in fake_range, f"{label}: client did not use a synthetic IPv6 address.")
            if site in cached:
                expect(address == cached[site], f"{label}: the site's previously issued IPv6 changed.")
            elif phase == "before":
                cached[site] = address
        expect(len(set(cached.values())) == 2, "Both sites must have distinct synthetic IPv6 addresses.")

    initial = make_payload(dict(config, conjunction_client=str(bundles["first"])), *fixture_ports())
    changed = dict(config, upstream_port=config["replacement_port"], conjunction_client=str(bundles["second"]))
    captured = dict(config, target=str(fake_range.network_address + 2))
    await direct_control("before-conjunction-start")
    primary = None
    try:
        async with helper_connection(host, core, initial, script) as (peer, _, original):
            await expect_frame(peer, b"\x80")
            stage_path, argv = await asyncio.to_thread(staged_identity, original)
            primary = await asyncio.to_thread(owned_main, None, argv), argv
            utun = await asyncio.to_thread(route_interface, captured["target"])
            expect(re.fullmatch(r"utun\d+", utun), "The conjunction target was not captured by TUN.")
            expect(await asyncio.to_thread(route_interface, config["target"]) == "en0",
                   "The physical HTTPS origin was unexpectedly captured by TUN.")
            await check_protected_route(captured, utun, "conjunction-before")
            await check_protected_route(captured, utun, "conjunction-before", REPLACEMENT_DOMAIN)
            await probe_matrix("before")
            print("IPv6 four DNS-resolved HTTPS probes passed before Apply.", flush=True)
            replacement = make_payload(changed, *fixture_ports(), dns_domain=REPLACEMENT_DOMAIN)
            await commit_fixture_policy(captured, peer, argv, host, core, utun, replacement, "conjunction-apply", DOMAIN)
            await check_protected_route(captured, utun, "conjunction-after", REPLACEMENT_DOMAIN)
            await probe_matrix("after")
            print("IPv6 four HTTPS probes reused their original AAAA addresses after Apply.", flush=True)
            await send_command(peer, b"S")
            await expect_frame(peer, b"\x00")
        await check_fixture_owners_exited(primary)
        expect(not stage_path.exists(), "Conjunction staging directory survived release.")
        expect(not os.path.lexists(GUARD_SOCKET) and not any(check_supplemental_dns(domain)
                   for domain in CONJUNCTION_DOMAINS.values()), "Conjunction guard or scoped DNS survived release.")
        expect(await asyncio.to_thread(route_interface, config["target"]) == "en0",
               "The physical IPv6 route did not return after release.")
        await direct_control("after-conjunction-stop")
    finally:
        await cleanup_fixture_guard(host, core, primary, script)


@contextmanager
def shared_ipv6_origin_route(config):
    """Provide an en0-only path to the host-only observer while the test captures its /128."""
    target = ipaddress.ip_address(config["target"])
    if config["scope"] != "rules" or target.version != 6:
        yield
        return
    expect(target in HOST_V6, "Expected the Tart bridge's on-link IPv6 address.")
    interfaces = re.findall(r"^\s*inet6 (\S+) prefixlen (\d+)", command("/sbin/ifconfig", "en0"), re.M)
    prefixes = {ipaddress.IPv6Interface(f"{address.split('%')[0]}/{bits}").network
                for address, bits in interfaces if bits == "64"}
    prefix = next((net for net in prefixes if target in net), None)
    expect(prefix is not None, "IPv6 observer must share the guest en0 link.")

    def present(scoped):
        for row in command("/usr/sbin/netstat", "-nr", "-f", "inet6").splitlines():
            fields = row.split()
            if (len(fields) >= 4 and fields[0] == str(prefix) and fields[3] == "en0"
                    and ("I" in fields[2]) == scoped and (scoped or fields[1].startswith("link#"))):
                return True
        return False

    expect(present(False), "Missing connected IPv6 network on the guest.")
    if present(True):
        yield
        return
    args = ("-inet6", "-net", str(prefix), "-interface", "en0", "-ifscope", "en0")
    command("/usr/bin/sudo", "-n", "/sbin/route", "-n", "add", *args)
    try:
        expect(present(True), "The guest did not install its interface-scoped IPv6 route.")
        yield
    finally:
        command("/usr/bin/sudo", "-n", "/sbin/route", "-n", "delete", *args)
        expect(not present(True) and present(False), "Guest IPv6 routes did not return to baseline.")


async def guest_test(folder, config):
    expect(command("/usr/sbin/sysctl", "-n", "hw.model").startswith("VirtualMac"), "VirtualMac required.")
    expect(FIXTURE.fullmatch(str(folder)) and not folder.is_symlink() and folder.stat().st_uid == os.getuid(),
           "Guest fixture required.")
    if config.get("onlink_ipv6", False):
        await guest_onlink_session(folder, config)
        return
    if config.get("site_cache", False):
        await site_cache_session(folder, config.get("apple_authorized", False), config["direct"])
        return
    if config.get("staged_smoke", False):
        for fresh_client in (False, True):
            await staged_session(folder, config, fresh_client)
        return
    if config["rule_kind"] == "conjunction":
        await guest_conjunction_session(folder, config)
        return
    if "replacement_port" in config:
        scenarios = ("policy", "edge", "backup")
    else:
        scenarios = ("routers", "term", "eof") if config.get("strict", False) else ("routers",)
    with shared_ipv6_origin_route(config):
        for scenario in scenarios:
            await guest_session(folder, config, scenario)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tart", type=Path, help="Path to the isolated Tart wrapper.")
    parser.add_argument("--bundle", type=Path, help="Fresh test Flow.app.")
    parser.add_argument("--baseline-only", action="store_true")
    parser.add_argument("--strict", action="store_true", help="Test the independent guardian, main helper loss, and explicit release.")
    parser.add_argument("--rearm", action="store_true", help="Require a new independently armed standby after each recovery.")
    parser.add_argument("--guard-review", action="store_true", help="Test committed policy replacement and standby guardian loss.")
    parser.add_argument("--staged-smoke", action="store_true", help="Exercise unmodified FlowVPNIPC.stageAndRun in the guest.")
    parser.add_argument("--onlink-ipv6", action="store_true", help="Exercise explicit on-link IPv6 /128 in ordinary and strict TUN.")
    parser.add_argument("--site-cache", action="store_true", help="Verify ordinary TUN FakeIP handoff through production staging.")
    parser.add_argument("--apple-authorized", action="store_true", help="Use the privileged AppleScript launch in the guest.")
    parser.add_argument("--udp", action="store_true", help="Also check UDP in CIDR mode.")
    parser.add_argument("--scope", choices=("cidr", "rules"), default="cidr",
                        help="Select a CIDR, or use a matched app and hostname with one shared destination.")
    parser.add_argument("--rule-kind", choices=("both", "app", "domain", "conjunction"), default="both",
                        help="Choose separate app/domain rules, or a single app-and-domain rule.")
    parser.add_argument("--families", nargs="+", type=int, choices=(0, 1), default=[0, 1],
                        help="0 means IPv4 and 1 means IPv6. Both are used by default.")
    parser.add_argument("--guest", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.onlink_ipv6 and (args.baseline_only or args.strict or args.guard_review or args.staged_smoke or
                             args.site_cache or args.udp or args.scope != "cidr" or args.rule_kind != "both"):
        parser.error("--onlink-ipv6 is a separate fixture with a bundle.")
    if args.udp and (args.scope != "cidr" or args.baseline_only):
        parser.error("--udp requires the CIDR test with a bundle.")
    if args.strict and args.baseline_only:
        parser.error("--strict requires a fresh bundle with the independent guardian.")
    if args.guard_review and not args.strict:
        parser.error("--guard-review requires --strict.")
    if args.rearm and not args.strict:
        parser.error("--rearm requires --strict.")
    if args.staged_smoke and (not args.strict or args.guard_review or args.scope != "cidr"):
        parser.error("--staged-smoke requires the strict CIDR fixture without --guard-review.")
    if args.site_cache and (args.strict or args.baseline_only or args.udp):
        parser.error("--site-cache is a separate ordinary TUN test with a bundle.")
    if args.apple_authorized and not (args.site_cache or args.staged_smoke):
        parser.error("--apple-authorized requires the site-cache or staged smoke test.")
    if args.rule_kind == "conjunction" and (args.scope != "rules" or not args.guard_review or args.families != [1] or args.rearm):
        parser.error("--rule-kind conjunction requires --strict --guard-review --scope rules --families 1.")
    if args.guest:
        asyncio.run(guest_test(Path(args.guest[0]), json.loads(args.guest[1])))
    elif args.tart and (args.bundle or args.baseline_only):
        asyncio.run(host_test(args))
    else:
        parser.error("--tart and either --bundle or --baseline-only are required.")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, asyncio.TimeoutError, subprocess.SubprocessError) as error:
        print(f"Flow kill-switch QA: {error}", file=sys.stderr)
        sys.exit(1)
