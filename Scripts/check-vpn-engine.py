#!/usr/bin/env python3
"""Exercise the actual production engine on loopback, without changing any system proxy."""
import asyncio
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".build/vpn-engine-check"
HELPERS = CACHE / "EngineQA.app/Contents/Helpers"
CORE = HELPERS / "sing-box"
HOST = HELPERS / "FlowVPNHost"


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


async def answer_http(reader, writer, value):
    try:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " +
                     str(len(value)).encode() + b"\r\n\r\n" + value)
        await writer.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def mock_socks(reader, writer, value):
    try:
        version, count = await reader.readexactly(2)
        assert version == 5
        await reader.readexactly(count)
        writer.write(b"\x05\x00")
        await writer.drain()
        _, command, _, kind = await reader.readexactly(4)
        assert command == 1
        size = (await reader.readexactly(1))[0] if kind == 3 else {1: 4, 4: 16}[kind]
        await reader.readexactly(size + 2)
        writer.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        await writer.drain()
        await answer_http(reader, writer, value)
    except (OSError, asyncio.IncompleteReadError):
        writer.close()


# Compiled against exactly the project sources. It never loads a saved profile.
SWIFT = r'''
import Darwin
import Foundation

struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ detail: String) { description = detail }
}

@main @MainActor struct Check {
    static func wait(_ engine: VPNEngine, _ expected: VPNEngineState) async throws {
        for _ in 0..<500 {
            if engine.state == expected { return }
            if engine.state == .failed { throw Failure(engine.message) }
            try await Task.sleep(for: .milliseconds(25))
        }
        throw Failure("engine timeout: \(engine.state)")
    }
    static func curl(_ port: Int, _ address: String, scheme: String = "socks5h",
                     executable: String = "/usr/bin/curl", body: String?) async throws {
        let (status, data) = try await Task.detached {
            let process = Process(), output = Pipe()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = ["-q", "--silent", "--fail", "--max-time", "3", "--noproxy", "",
                                 "--proxy", "\(scheme)://127.0.0.1:\(port)", address]
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            try process.run()
            let data = try output.fileHandleForReading.readToEnd() ?? Data()
            process.waitUntilExit()
            return (process.terminationStatus, data)
        }.value
        if let body {
            guard status == 0, String(decoding: data, as: UTF8.self) == body else {
                throw Failure("incorrect relay response: expected \(body), received \(String(decoding: data.prefix(20), as: UTF8.self)), status \(status)")
            }
        } else if status == 0 { throw Failure("expected proxy rejection") }
    }
    static func main() async {
        let args = CommandLine.arguments
        let engine = VPNEngine(executable: URL(fileURLWithPath: args[1]))
        func node(_ n: Int) throws -> VPNNode {
            let obj: [String: Any] = ["type":"socks", "server":"127.0.0.1", "server_port":n]
            return VPNNode(id:"synthetic", name:"Synthetic", kind:"socks", host:"127.0.0.1", port:n,
                           outboundJSON: try JSONSerialization.data(withJSONObject: obj))
        }
        do {
            let listen = Int(args[2])!, a = try node(Int(args[3])!), b = try node(Int(args[4])!)
            let d = Int(args[5])!
            engine.start(node:a, port:d)
            try await wait(engine, .failed)
            guard engine.port == nil, engine.message.contains("занят") else { throw Failure("occupied port accepted") }
            engine.start(node:a, port:listen, routes:[
                .init(field:.domainSuffix, value:"deny.localhost", action:.block),
                .init(field:.ipCIDR, value:"127.0.0.1/32", action:.direct)
            ])
            try await wait(engine, .connected)
            try await curl(listen, "http://rule.localhost/", body:"A")
            try await curl(listen, "http://rule.localhost/", scheme:"http", body:"A")
            try await curl(listen, "http://deny.localhost/", body:nil)
            try await curl(listen, "http://127.0.0.1:\(d)/", body:"DIRECT")
            engine.start(node:b, port:listen, routes:[
                .init(field:.processPath, value:args[6], action:.server),
                .init(field:.domainSuffix, value:"named.invalid", action:.block),
                .init(field:.ipCIDR, value:"127.0.0.1/32", action:.direct)
            ])
            try await wait(engine, .connected)
            try await curl(listen, "http://rule.localhost/", body:"B")
            let helper = args[6]+"/Contents/Helpers/TestHelper"
            let named = "http://named.invalid/"
            try await curl(listen, named, body:nil)
            try await curl(listen, named, executable:helper, body:"B")
            let target = "http://127.0.0.1:\(d)/"
            // Darwin sing-box 1.14.4 looks up the TCP owner by source alone for
            // names; for an IP it also requires the destination socket, which is
            // the local proxy in the kernel. A literal IP reaches the next rule.
            try await curl(listen, target, body:"DIRECT")
            try await curl(listen, target, executable:helper, body:"DIRECT")
            if args.last == "crash" { _exit(33) }  // Deliberately skip Swift cleanup.
            engine.stop()
            try await wait(engine, .off)
            print("Verified SOCKS/HTTP, application helper by domain, literal IP fallback, replacement and stop")
        } catch {
            engine.stop()
            try? await wait(engine, .off)
            FileHandle.standardError.write(Data("FAIL: \(error)\n".utf8))
            exit(1)
        }
    }
}
'''


async def run():
    CACHE.mkdir(parents=True, exist_ok=True)
    subprocess.run([ROOT / 'Scripts/prepare-vpn-engine.sh', CACHE / 'EngineQA.app'], check=True)
    with tempfile.TemporaryDirectory(dir=CACHE) as scratch:
        swift = Path(scratch) / 'Check.swift'
        binary = Path(scratch) / 'Check'
        swift.write_text(SWIFT)
        names = ('VPNEngine', 'VPNStore', 'VPNTunnelConfig', 'VPNImport', 'VPNImportOutbound', 'RouteProbe')
        subprocess.run(['/usr/bin/xcrun','swiftc','-swift-version','6','-O',
                        *(ROOT / f'Sources/FlowMeter/{n}.swift' for n in names), swift, '-o', binary], check=True)
        a = await asyncio.start_server(lambda r,w: mock_socks(r,w,b"A"), "127.0.0.1", 0)
        b = await asyncio.start_server(lambda r,w: mock_socks(r,w,b"B"), "127.0.0.1", 0)
        direct = await asyncio.start_server(lambda r,w: answer_http(r,w,b"DIRECT"), "127.0.0.1", 0)
        async with a,b,direct:
            listen = unused_port()
            fixture_app = Path(scratch) / 'Demo (Test)+.app'
            helper_dir = fixture_app / 'Contents' / 'Helpers'
            helper_dir.mkdir(parents=True)
            # Unsigned copies of Apple's platform executables cannot run as test helpers.
            fixture_source = Path(scratch) / 'helper.c'
            fixture_source.write_text("""
#include <curl/curl.h>
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    CURL *request = curl_easy_init();
    if (!request) return 3;
    curl_easy_setopt(request, CURLOPT_PROXY, argv[argc - 2]);
    curl_easy_setopt(request, CURLOPT_URL, argv[argc - 1]);
    curl_easy_setopt(request, CURLOPT_NOPROXY, "");
    curl_easy_setopt(request, CURLOPT_TIMEOUT, 3L);
    CURLcode result = curl_easy_perform(request);
    curl_easy_cleanup(request);
    return result;
}
""")
            subprocess.run(['xcrun', 'clang', fixture_source, '-lcurl', '-o', helper_dir / 'TestHelper'], check=True)
            args = [str(x) for x in (binary, CORE, listen, *(s.sockets[0].getsockname()[1] for s in (a,b,direct)), fixture_app)]
            for mode in ('stop','crash'):
                proc = await asyncio.create_subprocess_exec(*args, mode)
                try:
                    code = await asyncio.wait_for(proc.wait(), 40)
                    assert code == (0 if mode == 'stop' else 33), (mode, code)
                finally:
                    if proc.returncode is None:
                        proc.kill()
                        await proc.wait()
                # A new owner must be able to bind after both normal stop and
                # abrupt GUI exit. Probe the OS directly, not the Swift state.
                for _ in range(80):
                    with socket.socket() as sock:
                        sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                        try:
                            sock.bind(('127.0.0.1',listen))
                            sock.listen()
                            break
                        except OSError:
                            await asyncio.sleep(.05)
                else:
                    raise RuntimeError(f'Port still held after {mode}')
                print('Kernel listener released after '+mode, flush=True)


if __name__ == '__main__':
    asyncio.run(run())
