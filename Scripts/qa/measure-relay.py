"""macOS: run with the test bundle's python3 -I -B, followed by APP NEW_JSON [--quick].

Only numeric IPv4 loopback endpoints. No Flow launch, Redirector, system proxy,
TUN or real profiles. The two relay versions share the current test adapters,
interpreter and filesystem but retain their own production journal settings.
"""
import argparse
import asyncio
import ctypes as C
import errno
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import random
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import types
from contextlib import AsyncExitStack
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
BASE = "c5b567f2732f6de1ee439fc08d74ce998b92ab06"
HOST = "127.0.0.1"
REPEATS = 3
MIB = 1024**2
sys.path.insert(0, str(ROOT / "Backend"))
from test_relay import WrappedTCP, WrappedUDP


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def load(name, source):
    module = types.ModuleType(name)
    sys.modules[name] = module
    exec(compile(source, name, "exec"), module.__dict__)
    module.digest = hashlib.sha256(source).hexdigest()
    return module


# SDK sys/resource.h, struct rusage_info_v6: 16-byte uuid then uint64_t
# fields. ri_energy_nj is total, including the performance-core component.
proc = C.CDLL("/usr/lib/libproc.dylib", use_errno=True)
ns_per_tick = None


def counters(pid):
    raw = (C.c_uint64 * 64)()
    for version in (6, 0):
        if proc.proc_pid_rusage(pid, version, C.byref(raw)) == 0:
            return raw
    raise OSError(C.get_errno(), "proc_pid_rusage")


def cpu_clock():
    # Rosetta can expose a virtual Mach timebase of 1/1 while libproc still
    # returns CPU time in native ticks. Verify the unit against getrusage
    # before timing either the harness or a same-architecture child.
    timebase = (C.c_uint32 * 2)()
    check(C.CDLL(None).mach_timebase_info(C.byref(timebase)) == 0, "mach timebase")
    mach = timebase[0] / timebase[1]
    query = subprocess.run(["/usr/sbin/sysctl", "-n", "hw.tbfrequency"], capture_output=True, timeout=4)
    frequency = int(query.stdout) if not query.returncode else 0
    candidates = [mach] + ([1e9 / frequency] if frequency else [])
    start = time.process_time_ns()
    before = counters(os.getpid())
    while time.process_time_ns() - start < 30_000_000:
        sum(range(2048))
    after = counters(os.getpid())
    elapsed = time.process_time_ns() - start
    ticks = after[2] + after[3] - before[2] - before[3]
    factor = min(candidates, key=lambda x: abs(ticks * x - elapsed))
    check(ticks > 0 and abs(ticks * factor / elapsed - 1) < .02, "unverified CPU clock")
    return dict(mach_ns_per_tick=mach, host_ticks_per_s=frequency or None, libproc_ns_per_tick=factor,
                cpu_ticks=ticks, process_cpu_ns=elapsed)


def translated():
    value = C.c_int()
    length = C.c_size_t(C.sizeof(value))
    result = C.CDLL(None).sysctlbyname(b"sysctl.proc_translated", C.byref(value), C.byref(length), None, 0)
    return bool(value.value) if not result else None


def delta(a, b):
    check(a[10] == b[10], "process changed")
    energy = b[42] - a[42] if b[42] and b[42] >= a[42] else None
    return dict(cpu_ms=(b[2] + b[3] - a[2] - a[3]) * ns_per_tick / 1e6,
                rss_B=b[8], footprint_B=b[9], pkg_wakes=b[4] - a[4],
                interrupt_wakes=b[5] - a[5], energy_nJ=energy)


async def measure(pids, work):
    before = [counters(pid) for pid in pids]
    start = time.perf_counter_ns()
    await work
    seconds = (time.perf_counter_ns() - start) / 1e9
    parts = [delta(a, counters(pid)) for a, pid in zip(before, pids)]
    total = {k: (None if any(p[k] is None for p in parts) else sum(p[k] for p in parts))
             for k in parts[0]}
    return dict(seconds=seconds, processes=parts, total=total)


async def reap(p):
    if p.returncode is None:
        try:
            p.terminate()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(p.wait(), 3)
        except TimeoutError:
            p.kill()
    await p.wait()


async def spawn(stack, folder, *args):
    p = await asyncio.create_subprocess_exec(
        *args, cwd=folder, env=dict(HOME=str(folder), TMPDIR=str(folder), PATH="/usr/bin:/bin"),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    stack.push_async_callback(reap, p)
    return p


async def service(folder, idle):
    async with AsyncExitStack() as stack, asyncio.timeout(15):
        start = time.perf_counter_ns()
        p = await spawn(stack, folder, sys.executable, "-I", "-B", ROOT / "Backend/service.py",
                        "--state", folder / "service.sqlite")
        check(json.loads(await p.stdout.readline()).get("state") == "ready", "service startup")
        ready = (time.perf_counter_ns() - start) / 1e6
        sample = await measure([p.pid], asyncio.sleep(idle))
        p.stdin.write(b'{"op":"stop"}\n')
        await p.stdin.drain()
        p.stdin.close()
        check(await p.wait() == 0, "service shutdown")
        return dict(kind="service", ready_ms=ready, idle=sample)


def udp_socket(stack, port=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    stack.callback(sock.close)
    sock.setblocking(False)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
    sock.bind((HOST, port))
    return sock


def dual_port():
    # A free TCP port can be occupied by any of the open UDP fixture sockets.
    # Check both namespaces before handing a numeric port to the Go process.
    for _ in range(32):
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind((HOST, 0))
            port = tcp.getsockname()[1]
            try:
                udp.bind((HOST, port))
            except OSError as error:
                if error.errno == errno.EADDRINUSE:
                    continue
                raise
            return port
    raise RuntimeError("no loopback port free for both TCP and UDP")


async def core(stack, folder, binary, dest):
    # One direct inbound for both transports, destination fixed even for
    # unsolicited local clients. Probe readiness with a real TCP echo.
    port = dual_port()
    config = dict(log={"disabled": True},
                  inbounds=[dict(type="direct", listen=HOST, listen_port=port,
                                 override_address=HOST, override_port=dest[1])],
                  outbounds=[dict(type="direct", tag="echo")],
                  route=dict(rules=[dict(ip_cidr=[HOST + "/32"], port=[dest[1]],
                                         action="route", outbound="echo"),
                                    dict(action="reject")]))
    start = time.perf_counter_ns()
    p = await spawn(stack, folder, binary, "run", "-c", "stdin")
    p.stdin.write(json.dumps(config).encode())
    await p.stdin.drain()
    p.stdin.close()
    async with asyncio.timeout(5):
        while p.returncode is None:
            try:
                r, w = await asyncio.open_connection(HOST, port)
            except ConnectionRefusedError:
                await asyncio.sleep(.005)
                continue
            try:
                w.write(b"ready")
                check(await r.readexactly(5) == b"ready", "core probe")
                return p, (HOST, port), (time.perf_counter_ns() - start) / 1e6
            finally:
                w.close()
        raise RuntimeError(f"sing-box startup failed ({p.returncode})")


async def echo(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    finally:
        w.close()


async def datagrams(sock):
    loop = asyncio.get_running_loop()
    while True:
        data, address = await loop.sock_recvfrom(sock, 65535)
        if address[0] == HOST:
            await loop.sock_sendto(sock, data, address)


async def finish(tasks):
    for t in tasks:
        t.cancel()
    for result in await asyncio.gather(*tasks, return_exceptions=True):
        if isinstance(result, BaseException) and not isinstance(result, asyncio.CancelledError):
            raise result


async def server(stack, tasks, handler):
    def accept(reader, writer):
        tasks.append(asyncio.create_task(handler(reader, writer)))
    listener = await asyncio.start_server(accept, HOST, 0)
    stack.callback(listener.close)
    return listener.sockets[0].getsockname()


def fixture(stack, module, folder, quota):
    db = folder / "quota.sqlite"
    with patch.object(module, "local_prefixes", return_value=set()):
        policy = module.Policy(db, lambda _: None)
    stack.callback(policy.budget.db.close)
    policy.external = lambda host: host == HOST
    rule = dict(id="probe", appPath="/tmp/Controlled Probe.app")
    if quota:
        rule["quotaBytes"] = 10**12
    policy.set_rules([rule])
    reader = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
    stack.callback(reader.close)

    def used():
        return reader.execute("SELECT coalesce(sum(used),0) FROM usage").fetchone()[0]

    return policy, used


def relay_sources():
    old = subprocess.check_output(["/usr/bin/git", "--no-lazy-fetch", "show",
                                   BASE + ":Backend/relay.py"], cwd=ROOT)
    return {"2.7.1": old, "current": (ROOT / "Backend/relay.py").read_bytes()}


async def relay_worker():
    """Keep the relay and SQLite out of the traffic generator process."""
    folder = Path.cwd()
    check(os.geteuid() and sys.flags.isolated and sys.dont_write_bytecode
          and folder.parent.name.startswith("flow-relay-") and folder.stat().st_uid == os.geteuid()
          and folder.stat().st_mode & 0o777 == 0o700 and not any(folder.iterdir()), "private fixture required")
    reader = asyncio.StreamReader(limit=4096)
    transport, _ = await asyncio.get_running_loop().connect_read_pipe(
        lambda: asyncio.StreamReaderProtocol(reader), sys.stdin.buffer)
    async with AsyncExitStack() as stack:
        stack.callback(transport.close)
        config = json.loads(await reader.readline())
        protocol, count, quota = config["protocol"], config["n"], config["quota"]
        check(protocol in ("tcp", "udp") and count in (1, 8, 64) and type(quota) is bool,
              "unknown fixture case")
        dest = HOST, int(config["port"])
        check(1024 <= dest[1] <= 65535, "unprivileged loopback destination required")
        module = load("relay_under_test", relay_sources()[config["kind"]])
        policy, used = fixture(stack, module, folder, quota)
        tasks = []
        stack.push_async_callback(finish, tasks)
        admitted = 0
        admit = policy.admit

        async def audited(*args):
            nonlocal admitted
            n = await admit(*args)
            admitted += n
            # A batch may have committed more than the grants already returned.
            check(used() >= admitted, "grant before commit")
            return n

        if quota:
            policy.admit = audited
        if protocol == "tcp":
            async def accept(r, w):
                await module.relay(WrappedTCP(r, w, dest), policy, protocol)
            endpoint = await server(stack, tasks, accept)
            ports = [endpoint[1]] * count
        else:
            ports = []
            check(len(config["clients"]) == count, "missing clients")
            for port in config["clients"]:
                check(1024 <= port <= 65535, "invalid client port")
                edge = udp_socket(stack)
                edge.connect((HOST, port))
                ports.append(edge.getsockname()[1])
                tasks.append(asyncio.create_task(module.relay(WrappedUDP(edge, dest), policy, protocol)))
        print(json.dumps(dict(ports=ports, sha256=module.digest)), flush=True)
        check(await reader.readline() == b"warm\n", "warmup command")
        if quota:
            policy.admit = admit
        check(policy.verified and len(policy.live) == count, "relay rule or concurrency")
        check(used() == admitted, "warmup quota mismatch")
        print(admitted, flush=True)
        check(await reader.readline() == b"done\n", "completion command")
        print(used(), flush=True)


async def message(process, line):
    process.stdin.write(line + b"\n")
    await process.stdin.drain()
    reply = await process.stdout.readline()
    check(reply, "relay process stopped before a measurement acknowledgement")
    return json.loads(reply)


async def client(stack, protocol, endpoint, sock):
    if protocol == "tcp":
        r, w = await asyncio.open_connection(*endpoint)
        stack.callback(w.close)

        async def exchange(data):
            w.write(data)
            await w.drain()
            check(await r.readexactly(len(data)) == data, "TCP payload")
    else:
        sock.connect(endpoint)
        loop = asyncio.get_running_loop()

        async def exchange(data):
            await loop.sock_sendall(sock, data)
            check(await loop.sock_recv(sock, 65535) == data, "UDP payload")
    return exchange


async def trial(folder, binary, modules, kind, protocol, n, quota, quick, standby):
    async with AsyncExitStack() as stack:
        tasks = []
        pids = [os.getpid()]
        worker = None
        stack.push_async_callback(finish, tasks)
        if protocol == "tcp":
            dest = await server(stack, tasks, echo)
        else:
            remote = udp_socket(stack, dual_port() if kind == "sing-box" else 0)
            tasks.append(asyncio.create_task(datagrams(remote)))
            dest = remote.getsockname()
        peers = [udp_socket(stack) if protocol == "udp" else None for _ in range(n)]
        endpoints = [dest] * n
        if kind == "sing-box":
            # The readiness probe always uses TCP on the same numeric port.
            if protocol == "udp":
                probe = await asyncio.start_server(echo, *dest)
                stack.callback(probe.close)
            process, endpoint, ready = await core(stack, folder, binary, dest)
            pids.append(process.pid)
            endpoints = [endpoint] * n
            if protocol == "tcp" and n == 1:
                idle = await measure([process.pid], asyncio.sleep(.05 if quick else 3))
                standby.append(dict(kind=kind, ready_ms=ready, idle=idle))
        elif kind in modules:
            worker = await spawn(stack, folder, sys.executable, "-I", "-B", Path(__file__).resolve(), "--worker")
            config = dict(kind=kind, protocol=protocol, n=n, quota=quota, port=dest[1],
                          clients=[s.getsockname()[1] for s in peers if s is not None])
            intro = await message(worker, json.dumps(config).encode())
            check(intro["sha256"] == modules[kind] and len(intro["ports"]) == n, "mixed relay versions")
            endpoints = [(HOST, port) for port in intro["ports"]]
            pids.append(worker.pid)

        clients = [await client(stack, protocol, target, peer) for target, peer in zip(endpoints, peers)]
        size = 1024 if protocol == "tcp" else 1200
        warm = 1 if quick else 3
        rounds = max(2, (16 if quick else 384) // n)
        block = 65536 if protocol == "tcp" else size
        blocks = max(2, ((8 if quick else 128) if protocol == "tcp" else
                         (16 if quick else 768)) // n)
        samples = []

        async def run(count, length, timed=False):
            async def stream(index, exchange):
                payload = bytes([index]) * length
                for _ in range(count):
                    if timed:
                        t = time.perf_counter_ns()
                    await exchange(payload)
                    if timed:
                        samples.append((time.perf_counter_ns() - t) / 1000)
            async with asyncio.TaskGroup() as group:
                for i, exchange in enumerate(clients):
                    group.create_task(stream(i, exchange))

        await run(warm, size)
        if worker:
            check(await message(worker, b"warm") == (2 * n * warm * size if quota else 0), "warmup bytes")
        latency = await measure(pids, run(rounds, size, True))
        bulk = await measure(pids, run(blocks, block))
        payload = n * block * blocks
        charged = None
        if worker:
            charged = await message(worker, b"done")
            expected = 2 * (payload + n * (rounds + warm) * size) if quota else 0
            check(charged == expected, "final committed quota mismatch")
            check(await asyncio.wait_for(worker.wait(), 4) == 0, "worker shutdown failed")
        return dict(kind=kind, protocol=protocol, n=n, quota=quota, charged_B=charged,
                    warmup_per_stream=warm, request_B=size, rtt_us=samples, latency=latency,
                    block_B=block, payload_B=payload, bulk=bulk,
                    payload_MiB_s=payload / MIB / bulk["seconds"])


async def main():
    global ns_per_tick
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("app", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--quick", action="store_true")
    args = parser.parse_args()
    app = args.app.resolve(strict=True)
    output = args.output.parent.resolve(strict=True) / args.output.name
    binary = app / "Contents/Helpers/sing-box"
    python = app / "Contents/Resources/Backend/runtime/bin/python3"
    check(os.geteuid() and sys.flags.isolated and sys.dont_write_bytecode, "use unprivileged -I -B")
    check(app.name == "Flow.app" and not app.is_relative_to("/Applications")
          and all(p.resolve().is_relative_to(app) for p in (binary, python))
          and python.samefile(sys.executable), "use a test bundle")
    check(output.suffix == ".json" and not os.path.lexists(output)
          and not output.is_relative_to("/Applications") and not output.is_relative_to(app),
          "expected a new JSON outside the bundle")
    arch = platform.machine()
    clock = cpu_clock()
    ns_per_tick = clock["libproc_ns_per_tick"]
    for path in (binary, python):
        check(subprocess.check_output(["/usr/bin/lipo", "-archs", path], text=True).strip() == arch,
              "expected matching single-architecture binaries")
    modules = {name: hashlib.sha256(source).hexdigest() for name, source in relay_sources().items()}
    cases = [(kind, proto, n, quota)
             for kind, proto, n in itertools.product([*modules, "direct", "sing-box"],
                                                      ["tcp", "udp"], [1, 8, 64])
             for quota in ([False, True] if kind in modules else [False])]
    rows, standby = [], []
    with tempfile.TemporaryDirectory(prefix="flow-relay-") as root:
        for repeat in range(REPEATS):
            with tempfile.TemporaryDirectory(dir=root) as folder:
                standby.append(await service(Path(folder), .05 if args.quick else 3))
            for case in random.Random(repeat).sample(cases, len(cases)):
                with tempfile.TemporaryDirectory(dir=root) as folder:
                    async with asyncio.timeout(45):
                        row = await trial(Path(folder), binary, modules, *case, args.quick, standby)
                    rows.append(dict(repeat=repeat, **row))
            print("Completed", repeat + 1, "of", REPEATS, flush=True)
    check(len(rows) == REPEATS * len(cases) and len(standby) == 2 * REPEATS, "missing samples")
    report = dict(schema=2, arch=arch, translated=translated(), quick=args.quick, baseline=BASE, repeats=REPEATS, cpu_clock=clock,
                  python=platform.python_version(), sqlite=sqlite3.sqlite_version,
                  relay_sha256=modules,
                  sing_box_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                  rows=rows, standby=standby, notes=[
                      "IPv4 loopback echo; sing-box direct inbound to direct outbound. No tunnel or encryption.",
                      "One outstanding request per stream. RTT in us, completion order; bulk one-way payload MiB/s (2^20 B).",
                      "charged_B includes both directions and warmup. Independent SQLite reader checks each warmup grant.",
                       "processes: traffic generator with echo, then a separate Python relay or sing-box where used. Standby: helper alone.",
                       "CPU ms from libproc ticks calibrated against process CPU time. RSS and footprint end snapshots in bytes; wakes are count deltas.",
                      "energy_nJ: proc_pid_rusage v6 estimate, null when unavailable; totals sum processes, may share pages.",
                      "ready_ms: current service ready without start, or sing-box through first TCP echo; idle in seconds.",
                      "Quick is a smoke test. No physical NIC, system extension, GUI, power meter or background subtraction."])
    data = json.dumps(report, allow_nan=False, separators=(",", ":"))
    check(json.loads(data) == report, "JSON round trip")
    with output.open("x", encoding="utf-8") as f:
        f.write(data + "\n")


if __name__ == "__main__":
    asyncio.run(relay_worker() if sys.argv[1:] == ["--worker"] else main())
