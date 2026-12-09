"""Opaque TCP/UDP forwarding. Quotas count bytes admitted to the relay."""
import asyncio
import calendar
import contextlib
import ctypes
import datetime as dt
import ipaddress
import math
import os
import socket
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path


class Blocked(Exception):
    pass


def period_bounds(period, now):
    local = dt.datetime.fromtimestamp(now)
    date = local.date()
    if period == "month":
        start = date.replace(day=1)
        end = start + dt.timedelta(days=calendar.monthrange(start.year, start.month)[1])
    else:
        start, end = date, date + dt.timedelta(days=1)
    return start.isoformat(), dt.datetime.combine(end, dt.time()).timestamp()


def positive(value):
    if value is not None and (type(value) is not int or not 1 <= value <= 2**53):
        raise ValueError("Лимит должен быть положительным целым числом.")
    return value


@dataclass(frozen=True)
class Rule:
    id: str
    path: str
    down: int | None
    up: int | None
    quota: int | None
    period: str
    after: int | None
    block: bool
    expires: float | None

    @classmethod
    def parse(cls, raw):
        ident, path = raw["id"], raw["appPath"]
        if not isinstance(ident, str) or not 1 <= len(ident) <= 256:
            raise ValueError("Некорректный идентификатор правила.")
        if not isinstance(path, str) or not os.path.isabs(path) or ',' in path or '\x00' in path:
            raise ValueError("Путь к приложению должен быть абсолютным и без запятых.")
        path = os.path.realpath(path)
        basename = Path(path).name.casefold()
        if not basename.endswith(".app") or basename in {"happ.app", "happ proxy utility.app", "поток.app", "mitmproxy redirector.app"}:
            raise ValueError("Для этого приложения управление сетью недоступно.")
        period = raw.get("quotaPeriod") or "day"
        expires = raw.get("expiresAt")
        if period not in {"day", "month"} or not isinstance(raw.get("block", False), bool):
            raise ValueError("Некорректный период или тип правила.")
        if expires is not None and (type(expires) not in (int, float) or not math.isfinite(expires)):
            raise ValueError("Некорректное время окончания.")
        return cls(ident, path, positive(raw.get("downBps")), positive(raw.get("upBps")),
                   positive(raw.get("quotaBytes")), period, positive(raw.get("afterQuotaBps")),
                   raw.get("block", False), expires)

    def effective(self, now):
        return self.expires is None or self.expires > now


@dataclass
class Usage:
    period: str
    label: str
    resets: float
    used: int
    starts: float
    offset: int


class Budget:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS usage (id TEXT, period TEXT, day TEXT, "
                        "used INTEGER NOT NULL, PRIMARY KEY (id,period,day))")
        self.db.commit()
        self.rows = {}

    def current(self, rule):
        now = time.time()
        item = self.rows.get(rule.id)
        offset = time.localtime(now).tm_gmtoff
        if (item is None or item.period != rule.period or item.offset != offset
                or not item.starts <= now < item.resets):
            label, reset = period_bounds(rule.period, now)
            row = self.db.execute("SELECT used FROM usage WHERE id=? AND period=? AND day=?",
                                  (rule.id, rule.period, label)).fetchone()
            item = Usage(rule.period, label, reset, row[0] if row else 0,
                         dt.datetime.fromisoformat(label).timestamp(), offset)
            self.rows[rule.id] = item
        return item

    def charge(self, rule, n):
        if rule.quota is None:
            return
        item = self.current(rule)
        # Commit before releasing bytes. A process crash cannot restore already
        # spent credit. A failed write after admission may conservatively count it.
        self.db.execute("INSERT INTO usage VALUES(?,?,?,?) ON CONFLICT(id,period,day) "
                        "DO UPDATE SET used=usage.used+excluded.used", (rule.id, item.period, item.label, n))
        self.db.commit()
        item.used += n


class SockAddr(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint8), ("family", ctypes.c_uint8)]


class IfAddress(ctypes.Structure):
    pass


IfAddress._fields_ = [("next", ctypes.POINTER(IfAddress)), ("name", ctypes.c_char_p),
                      ("flags", ctypes.c_uint), ("addr", ctypes.POINTER(SockAddr)),
                      ("mask", ctypes.POINTER(SockAddr)), ("dst", ctypes.c_void_p), ("data", ctypes.c_void_p)]


def local_prefixes():
    """Directly attached physical networks, including globally numbered LANs."""
    libc = ctypes.CDLL(None)
    links = ctypes.POINTER(IfAddress)()
    if libc.getifaddrs(ctypes.byref(links)):
        raise OSError("Не удалось определить локальные сети.")
    networks = set()
    try:
        link = links
        while link:
            row = link.contents
            link = row.next
            if row.flags & 0x10 or not row.flags & 1 or not row.addr or not row.mask:
                continue  # Point-to-point/VPN routes are not local subnets.
            family = row.addr.contents.family
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            size, offset = (4, 4) if family == socket.AF_INET else (16, 8)
            address = ctypes.string_at(ctypes.addressof(row.addr.contents) + offset, size)
            count = min(size, max(0, row.mask.contents.length - offset))
            mask = ctypes.string_at(ctypes.addressof(row.mask.contents) + offset, count).ljust(size, b"\0")
            prefix = int.from_bytes(mask).bit_count()
            if prefix:
                networks.add(ipaddress.ip_network((ipaddress.ip_address(address), prefix), strict=False))
    finally:
        libc.freeifaddrs(links)
    return networks


class Policy:
    def __init__(self, state_path, emit):
        self.budget = Budget(state_path)
        self.emit = emit
        self.rules = {}
        self.paths = {}
        self.verified = set()
        self.buckets = {}
        self.locks = {}
        self.live = {}
        self.local = local_prefixes()

    def set_rules(self, raw):
        rules = [Rule.parse(item) for item in raw]
        if len({r.path for r in rules}) != len(rules) or len({r.id for r in rules}) != len(rules):
            raise ValueError("У одного приложения может быть только одно правило.")
        self.rules = {r.id:r for r in rules}
        self.paths = {r.path:r.id for r in sorted(rules, key=lambda x:len(x.path), reverse=True)}
        self.verified = {key for key in self.verified if key in rules}
        for task, (path, external, protocol) in list(self.live.items()):
            rule = self.match(path)
            if external and rule and self.is_blocked(rule):
                self.observed(rule, protocol)
                task.cancel()
        return rules

    def match(self, path):
        for prefix, ident in self.paths.items():
            rule = self.rules[ident]
            if path.startswith(prefix + "/") and rule.effective(time.time()):
                return rule
        return None

    def external(self, address):
        ip = ipaddress.ip_address(address.split('%')[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        return ip.is_global and not ip.is_multicast and not any(ip in prefix for prefix in self.local)

    def is_blocked(self, rule):
        return rule.block or (rule.quota is not None and self.budget.current(rule).used >= rule.quota
                              and rule.after is None)

    def observed(self, rule, proto):
        if rule not in self.verified:
            self.verified.add(rule)
            self.emit({"event":"flow", "id":rule.id, "protocol":proto})

    def cap_and_size(self, rule, direction, size, datagram):
        if self.is_blocked(rule):
            raise Blocked
        cap = rule.down if direction == "down" else rule.up
        if rule.quota is not None:
            left = rule.quota - self.budget.current(rule).used
            if left <= 0 or (datagram and size > left):
                if rule.after is None:
                    raise Blocked
                cap = min(cap, rule.after) if cap else rule.after
            elif not datagram:
                size = min(size, left)
        if cap and not datagram:
            size = min(size, max(1, cap // 10))
        return cap, size

    async def admit(self, path, ext, direction, size, datagram):
        """One shared credit pool per app/direction across all its connections."""
        if not ext:
            return size
        rule = self.match(path)
        if not rule:
            return size
        key = (rule.id, direction)
        lock = self.locks.setdefault(key, asyncio.Lock())
        async with lock:
            while True:
                rule = self.match(path)
                if not rule:
                    return size
                self.observed(rule, "udp" if datagram else "tcp")
                cap, n = self.cap_and_size(rule, direction, size, datagram)
                if cap:
                    now = time.monotonic()
                    last, credit, prev = self.buckets.get(key, (now, 0, cap))
                    credit = min(max(n, min(16_384, cap / 10)), (credit if prev == cap else 0) +
                                 max(0, now - last) * cap)
                    self.buckets[key] = (now, credit, cap)
                    if credit < n:
                        await asyncio.sleep(min(0.25, (n - credit) / cap))
                        continue
                    self.buckets[key] = (now, credit - n, cap)
                self.budget.charge(rule, n)
                return n


async def tcp_copy(reader, writer, direction, path, external, policy):
    while data := await reader.read(16_384):
        offset = 0
        while offset < len(data):
            size = await policy.admit(path, external, direction, len(data) - offset, False)
            writer.write(data[offset:offset+size])
            await writer.drain()
            offset += size
    writer.write_eof()


async def udp_copy(source, dest, path, external, policy):
    loop = asyncio.get_running_loop()
    activity = time.monotonic()

    async def upload():
        nonlocal activity
        while data := await source.read(65535):
            activity = time.monotonic()
            await policy.admit(path, external, "up", len(data), True)
            await loop.sock_sendall(dest, data)
            activity = time.monotonic()

    async def download():
        nonlocal activity
        while True:
            data = await loop.sock_recv(dest, 65535)
            activity = time.monotonic()
            await policy.admit(path, external, "down", len(data), True)
            source.write(data)
            await source.drain()
            activity = time.monotonic()

    async def idle():
        while time.monotonic() - activity < 120:
            await asyncio.sleep(10)

    tasks = [asyncio.create_task(fn()) for fn in (upload, download, idle)]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def relay(stream, policy, protocol):
    task = asyncio.current_task()
    path = os.path.realpath(stream.get_extra_info("process_name", "") or "/")
    sock = None
    upstream = None
    try:
        endpoint = stream.get_extra_info("remote_endpoint", ()) or stream.get_extra_info("sockname")
        if not endpoint:
            return
        host, port = endpoint[:2]
        loop = asyncio.get_running_loop()
        kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
        # Pin the forwarding address to the same resolved address classified
        # below. Name-based flows may have no IP in the provider's metadata.
        addresses = await loop.getaddrinfo(host, port, type=kind)
        for family, socktype, proto, _, addr in addresses:
            ext = policy.external(addr[0])
            rule = policy.match(path)
            if ext and rule and policy.is_blocked(rule):
                policy.observed(rule, protocol)
                raise Blocked
            policy.live[task] = (path, ext, protocol)
            sock = socket.socket(family, socktype, proto)
            sock.setblocking(False)
            try:
                async with asyncio.timeout(8):
                    await loop.sock_connect(sock, addr)
                break
            except (OSError, TimeoutError):
                sock.close()
                sock = None
        if sock is None:
            return
        if protocol == "udp":
            await udp_copy(stream, sock, path, ext, policy)
        else:
            reader, upstream = await asyncio.open_connection(sock=sock)
            sock = None  # Ownership transferred to the asyncio transport.
            async with asyncio.TaskGroup() as group:
                group.create_task(tcp_copy(stream, upstream, "up", path, ext, policy))
                group.create_task(tcp_copy(reader, stream, "down", path, ext, policy))
    except* sqlite3.Error:
        policy.emit({"event":"status", "state":"error",
                     "message":"Не удалось сохранить расход квоты. Проверьте свободное место на диске."})
    except* (Blocked, OSError, TimeoutError, RuntimeError):
        pass
    finally:
        policy.live.pop(task, None)
        if sock is not None:
            sock.close()
        if upstream is not None:
            upstream.close()
        with contextlib.suppress(OSError, RuntimeError):
            stream.close()
