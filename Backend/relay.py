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
import stat
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path


class Blocked(Exception):
    pass


class PublicError(ValueError):
    """Only fixed, localizable messages may cross the control channel."""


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
        raise PublicError("Лимит должен быть положительным целым числом.")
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
            raise PublicError("Некорректный идентификатор правила.")
        if not isinstance(path, str) or not os.path.isabs(path) or ',' in path or '\x00' in path:
            raise PublicError("Путь к приложению должен быть абсолютным и без запятых.")
        path = os.path.realpath(path)
        basename = Path(path).name.casefold()
        if not basename.endswith(".app") or basename in {"happ.app", "happ proxy utility.app", "поток.app", "mitmproxy redirector.app"}:
            raise PublicError("Для этого приложения управление сетью недоступно.")
        period = raw.get("quotaPeriod") or "day"
        expires = raw.get("expiresAt")
        if period not in {"day", "month"} or not isinstance(raw.get("block", False), bool):
            raise PublicError("Некорректный период или тип правила.")
        if expires is not None and (type(expires) not in (int, float) or not math.isfinite(expires)):
            raise PublicError("Некорректное время окончания.")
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


def storage_directory(path):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o022 or not os.access(path, os.R_OK | os.W_OK | os.X_OK)):
        raise sqlite3.DatabaseError
    return info


def storage_file(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
        raise sqlite3.DatabaseError
    return info


def check_marker(path, info, identity):
    # Device numbers can change across macOS boots. Persist the file number
    # only; compare both device and inode within a running process.
    token = f"Flow 1 {identity.st_ino}\n".encode("ascii")
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    flags |= os.O_RDONLY if info else os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        actual = os.fstat(fd)
        current = storage_file(path)
        if (not current or not os.path.samestat(actual, current)
                or stat.S_IMODE(actual.st_mode) != 0o600):
            raise sqlite3.DatabaseError
        if info:
            if not os.path.samestat(info, actual) or os.read(fd, len(token) + 1) != token:
                raise sqlite3.DatabaseError
        else:
            if os.write(fd, token) != len(token):
                raise sqlite3.DatabaseError
            os.fsync(fd)
            parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
            current = storage_file(path)
            if not current or not os.path.samestat(actual, current):
                raise sqlite3.DatabaseError
    finally:
        os.close(fd)


class Budget:
    def __init__(self, path):
        self.rows = {}
        self.path = None
        try:
            if str(path) == ":memory:":
                self.db = sqlite3.connect(":memory:")
                self.initialize(True)
            else:
                self.open_file(Path(path).absolute())
        except BaseException as error:
            if hasattr(self, "db"):
                self.db.close()
            if isinstance(error, OSError):
                raise sqlite3.DatabaseError from None
            raise

    def open_file(self, path):
        storage_directory(path.parent)
        self.path = path
        marker = Path(str(path) + ".initialized")
        marked = storage_file(marker)
        info = storage_file(path)
        # service.py holds an exclusive lock even on the first launch.
        # An orphaned journal is also evidence of a previous database.
        for suffix in ("-wal", "-shm", "-journal"):
            if storage_file(Path(str(path) + suffix)) and not info:
                raise sqlite3.DatabaseError
        if info is None:
            if marked:
                raise sqlite3.DatabaseError
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600)
            try:
                self.identity = os.fstat(fd)
            finally:
                os.close(fd)
        else:
            # SQLite may silently fall back to a read-only connection.
            if not os.access(path, os.R_OK | os.W_OK):
                raise sqlite3.DatabaseError
            self.identity = info
            self.check_file()
            if marked:
                check_marker(marker, marked, info)
        self.db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)
        self.initialize(info is None)
        self.check_file()
        if not marked:
            check_marker(marker, None, self.identity)

    def check_file(self):
        if self.path is None:
            return
        try:
            info = storage_file(self.path)
        except OSError:
            raise sqlite3.DatabaseError from None
        if (not info or info.st_size < max(512, self.identity.st_size) or info.st_size % 512
                or not os.path.samestat(self.identity, info)):
            raise sqlite3.DatabaseError
        self.identity = info

    def initialize(self, fresh):
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("PRAGMA synchronous=EXTRA")
        if fresh:
            self.db.execute("CREATE TABLE usage (id TEXT, period TEXT, day TEXT, "
                            "used INTEGER NOT NULL, PRIMARY KEY (id,period,day))")
        else:
            # Validate legacy stores once, including rows outside today's cache.
            if self.db.execute("SELECT type, name FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'").fetchall() != [
                    ("table", "usage")]:
                raise sqlite3.DatabaseError
            columns = self.db.execute("PRAGMA table_info(usage)").fetchall()
            if [(c[1], c[2].upper(), c[3], c[5]) for c in columns] != [
                    ("id", "TEXT", 0, 1), ("period", "TEXT", 0, 2),
                    ("day", "TEXT", 0, 3), ("used", "INTEGER", 1, 0)]:
                raise sqlite3.DatabaseError
            if self.db.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
                raise sqlite3.DatabaseError
            if self.db.execute("SELECT 1 FROM usage WHERE typeof(used)!='integer' OR used<0 "
                               "OR typeof(id)!='text' OR typeof(period)!='text' OR period NOT IN ('day','month') "
                               "OR typeof(day)!='text' OR date(day,'+0 days') IS NOT day LIMIT 1").fetchone():
                raise sqlite3.DatabaseError
        # A committed debit must survive the loss of a WAL sidecar. Switching
        # from a legacy WAL requires an exclusive checkpoint and may fail busy.
        if self.path is not None and self.db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
            raise sqlite3.DatabaseError

    def current(self, rule):
        now = time.time()
        item = self.rows.get(rule.id)
        offset = time.localtime(now).tm_gmtoff
        if (item is None or item.period != rule.period or item.offset != offset
                or not item.starts <= now < item.resets):
            label, reset = period_bounds(rule.period, now)
            self.check_file()
            row = self.db.execute("SELECT used FROM usage WHERE id=? AND period=? AND day=?",
                                  (rule.id, rule.period, label)).fetchone()
            if row and (type(row[0]) is not int or row[0] < 0):
                raise sqlite3.DatabaseError
            item = Usage(rule.period, label, reset, row[0] if row else 0,
                         dt.datetime.fromisoformat(label).timestamp(), offset)
            self.rows[rule.id] = item
        return item

    def charge(self, rule, n, item=None):
        if rule.quota is None:
            return
        if item is None:
            item = self.current(rule)
        # Commit before releasing bytes. A process crash cannot restore already
        # spent credit. A failed write after admission may conservatively count it.
        self.check_file()
        key = (rule.id, item.period, item.label)
        if type(n) is not int or n < 0 or item.used + n >= 2**63:
            raise sqlite3.DatabaseError
        with self.db:
            if item.used:
                result = self.db.execute("UPDATE usage SET used=used+? WHERE id=? AND period=? AND day=? "
                                         "AND typeof(used)='integer' AND used=?", (n, *key, item.used))
            else:
                result = self.db.execute("INSERT INTO usage VALUES(?,?,?,?) ON CONFLICT(id,period,day) "
                                         "DO UPDATE SET used=excluded.used WHERE typeof(used)='integer' AND used=0",
                                         (*key, n))
            if result.rowcount != 1:
                raise sqlite3.DatabaseError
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
        self.local = local_prefixes()
        self.budget = Budget(state_path)
        self.emit = emit
        self.rules = {}
        self.paths = {}
        self.verified = set()
        self.buckets = {}
        self.locks = {}
        self.live = {}
        self.pending = {}
        self.stopped = False

    def set_rules(self, raw):
        rules = [Rule.parse(item) for item in raw]
        if len({r.path for r in rules}) != len(rules) or len({r.id for r in rules}) != len(rules):
            raise PublicError("У одного приложения может быть только одно правило.")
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

    def stop(self):
        self.stopped = True
        for queue in self.pending.values():
            for _, _, _, reply in queue:
                if not reply.done():
                    reply.set_exception(Blocked())
        self.pending.clear()

    def storage_error(self):
        if not self.stopped:
            self.stop()
            self.emit({"event":"status", "state":"error",
                       "message":"Не удалось сохранить расход квоты. Проверьте свободное место на диске."})

    def flush(self, rule):
        # One event loop owns the balance. No await between the snapshot and
        # the single UPSERT: both directions spend the same remaining bytes.
        queue = self.pending.get(rule)
        if not queue:
            return
        group = [queue.popleft() for _ in range(min(16, len(queue)))]
        if queue:
            asyncio.get_running_loop().call_soon(self.flush, rule)
        else:
            del self.pending[rule]
        grants = []
        try:
            item = self.budget.current(rule)
            total = 0
            for path, size, datagram, reply in group:
                if reply.cancelled():
                    continue
                left = rule.quota - item.used - total
                if self.match(path) != rule or left <= 0 or (datagram and size > left):
                    reply.set_exception(Blocked())
                    continue
                n = min(size, left)
                total += n
                grants.append((reply, n))
            if total:
                self.budget.charge(rule, total, item)
        except sqlite3.Error:
            for _, _, _, reply in group:
                if not reply.done():
                    reply.set_exception(Blocked())
            self.storage_error()
            return
        for reply, n in grants:
            reply.set_result((item, n))

    async def strict_quota(self, rule, path, size, datagram):
        # Keep a lone session synchronous. Group only requests already ready
        # on the next loop turn; never wait for a batch to fill.
        if len(self.live) <= 1 and rule not in self.pending:
            item = self.budget.current(rule)
            left = rule.quota - item.used
            if left <= 0 or (datagram and size > left):
                raise Blocked
            n = min(size, left)
            self.budget.charge(rule, n, item)
        else:
            loop = asyncio.get_running_loop()
            if rule not in self.pending:
                self.pending[rule] = deque()
                loop.call_soon(self.flush, rule)
            reply = loop.create_future()
            self.pending[rule].append((path, size, datagram, reply))
            item, n = await reply
        # Cancellation, edits or a calendar boundary after commit may consume
        # credit conservatively. Never forward a stale grant in the new period.
        if self.stopped or self.match(path) != rule or self.budget.current(rule) is not item:
            raise Blocked
        return n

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
        if self.stopped:
            raise Blocked
        try:
            return await self._admit(path, ext, direction, size, datagram)
        except sqlite3.Error:
            self.storage_error()
            raise Blocked from None

    async def _admit(self, path, ext, direction, size, datagram):
        if not ext:
            return size
        rule = self.match(path)
        if not rule:
            return size
        if (rule.quota is not None and not rule.block and rule.after is None
                and rule.down is None and rule.up is None):
            self.observed(rule, "udp" if datagram else "tcp")
            return await self.strict_quota(rule, path, size, datagram)
        key = (rule.id, direction)
        lock = self.locks.setdefault(key, asyncio.Lock())
        async with lock:
            while True:
                if self.stopped:
                    raise Blocked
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
            if policy.stopped:
                raise Blocked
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
        policy.storage_error()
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
