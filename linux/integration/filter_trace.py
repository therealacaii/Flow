"""Read-only timing witness for the disposable network in tunnel.py."""

import select
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path


def attributes(raw):
    result = {}
    while raw:
        size, kind = struct.unpack_from("=HH", raw)
        if not 4 <= size <= len(raw):
            raise RuntimeError("malformed route attribute")
        result[kind] = raw[4:size]
        raw = raw[(size + 3) & ~3:]
    return result


class FilterTrace:
    """Bracket creation by a negative query and receipt of a kernel event.

    Both TAP and this process use CLOCK_MONOTONIC. Receipt is not the kernel's
    commit time. Never use a late NEWTABLE notification to excuse a packet.
    """

    def __init__(self):
        self.net = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)  # NETLINK_NETFILTER
        self.net.bind((0, 1 << 6))  # NFNLGRP_NFTABLES
        self.routes = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
        self.routes.bind((0, 1 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400 | (1 << 18)))
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.capture, daemon=True)
        self.events = []
        self.failure = None
        self.absent = self.installed = 0
        self.route_events = {}
        self.tun = None

    def start(self):
        self.thread.start()

    def finish(self):
        self.stop.set()
        self.thread.join(timeout=4)
        if self.thread.is_alive():
            raise RuntimeError("firewall witness timed out")
        self.net.close()
        self.routes.close()
        if self.failure:
            raise self.failure

    def read(self, sock):
        data, _, flags, (sender, _) = sock.recvmsg(65536)
        stamp = time.monotonic_ns()
        if sender or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or not data:
            raise RuntimeError("lost or non-kernel network notification")
        while data:
            length, kind, _, _, _ = struct.unpack_from("=IHHII", data)
            if not 16 <= length <= len(data) or kind in (2, 4):
                raise RuntimeError("malformed notification or overrun")
            msg, data = data[:length], data[(length + 3) & ~3:]
            if sock is self.routes:
                # Only record this fixture's TUN, default route and policy rules.
                if kind == 16 and attributes(msg[32:]).get(3) == b"flowtun0\0":
                    self.tun = msg[20:24]
                    self.route_events.setdefault(kind, stamp)
                elif kind == 20 and self.tun == msg[20:24]:
                    self.route_events.setdefault(kind, stamp)
                elif kind == 24:
                    attrs = attributes(msg[28:])
                    if (self.tun and attrs.get(4) == self.tun and msg[17] == 0
                            and attrs.get(15) == struct.pack("=I", 52525)):
                        self.route_events.setdefault(kind, stamp)
                elif kind == 32 and attributes(msg[28:]).get(6) in (
                        struct.pack("=I", 11), struct.pack("=I", 12)):
                    self.route_events.setdefault(kind, stamp)
            elif kind in (2560, 2562, 2563, 2566) and msg[16:17] == b"\x01":
                # NFPROTO_INET. The first attribute identifies the table in
                # TABLE, CHAIN and RULE notifications on the test kernels.
                size, attr = struct.unpack_from("=HH", msg, 20)
                if attr != 1 or size < 5 or size + 20 > length:
                    raise RuntimeError("unknown table attribute")
                if msg[24:20 + size] == b"flow_net1\0":
                    self.events.append((kind, stamp))

    def capture(self):
        try:
            while True:
                timeout = 0 if self.stop.is_set() else (.05 if self.installed else .005)
                active, _, _ = select.select([self.net, self.routes], [], [], timeout)
                for sock in active:
                    self.read(sock)
                if not active and self.stop.is_set():
                    return
                if not self.installed:
                    before = time.monotonic_ns()
                    tables = subprocess.check_output(["nft", "-n", "list", "tables"], timeout=2, text=True)
                    if "table inet flow_net1" not in tables.splitlines():
                        if not self.events:
                            self.absent = before
                        continue
                    rules = subprocess.check_output(["nft", "-n", "list", "table", "inet", "flow_net1"],
                                                    timeout=2, text=True)
                    if "hook output" not in rules or "policy drop;" not in rules:
                        raise RuntimeError("guard lacks an output drop policy")
                    self.installed = time.monotonic_ns()
        except Exception as error:
            self.failure = error

    def verify(self, start, ready, end):
        created = [at for kind, at in self.events if kind == 2560]
        removed = [at for kind, at in self.events if kind == 2562]
        if len(created) != 1 or len(removed) != 1 or not any(k == 2563 for k, _ in self.events):
            raise RuntimeError("missing or repeated table/chain transition")
        if not (self.absent and start < created[0] < removed[0] < end
                and start < self.installed < end and self.absent < self.installed):
            raise RuntimeError("unexpected filter timeline")
        if ready and not (max(self.installed, created[0]) < ready < removed[0]):
            raise RuntimeError("readiness outside the observed filter lifetime")
        if not all(self.absent < self.route_events.get(k, 0) < (ready or removed[0]) for k in (16, 20, 24, 32)):
            raise RuntimeError("incomplete TUN route timeline")
        marks = {"last_absent_query": self.absent, "newtable_received": created[0],
                 "drop_policy_read": self.installed, "deltable_received": removed[0], "offline": end}
        marks.update({label: self.route_events[kind] for kind, label in
                      ((16, "newlink"), (20, "newaddr"), (24, "newroute"), (32, "newrule"))
                      if kind in self.route_events})
        print("Timing: ms from request " + " ".join(f"{key}={(value-start)/1e6:.2f}"
                                                    for key, value in marks.items()))


def withdraw(home, active, deadline_ms=1500):
    """Measure direct IPC status, full long poll and the compact indicator separately."""
    import concurrent.futures
    import proxy

    root = Path("/run/flow-check")
    suffix = "-active" if active else ""
    initial = proxy.control("status")
    assert initial["phase"] in (("tunnel", "unverified") if active else ("blocked",))
    assert bool(initial["generation"]) == active
    start = threading.Barrier(3)

    def observe(indicator):
        sequence = initial["sequence"]
        sent = lambda: start.wait(timeout=5)
        limit = time.monotonic() + 10
        while time.monotonic() < limit:
            request = {"major": 1, "id": 900 + int(indicator),
                       "body": {"op": "subscribe_status", "after": sequence, "indicator": indicator}}
            state = proxy.frame(home, request, sent)["Ok"]
            sent = None
            if indicator:
                assert set(state) == {"phase", "sequence"}
            if state["phase"] == "unverified" and (indicator or not state["generation"]):
                # The pre-HTTPS phase name alone cannot identify revocation.
                if indicator and initial["phase"] == "unverified":
                    return None
                assert indicator or (not state["last_check"] and state["error"] != "verify_exit")
                return time.monotonic_ns()
            sequence = state["sequence"]
        raise TimeoutError("unchanged status subscription")

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        readers = [pool.submit(observe, compact) for compact in (False, True)]
        start.wait(timeout=5)
        (root / ("drop" + suffix)).touch()
        observed = [r.result(timeout=12) for r in readers]
    request = int((root / ("dropped" + suffix)).read_text())
    state = proxy.control("status")
    assert state["phase"] == "unverified" and not state["generation"] and not state["last_check"]
    assert state["error"] != "verify_exit"
    observed.append(time.monotonic_ns())
    for label, stamp in zip(("subscription", "indicator", "follow-up status"), observed):
        if stamp is not None:
            elapsed = (stamp - request) / 1e6
            print(f"Timing: filter removal request to {label} {elapsed:.2f} ms", flush=True)
            assert 0 < elapsed < deadline_ms, "delayed or premature withdrawal"
    print("PASS: retired firewall evidence cleared from status and subscribed IPC")
