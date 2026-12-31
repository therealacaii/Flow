#!/usr/bin/env python3
"""Flow startup and idle costs. Run under dbus-run-session and private xvfb-run."""
import argparse
from contextlib import contextmanager, ExitStack
import ctypes as c
import json
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

import proxy


CLOCK = time.monotonic_ns
TICKS = os.sysconf("SC_CLK_TCK")
LOCAL = "127.0.0.1"
GUI = "/usr/bin/flow"
MAP_NOTIFY = 19
CLIENT_MESSAGE = 33
IS_VIEWABLE = 2


def isolated():
    if (not __debug__ or os.getuid() != 10001 or os.geteuid() != 10001
            or not Path("/.dockerenv").is_file() or os.listdir("/sys/class/net") != ["lo"]):
        raise PermissionError
    display = os.environ["DISPLAY"]
    bus = os.environ["DBUS_SESSION_BUS_ADDRESS"]
    assert display.startswith(":") and display[1:].isdigit()
    assert bus.startswith("unix:") and ";" not in bus
    xvfb = session = False
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if path.stat().st_uid != 10001:
                continue
            args = path.read_bytes().split(b"\0")
        except OSError:
            continue
        if os.path.basename(args[0]).startswith(b"qemu-"):
            args = args[3:] if args[1:2] == [b"-0"] else args[1:]
            if len(args) > 1 and os.path.basename(args[1]) == os.path.basename(args[0]):
                args = args[1:]
        if args:
            name = os.path.basename(args[0])
            xvfb |= name == b"Xvfb" and args[1:2] == [display.encode()]
            session |= name == b"dbus-run-session"
    assert xvfb and session


# Xlib's XEvent union occupies 24 longs. Keep the two event layouts explicit
# so XIDs, pointers, alignment and the five ClientMessage longs match the ABI.
class MapEvent(c.Structure):
    _fields_ = [("type", c.c_int), ("serial", c.c_ulong), ("synthetic", c.c_int),
                ("display", c.c_void_p), ("event", c.c_ulong), ("window", c.c_ulong),
                ("override_redirect", c.c_int)]


class ClientEvent(c.Structure):
    _fields_ = MapEvent._fields_[:4] + [
        ("window", c.c_ulong), ("message_type", c.c_ulong), ("format", c.c_int),
        ("data", c.c_long * 5)]


class Event(c.Union):
    _fields_ = [("mapped", MapEvent), ("client", ClientEvent), ("pad", c.c_long * 24)]


class Attributes(c.Structure):
    _fields_ = [(name, c.c_int) for name in ("x", "y", "width", "height", "border", "depth")] + [
        ("visual", c.c_void_p), ("root", c.c_ulong), ("kind", c.c_int),
        ("bit_gravity", c.c_int), ("win_gravity", c.c_int), ("backing_store", c.c_int),
        ("backing_planes", c.c_ulong), ("backing_pixel", c.c_ulong), ("save_under", c.c_int),
        ("colormap", c.c_ulong), ("installed", c.c_int), ("map_state", c.c_int),
        ("all_events", c.c_long), ("your_events", c.c_long), ("propagate", c.c_long),
        ("override_redirect", c.c_int), ("screen", c.c_void_p)]


class Display:
    def __init__(self):
        x = self.x = c.CDLL("libX11.so.6")
        ptr, xid, integer, long = c.c_void_p, c.c_ulong, c.c_int, c.c_long
        x.XOpenDisplay.argtypes, x.XOpenDisplay.restype = [c.c_char_p], ptr
        x.XDefaultRootWindow.argtypes, x.XDefaultRootWindow.restype = [ptr], xid
        x.XInternAtom.argtypes, x.XInternAtom.restype = [ptr, c.c_char_p, integer], xid
        x.XSelectInput.argtypes = [ptr, xid, long]
        x.XSync.argtypes = [ptr, integer]
        x.XPending.argtypes = x.XConnectionNumber.argtypes = x.XCloseDisplay.argtypes = [ptr]
        x.XNextEvent.argtypes = [ptr, c.POINTER(Event)]
        x.XGetWindowAttributes.argtypes = [ptr, xid, c.POINTER(Attributes)]
        x.XGetWindowProperty.argtypes = [ptr, xid, xid, long, long, integer, xid,
                                          c.POINTER(xid), c.POINTER(integer), c.POINTER(xid),
                                          c.POINTER(xid), c.POINTER(ptr)]
        x.XFree.argtypes = [ptr]
        x.XSendEvent.argtypes = [ptr, xid, integer, long, c.POINTER(Event)]
        # A transient GTK helper window may vanish between MapNotify and
        # inspection. Xlib's default BadWindow handler exits the interpreter.
        handler = c.CFUNCTYPE(integer, ptr, ptr)
        self.on_error = handler(lambda *_: 0)
        x.XSetErrorHandler.argtypes, x.XSetErrorHandler.restype = [ptr], ptr
        self.old_handler = x.XSetErrorHandler(c.cast(self.on_error, ptr))
        self.dpy = x.XOpenDisplay(None)
        assert self.dpy
        self.fd = x.XConnectionNumber(self.dpy)
        self.root = x.XDefaultRootWindow(self.dpy)
        self.pid_atom, self.protocols, self.delete = [
            x.XInternAtom(self.dpy, name, 0)
            for name in (b"_NET_WM_PID", b"WM_PROTOCOLS", b"WM_DELETE_WINDOW")]
        x.XSelectInput(self.dpy, self.root, 1 << 19)  # SubstructureNotifyMask
        x.XSync(self.dpy, 1)

    def close(self):
        self.x.XCloseDisplay(self.dpy)
        self.x.XSetErrorHandler(self.old_handler)

    def visible(self, window, pid):
        attrs = Attributes()
        if (not self.x.XGetWindowAttributes(self.dpy, window, c.byref(attrs))
                or attrs.map_state != IS_VIEWABLE or attrs.override_redirect
                or attrs.width < 200 or attrs.height < 200):
            return False
        kind, fmt, count, rest, data = c.c_ulong(), c.c_int(), c.c_ulong(), c.c_ulong(), c.c_void_p()
        rc = self.x.XGetWindowProperty(self.dpy, window, self.pid_atom, 0, 1, 0, 6,  # XA_CARDINAL
                                       c.byref(kind), c.byref(fmt), c.byref(count),
                                       c.byref(rest), c.byref(data))
        try:
            return (rc == 0 and kind.value == 6 and fmt.value == 32 and count.value == 1
                    and rest.value == 0 and data.value and c.c_ulong.from_address(data.value).value == pid)
        finally:
            if data.value:
                self.x.XFree(data)

    def mapped(self, proc):
        event = Event()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            assert proc.poll() is None
            if not self.x.XPending(self.dpy):
                select.select([self.fd], [], [], 0.1)
                continue
            self.x.XNextEvent(self.dpy, c.byref(event))
            seen = CLOCK()
            m = event.mapped
            if (m.type == MAP_NOTIFY and not m.synthetic and m.event == self.root
                    and not m.override_redirect and self.visible(m.window, proc.pid)):
                return m.window, seen
        raise TimeoutError("MapNotify")

    def dismiss(self, window):
        event = Event()
        msg = event.client
        msg.type, msg.display, msg.window = CLIENT_MESSAGE, self.dpy, window
        msg.message_type, msg.format, msg.data[0] = self.protocols, 32, self.delete
        assert self.x.XSendEvent(self.dpy, window, 0, 0, c.byref(event))
        self.x.XSync(self.dpy, 0)


def stat(path):
    fields = path.read_text().rsplit(")", 1)[1].split()
    # utime, stime, starttime; process-wide for /proc/PID/stat.
    return int(fields[11]), int(fields[12]), int(fields[19])


def memory(root):
    values = {}
    for line in (root / "smaps_rollup").read_text().splitlines():
        if line.startswith(("Pss:", "Rss:")):
            name, value, unit = line.split()
            assert unit == "kB"
            values[name[:-1].lower() + "_KiB"] = int(value)
    assert len(values) == 2
    return values


def startup_cost(proc):
    root = Path("/proc") / str(proc.pid)
    user, system, _ = stat(root / "stat")
    return dict(user_ticks=user, sys_ticks=system, cpu_s=(user + system) / TICKS, **memory(root))


def schedstats_enabled():
    try:
        return Path("/proc/sys/kernel/sched_schedstats").read_text().strip() == "1"
    except OSError:
        return None


def task_counts(task):
    values = {}
    for line in (task / "status").read_text().splitlines():
        if line.startswith(("voluntary_ctxt_switches:", "nonvoluntary_ctxt_switches:")):
            key, value = line.split()
            values[key[:-1]] = int(value)
    try:
        for line in (task / "sched").read_text().splitlines():
            key, _, value = line.partition(":")
            if key.strip() in ("se.statistics.nr_wakeups", "se.nr_wakeups"):
                values["sched_wakeups"] = int(value)
                break
    except (FileNotFoundError, PermissionError):
        pass
    try:
        parts = (task / "schedstat").read_text().split()
        if len(parts) >= 3:
            values["timeslices"] = int(parts[2])
    except (FileNotFoundError, PermissionError):
        pass
    return values


def snapshot(pid):
    root = Path("/proc") / str(pid)
    tasks = {}
    for task in (root / "task").iterdir():
        try:
            birth = stat(task / "stat")[2]
            counts = task_counts(task)
            if stat(task / "stat")[2] == birth:
                tasks[(task.name, birth)] = counts
        except (FileNotFoundError, ProcessLookupError):
            continue
    user, system, birth = stat(root / "stat")
    return CLOCK(), user, system, birth, tasks


def delta(pid, before, after):
    t0, u0, s0, birth, first = before
    t1, u1, s1, current, last = after
    assert birth == current and u1 >= u0 and s1 >= s0
    elapsed = (t1 - t0) / 1e9
    common = first.keys() & last.keys()
    row = dict(elapsed_s=elapsed, user_ticks=u1 - u0, sys_ticks=s1 - s0,
               cpu_s=(u1 - u0 + s1 - s0) / TICKS,
               threads_start=len(first), threads_end=len(last), threads_matched=len(common),
               **memory(Path("/proc") / str(pid)))
    row["cpu_pct_one_core"] = 100 * row["cpu_s"] / elapsed
    for key in ("voluntary_ctxt_switches", "nonvoluntary_ctxt_switches", "timeslices", "sched_wakeups"):
        available = common and all(key in first[k] and key in last[k]
                                   and last[k][key] >= first[k][key] for k in common)
        row[key] = sum(last[k][key] - first[k][key] for k in common) if available else None
    return row


def intervals(pids, count, seconds):
    rows = []
    before = {name: snapshot(pid) for name, pid in pids.items()}
    for _ in range(count):
        time.sleep(seconds)
        after = {name: snapshot(pid) for name, pid in pids.items()}
        processes = {name: delta(pid, before[name], after[name]) for name, pid in pids.items()}
        rows.append(dict(processes=processes, **{
            key: sum(p[key] for p in processes.values())
            for key in ("cpu_s", "cpu_pct_one_core", "pss_KiB", "rss_KiB")}))
        before = after
    return rows


def status(home):
    result = proxy.frame(home, {"major": 1, "id": 321, "body": {"op": "status"}})
    return result["Ok"]


def control(env, *args, text=""):
    result = subprocess.run([proxy.CTL, "--json", *map(str, args)], input=text, text=True,
                            capture_output=True, timeout=15, check=True, env=env)
    return json.loads(result.stdout)


@contextmanager
def process(args, env):
    start = CLOCK()
    proc = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        yield proc, start
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
                raise


@contextmanager
def daemon(home, env):
    with process([proxy.DAEMON], env) as (proc, start):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            assert proc.poll() is None
            try:
                state = status(home)
                elapsed = CLOCK() - start
                break
            except (FileNotFoundError, ConnectionRefusedError, EOFError):
                time.sleep(0.001)
        else:
            raise TimeoutError("flowd status")
        assert state["phase"] == "offline" and not state["profiles"]
        yield proc, dict(elapsed_ns=elapsed, monitor=state["monitor"], **startup_cost(proc))
        proc.terminate()
        assert proc.wait(timeout=12) == 0


@contextmanager
def client(display, env, mode):
    display.x.XSync(display.dpy, 1)
    with process([GUI, *(["--panel"] if mode == "panel" else [])], env) as (proc, start):
        window, mapped = display.mapped(proc)
        yield proc, window, dict(elapsed_ns=mapped - start, viewable_ns=CLOCK() - start,
                                 **startup_cost(proc))
        assert proc.poll() is None and display.visible(window, proc.pid)
        display.dismiss(window)
        assert proc.wait(timeout=12) == 0


class Echo(socketserver.BaseRequestHandler):
    """Keep the synthetic SOCKS stream open for the entire idle series."""
    def handle(self):
        sock = self.request
        sock.settimeout(90)
        try:
            version, n = proxy.exact(sock, 2)
            assert version == 5 and 0 in proxy.exact(sock, n)
            sock.sendall(b"\5\0")
            assert proxy.exact(sock, 5) == b"\5\1\0\3\x0c"
            assert proxy.exact(sock, 14) == b"echo.example\1\xbb"
            sock.sendall(b"\5\0\0\1\x7f\0\0\1\0\0")
            while data := sock.recv(32):
                sock.sendall(data)
        except (EOFError, OSError):
            pass


def child(pid):
    children = set()
    for path in Path(f"/proc/{pid}/task").glob("*/children"):
        try:
            children.update(path.read_text().split())
        except (FileNotFoundError, ProcessLookupError):
            continue
    engine, = children
    return int(engine)


def check(home, service, reference, monitor, engine=None):
    assert service.poll() is None
    current = status(home)
    assert current["monitor"] == monitor
    assert current["phase"] == reference["phase"] == ("proxy" if engine else "offline")
    if engine:
        assert child(service.pid) == engine
        for key in ("session", "generation", "port"):
            assert current[key] == reference[key] and current[key]


def series(home, env, display, service, mode, monitor, report, stream=None):
    report["stage"] = f"idle_{'proxy' if stream else 'offline'}_{mode}_{monitor}"
    reference = control(env, "monitor", "on" if monitor else "off")
    engine = child(service.pid) if stream else None
    pids = {"flowd": service.pid}
    if stream:
        pids["sing_box"] = engine
        stream.sendall(b"before")
        assert proxy.exact(stream, 6) == b"before"
    with ExitStack() as stack:
        if mode != "none":
            proc, _, _ = stack.enter_context(client(display, env, mode))
            pids["flow"] = proc.pid
        check(home, service, reference, monitor, engine)
        # Allow initial subscriptions, layout and one refresh before sampling.
        time.sleep(0.1 if report["smoke"] else 1.1)
        rows = intervals(pids, report["windows"], report["window_s"])
        # client() verifies visibility before sending WM_DELETE_WINDOW.
    check(home, service, reference, monitor, engine)
    if stream:
        stream.sendall(b"after")
        assert proxy.exact(stream, 5) == b"after"
    report["cases"].append(dict(phase=reference["phase"], ui=mode, monitor=monitor,
                                samples=rows, service_verified=True, stream_verified=bool(stream)))


def run(home, display, report):
    env = dict(os.environ, HOME=str(home), XDG_RUNTIME_DIR=str(home),
               XDG_CONFIG_HOME=str(home / "config"), XDG_CACHE_HOME=str(home / "cache"),
               XDG_DATA_HOME=str(home / "data"), XDG_STATE_HOME=str(home / "state"),
               GDK_BACKEND="x11", GSK_RENDERER="cairo", GSETTINGS_BACKEND="memory",
               GTK_A11Y="none", LANGUAGE="en")
    launches = report["startup"]
    for i in range(report["repeats"]):
        report["stage"] = f"start_flowd_{i}"
        with daemon(home, env) as (_, row):
            launches["flowd"].append(row)
    with daemon(home, env) as (service, _):
        state = status(home)
        report["flow_version"] = state["version"]
        report["package_version"] = state.get("package_version")
        report["ipc"] = state["ipc"]
        for i in range(report["repeats"]):
            for mode in (("window", "panel") if i % 2 == 0 else ("panel", "window")):
                report["stage"] = f"start_{mode}_{i}"
                with client(display, env, mode) as (_, _, row):
                    launches[mode].append(row)
                check(home, service, state, state["monitor"])
        for mode in ("none", "window", "panel"):
            for monitor in (False, True):
                series(home, env, display, service, mode, monitor, report)
        report["stage"] = "proxy_start"
        with socketserver.ThreadingTCPServer((LOCAL, 0), Echo) as server:
            server.daemon_threads = True
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                control(env, "import", text=f"socks5://{LOCAL}:{server.server_address[1]}#Fixture")
                with socket.socket() as test:
                    test.bind((LOCAL, 0))
                    port = test.getsockname()[1]
                control(env, "connect", "proxy", port)
                deadline = time.monotonic() + 15
                while status(home)["phase"] != "proxy":
                    if time.monotonic() >= deadline:
                        raise TimeoutError("proxy startup")
                    time.sleep(0.03)
                for mode in ("none", "window"):
                    for monitor in (False, True):
                        with proxy.connect(port) as stream:
                            series(home, env, display, service, mode, monitor, report, stream)
                report["stage"] = "disconnect"
                control(env, "disconnect")
                deadline = time.monotonic() + 12
                while status(home)["phase"] != "offline":
                    if time.monotonic() >= deadline:
                        raise TimeoutError("disconnect")
                    time.sleep(0.03)
            finally:
                server.shutdown()
                worker.join(timeout=2)


def timeout(*_):
    raise TimeoutError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--repeats", type=int, choices=(15, 20, 25, 30), default=15)
    args = parser.parse_args()
    start = CLOCK()
    report = dict(ok=False, stage="isolation", arch=os.uname().machine, smoke=args.smoke,
                  repeats=2 if args.smoke else args.repeats, windows=1 if args.smoke else 5,
                  window_s=0.5 if args.smoke else 4, cpu_ticks_s=TICKS,
                  startup={"flowd": [], "window": [], "panel": []}, cases=[],
                  scope="private Xvfb, GTK Cairo, accessibility off, loopback only; no physical NIC",
                  startup_method="monotonic Popen to IPC offline status (1 ms retry) or observed MapNotify "
                                 "verified viewable by PID; not first paint. Shared fresh home; first launch included; "
                                 "GUI uses running daemon; window/panel order alternates. "
                                 "Startup CPU and memory sampled immediately after timing, launched process only",
                  idle_method="process user+system ticks, one-core %, end smaps_rollup KiB; RSS sum may double count; "
                              "excludes Xvfb, bus, fixture, CLI and sampler. Proxy: open TCP echo, no timed traffic",
                  scheduler_method="task deltas matched by TID and start tick; misses short-lived threads. "
                                   "sched_wakeups only from sched nr_wakeups; missing = null; "
                                   "kernel accounting may be disabled. Context switches and timeslices are distinct")
    try:
        isolated()
        report["sched_schedstats"] = schedstats_enabled()
        signal.signal(signal.SIGALRM, timeout)
        signal.alarm(640)
        report["stage"] = "display"
        with tempfile.TemporaryDirectory() as home:
            display = Display()
            try:
                run(Path(home), display, report)
            finally:
                display.close()
        report.update(ok=True, stage="done")
    except Exception as error:
        report["error"] = type(error).__name__
        trace = error.__traceback__
        while trace:
            if trace.tb_frame.f_code.co_filename == __file__:
                report["error_line"] = trace.tb_lineno
            trace = trace.tb_next
        if isinstance(error, subprocess.CalledProcessError):
            report["exit_code"] = error.returncode
    finally:
        signal.alarm(0)
    report["elapsed_s"] = (CLOCK() - start) / 1e9
    print(json.dumps(report, allow_nan=False, separators=(",", ":")))
    return int(not report["ok"])


if __name__ == "__main__":
    raise SystemExit(main())
