#!/usr/bin/env python3
"""Use the AT-SPI bus and XTEST on a private Xvfb only. No desktop capture."""
import ctypes
import os
from pathlib import Path
import subprocess
import tempfile
import time

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, GLib

import proxy


def wait(check, description, timeout=14):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ctx = GLib.MainContext.default()
        for _ in range(10):
            if not ctx.iteration(False):
                break
        try:
            result = check()
            if result:
                return result
        except GLib.Error:
            pass
        time.sleep(0.06)
    raise AssertionError(description)


def children(node):
    # AT-SPI can lose a child between reading the count and looking it up.
    for index in range(node.get_child_count()):
        child = node.get_child_at_index(index)
        if child is not None:
            yield child


def descendants(node):
    pending = [node]
    for _ in range(2048):
        if not pending:
            return
        current = pending.pop()
        yield current
        pending.extend(children(current))
    raise AssertionError("excessive number of widgets")


def find(process, name, roles):
    assert process.poll() is None, "client exited"
    root = Atspi.get_desktop(0)
    if root is None:
        return None
    for app in children(root):
        if app.get_process_id() != process.pid:
            continue
        for item in descendants(app):
            if item.get_role() in roles and item.get_name() == name:
                return item
    return None


def focused(item):
    # A cached pre-switch FOCUSED bit cannot prove a return from the panel.
    if item is None:
        return False
    item.clear_cache()
    return item.get_state_set().contains(Atspi.StateType.FOCUSED)


def private_processes():
    for path in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if path.stat().st_uid != os.geteuid():
                continue
            args = path.read_bytes().split(b"\0")
        except OSError:
            continue
        if os.path.basename(args[0]).startswith(b"qemu-"):
            args = args[3:] if args[1:2] == [b"-0"] else args[1:]
            if len(args) > 1 and os.path.basename(args[1]) == os.path.basename(args[0]):
                args = args[1:]
        if args:
            yield os.path.basename(args[0]), args[1:]


def main(folder):
    # Xvfb is a disposable local process; never inject events on an existing
    # display or a real user's bus.
    assert __debug__ and Path("/.dockerenv").is_file() and os.geteuid() == 10001
    assert os.listdir("/sys/class/net") == ["lo"]
    display = os.environ["DISPLAY"]
    assert display.startswith(":") and display[1:].isdigit()
    bus = os.environ["DBUS_SESSION_BUS_ADDRESS"]
    assert bus.startswith("unix:") and ";" not in bus
    processes = list(private_processes())
    assert any(name == b"Xvfb" and args[:1] == [display.encode()] for name, args in processes)
    assert any(name == b"dbus-run-session" for name, _ in processes)
    os.environ.update(HOME=str(folder), XDG_RUNTIME_DIR=str(folder),
                      XDG_STATE_HOME=str(folder / "state"), GTK_A11Y="atspi",
                      GDK_BACKEND="x11", GSK_RENDERER="cairo", GSETTINGS_BACKEND="memory")
    x = ctypes.CDLL("libX11.so.6")
    xtest = ctypes.CDLL("libXtst.so.6")
    pointer = ctypes.c_void_p
    x.XOpenDisplay.argtypes, x.XOpenDisplay.restype = [ctypes.c_char_p], pointer
    x.XKeysymToKeycode.argtypes = [pointer, ctypes.c_ulong]
    x.XKeysymToKeycode.restype = ctypes.c_ubyte
    x.XFlush.argtypes = x.XCloseDisplay.argtypes = [pointer]
    win = ctypes.c_ulong
    x.XDefaultRootWindow.argtypes, x.XDefaultRootWindow.restype = [pointer], win
    x.XQueryTree.argtypes = [pointer, win, ctypes.POINTER(win), ctypes.POINTER(win),
                            ctypes.POINTER(ctypes.POINTER(win)), ctypes.POINTER(ctypes.c_uint)]
    x.XFetchName.argtypes = [pointer, win, ctypes.POINTER(ctypes.c_char_p)]
    x.XFree.argtypes = [pointer]
    x.XSetInputFocus.argtypes = [pointer, win, ctypes.c_int, win]
    xtest.XTestFakeKeyEvent.argtypes = [pointer, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
    dpy = x.XOpenDisplay(None)
    assert dpy and Atspi.init() == 0

    def activate():
        # A bare Xvfb has no window manager to assign keyboard focus. Only
        # select this test's named window on its private display.
        root, parent, children, count = win(), win(), ctypes.POINTER(win)(), ctypes.c_uint()
        if not x.XQueryTree(dpy, x.XDefaultRootWindow(dpy), ctypes.byref(root), ctypes.byref(parent),
                            ctypes.byref(children), ctypes.byref(count)):
            return False
        try:
            for i in range(count.value):
                title = ctypes.c_char_p()
                if x.XFetchName(dpy, children[i], ctypes.byref(title)):
                    match = title.value == b"Flow"
                    x.XFree(title)
                    if match:
                        x.XSetInputFocus(dpy, children[i], 1, 0)
                        x.XFlush(dpy)
                        return True
        finally:
            if children:
                x.XFree(children)
        return False

    def key(symbol, ctrl=False):
        keys = [0xffe3, symbol] if ctrl else [symbol]
        for press, sequence in [(True, keys), (False, reversed(keys))]:
            for value in sequence:
                code = x.XKeysymToKeycode(dpy, value)
                assert code and xtest.XTestFakeKeyEvent(dpy, code, press, 0)
        x.XFlush(dpy)

    ru = os.environ.get("LANGUAGE") == "ru"
    button = (Atspi.Role.PUSH_BUTTON,)
    edit = (Atspi.Role.TEXT, Atspi.Role.ENTRY)
    daemon = proxy.startup(folder)
    try:
        assert proxy.until("offline")["phase"] == "offline"
        for panel in [False, True]:
            proc = subprocess.Popen(["/usr/bin/flow", *(["--panel"] if panel else [])],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
            try:
                def locate(name, roles):
                    return wait(lambda: find(proc, name, roles), "missing accessible control: " + name)

                if not panel:
                    locate("Быстрая панель" if ru else "Quick panel", button)
                    wait(activate, "missing Flow window on the test display")
                    locate("Скорость сети" if ru else "Network speed", (Atspi.Role.LABEL,))
                    key(ord("4"), ctrl=True)
                    locate("Интерфейс (пусто — все)" if ru else "Interface (empty for all)", edit)
                    locate("Показать историю" if ru else "Load history", button)
                    key(ord("8"), ctrl=True)
                    locate("Открыть окно" if ru else "Open workspace", button)
                    key(0xff1b)
                    locate("Показать историю" if ru else "Load history", button)
                    key(ord("1"), ctrl=True)
                    locate("Скорость сети" if ru else "Network speed", (Atspi.Role.LABEL,))
                    key(ord("5"), ctrl=True)
                    rate = locate("Приём, байт/с" if ru else "Download, bytes/s", edit)
                    upload_name = "Отдача, байт/с" if ru else "Upload, bytes/s"
                    upload = locate(upload_name, edit)
                    for _ in range(24):
                        if focused(rate):
                            break
                        key(0xff09)
                        time.sleep(0.08)
                        GLib.MainContext.default().iteration(False)
                    assert focused(rate), "Tab did not enter download"
                    key(0xff09)
                    wait(lambda: focused(upload), "Tab did not enter upload")
                    key(ord("8"), ctrl=True)
                locate("Открыть окно" if ru else "Open workspace", button)
                if panel:
                    wait(activate, "missing panel on the test display")
                else:
                    mode = "Режим и сервер" if ru else "Mode and server"
                    wait(lambda: focused(find(proc, mode, button)) and not focused(upload),
                         "Ctrl+8 did not move focus from the upload field to the panel")
                key(0xff1b)
                if not panel:
                    wait(lambda: focused(find(proc, upload_name, edit)),
                         "Escape did not restore the previous field")
                    key(ord("w"), ctrl=True)
                assert proc.wait(timeout=12) == 0
                assert proxy.control("status")["phase"] == "offline"
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=6)
    finally:
        proxy.shutdown(daemon)
        Atspi.exit()
        x.XCloseDisplay(dpy)
    print("PASS: AT-SPI names, X11 keyboard navigation, upload to panel and back, panel close")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as home:
        main(Path(home))
