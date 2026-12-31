#!/usr/bin/env python3
"""Report test-image package versions without reading user settings or host identifiers."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess


DEB = {
    "libc6", "libgcc-s1", "libsystemd0", "systemd", "systemd-resolved", "dbus", "dbus-daemon",
    "polkitd", "libgtk-4-1", "libadwaita-1-0", "libglib2.0-0t64", "libsecret-tools", "curl",
    "gnome-keyring", "nftables", "iproute2", "openssl", "libsqlite3-0", "at-spi2-core", "xvfb",
    "weston", "python3", "dpkg", "util-linux", "libcairo2", "libpango-1.0-0", "flow",
}
RPM = {
    "glibc", "libgcc", "systemd-libs", "systemd", "systemd-resolved", "dbus", "dbus-daemon",
    "polkit", "gtk4", "libadwaita", "glib2", "libsecret", "curl", "curl-minimal", "nftables",
    "iproute", "openssl", "sqlite-libs", "at-spi2-core", "xorg-x11-server-Xvfb", "weston",
    "python3", "rpm", "util-linux", "cairo", "pango", "flow",
}


def describe():
    if (not __debug__ or os.geteuid() != 10001 or not Path("/.dockerenv").is_file()
            or os.listdir("/sys/class/net") != ["lo"] or Path("/run/dbus/system_bus_socket").exists()):
        raise SystemExit("use a private offline container without a host bus")
    system = platform.freedesktop_os_release()
    if system["ID"] in ("ubuntu", "debian"):
        command = ["dpkg-query", "-W", "-f=${Package}\\t${Architecture}\\t${Version}\\t${db:Status-Status}\\n"]
        allowed, libc = DEB, "libc6"
    elif system["ID"] == "fedora":
        command = ["rpm", "-qa", "--qf", "%{NAME}\\t%{ARCH}\\t%{VERSION}-%{RELEASE}\\tinstalled\\n"]
        allowed, libc = RPM, "glibc"
    else:
        raise SystemExit("unknown fixture OS")
    records = []
    for line in subprocess.check_output(command, text=True, timeout=30).splitlines():
        name, arch, version, status = line.split("\t")
        if status == "installed" and name in allowed:
            records.append(dict(name=name, arch=arch, version=version))
    assert any(v["name"] == libc for v in records)
    return dict(schema=1, inspected_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                os=system["ID"], release=system["VERSION_ID"], reported_process_arch=platform.machine(),
                kernel_release=os.uname().release, packages=sorted(records, key=lambda x: (x["name"], x["arch"])),
                script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())


if __name__ == "__main__":
    print(json.dumps(describe(), allow_nan=False, separators=(",", ":")))
