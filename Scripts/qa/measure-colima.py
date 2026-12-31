#!/usr/bin/env python3
"""Run one mac-linux-v1 case in an offline Colima container. No host mounts or network setup."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "Scripts/reports"))
import collection
import generate

DOCKER = ["docker", "--context", "colima"]
LIBS = ("ld-linux-x86-64.so.2", "libgcc_s.so.1", "libc.so.6", "libm.so.6", "libsqlite3.so.0")
SCRIPTS = ("measure", "proxy", "udp", "idle", "perf", "stream", "udp_perf")

# Only the explicitly selected files in the stream cross into the new
# container. The application and traffic generator run as a separate user.
SETUP = r"""
set -eu
test "$(id -u)" = 0
test -f /.dockerenv
test "$(ls /sys/class/net)" = lo
test ! -e /run/dbus/system_bus_socket
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
ulimit -c 0
python3 -IB -c 'import tarfile,sys;tarfile.open(fileobj=sys.stdin.buffer,mode="r|").extractall(filter="data")'
mkdir -p /usr/libexec/flow
install -m 755 flowd sing-box xray /usr/libexec/flow/
install -m 755 flowctl /usr/bin/
if [ -f flow ]; then install -m 755 flow /usr/bin/; fi
useradd -m -u 10001 flowtest
install -d -o 10001 -g 10001 -m 0700 /run/user/10001
if [ -d x86_64-linux-gnu ]; then
    mkdir -p /lib64 /usr/lib/x86_64-linux-gnu
    cp x86_64-linux-gnu/* /usr/lib/x86_64-linux-gnu/
    ln -s /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /lib64/
    ldconfig
    printf '#!/bin/sh\nexec /qa/qemu-x86_64 /qa/flowctl "$@"\n' > /usr/bin/flowctl
elif [ -x qemu-x86_64 ]; then
    if [ "$(readlink /proc/1/exe)" = /usr/bin/qemu-x86_64 ] && [ ! -e /usr/bin/qemu-x86_64 ]; then
        install -m 755 /proc/1/exe /usr/bin/qemu-x86_64
    fi
    install -m 755 qemu-x86_64 qemu-python
fi
if [ -x qemu-x86_64 ]; then
    for engine in sing-box xray flowd; do
        printf '#!/bin/sh\nexec /qa/qemu-x86_64 /qa/%s "$@"\n' "$engine" > /usr/libexec/flow/"$engine"
    done
fi
exec setpriv --reuid=10001 --regid=10001 --clear-groups env -i HOME=/home/flowtest \
    XDG_RUNTIME_DIR=/run/user/10001 PATH=/usr/bin:/bin LC_ALL=C.UTF-8 \
    timeout 1700 python3 -IB integration/measure.py "$@"
"""


def fetch(builder, folder, keys, bundle, digests, cpu):
    """Read regular files from a prepared, trusted build container, without host extraction."""
    data = subprocess.check_output([*DOCKER, "exec", "-w", folder, builder, "tar", "chf", "-", *keys], timeout=120)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        generate.require(sorted(archive.getnames()) == sorted(keys), "incomplete test inputs")
        for item in archive:
            generate.require(item.isfile(), "expected a regular file")
            value = archive.extractfile(item).read()
            name = keys[item.name]
            generate.require(value[:6] == b"\x7fELF\x02\x01" and
                             struct.unpack_from("<H", value, 18)[0] == (183 if cpu == "arm64" else 62),
                             "incorrect ELF architecture: " + name)
            digests[name] = hashlib.sha256(value).hexdigest()
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(value), 0o755
            bundle.addfile(entry, io.BytesIO(value))


def run(args):
    generate.require(args.name in collection.expected() and not args.name.startswith("mac-"), "unknown Linux test")
    generate.require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]+", args.builder)
                     and re.fullmatch(r"/[a-zA-Z0-9_/-]+", args.stage)
                     and re.fullmatch(r"[a-z0-9][a-z0-9._/:@-]+", args.image), "invalid fixture selector")
    cpu, job = args.name.split("-", 1)
    prior = job.startswith("old-")
    job = re.sub("-[123]$", "", job.removeprefix("old-"))
    desktop = job in ("idle", "gtk")
    host = cpu if desktop else "arm64"
    platform, image = subprocess.check_output(
        [*DOCKER, "image", "inspect", args.image, "--format", "{{.Os}}/{{.Architecture}} {{.Id}}"],
        text=True, timeout=15).split()
    generate.require(platform == "linux/" + host and re.fullmatch("sha256:[0-9a-f]{64}", image),
                     "incorrect offline image architecture")
    binaries = ["flowctl", "flowd", "sing-box", "xray"] + (["flow"] if desktop else [])
    version = "0.1.0-1" if prior else generate.versions()["linux"]
    target = "aarch64" if cpu == "arm64" else "x86_64"
    payload, hashes = io.BytesIO(), {}
    with tarfile.open(fileobj=payload, mode="w") as archive:
        fetch(args.builder, args.stage.rstrip("/") + "/" + cpu, {k: k for k in binaries}, archive, hashes, cpu)
        if job == "gtk":
            fetch(args.builder, "/flow", {"gtk-perf-" + cpu: "gtk-perf"}, archive, hashes, cpu)
        if job == "database":
            path = "/flow/target/" + ("x86_64-unknown-linux-gnu/" if cpu == "amd64" else "")
            fetch(args.builder, path + "release/examples", {"bench_history": "bench_history"}, archive, hashes, cpu)
        if cpu == "amd64":
            fetch(args.builder, "/artifacts", {"qemu-x86_64": "qemu-x86_64"}, archive, hashes, "arm64")
            generate.require(hashes["qemu-x86_64"] == collection.QEMU, "unexpected test translator")
            if not desktop:
                libs = ["x86_64-linux-gnu/" + k for k in LIBS]
                fetch(args.builder, "/usr/lib", {k: k for k in libs}, archive, hashes, cpu)
        for key in SCRIPTS:
            path = ROOT / "linux/integration" / (key + ".py")
            archive.add(path, arcname="integration/" + path.name, recursive=False)
    command = [*DOCKER, "run", "--rm", "--pull=never", "--platform", platform,
               "--network=none", "--security-opt", "no-new-privileges", "-i", "-w", "/qa",
               image, "sh", "-ec", SETUP, "flow-fixture", job, "qemu" if cpu == "amd64" else "native", target, version]
    proc = subprocess.run(command, input=payload.getvalue(), stdout=subprocess.PIPE, timeout=1780)
    if proc.returncode:
        if proc.stdout:
            print(generate.public(proc.stdout.decode("utf-8")), end="")
        raise SystemExit(proc.returncode)
    result = generate.checked_json(proc.stdout.decode("utf-8"))
    generate.require(result["sha256"] == {k: hashes[k] for k in binaries}, "staged binaries changed")
    if job in ("gtk", "database"):
        generate.require(result["test_sha256"] == hashes["gtk-perf" if job == "gtk" else "bench_history"],
                         "different benchmark binary")
    result["image_sha256"] = image[7:]
    result["test_runtime_sha256"] = {k: h for k, h in hashes.items()
                                     if k == "qemu-x86_64" or k.startswith("x86_64-linux-gnu/")}
    collection.scenario(args.name, result)
    print(generate.encode(result), end="")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("name")
    cli.add_argument("--builder", required=True, help="existing local build container")
    cli.add_argument("--stage", required=True, help="staging root in that container, above arm64 and amd64")
    cli.add_argument("--image", required=True, help="prepared local Ubuntu image for this scenario")
    if not __debug__ or not os.geteuid():
        cli.error("run as a normal user with assertions enabled")
    run(cli.parse_args())
