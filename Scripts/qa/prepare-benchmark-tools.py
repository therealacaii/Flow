#!/usr/bin/env python3
"""Verify builder sources and record the actual Cargo outputs for mac-linux-v1."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "Scripts/reports"))
import collection
import generate
import record


def build(container, result):
    generate.require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]+", container)
                     and not os.path.lexists(result), "select a trusted builder and a fresh output file")
    docker = ["docker", "--context", "colima"]
    image = subprocess.check_output([*docker, "inspect", "--type", "container", "--format", "{{.Image}}",
                                     container], text=True, timeout=15).strip()
    generate.require(re.fullmatch("sha256:[0-9a-f]{64}", image), "unknown builder image")
    snapshot = record.snapshot()
    sources = collection.tool_sources(snapshot)

    def run(*cmd, settings=None):
        opts = [arg for key, value in (settings or {}).items() for arg in ("-e", key + "=" + value)]
        return subprocess.check_output([*docker, "exec", *opts, "-w", "/flow", container, *cmd],
                                       text=True, timeout=900)

    def check_sources():
        actual = run("sha256sum", "--", *sorted(sources)).splitlines()
        generate.require({line.split(maxsplit=1)[1]: line.split()[0] for line in actual} == sources,
                         "the prepared builder sources differ from the checkout")

    def program(command, name, env):
        records = [json.loads(v) for v in run(*command, "--message-format=json", settings=env).splitlines()]
        matching = [r for r in records if r.get("executable") and r["target"]["name"] == name]
        generate.require(len(matching) == 1 and not matching[0]["profile"]["debug_assertions"],
                         "expected one optimized benchmark executable")
        artifact = matching[0]
        executable = artifact["executable"]
        generate.require(executable.startswith("/flow/target/") and "/release/" in executable,
                         "unexpected Cargo target directory")
        digest = run("sha256sum", "--", executable).split()[0]
        return dict(sha256=digest, cached=artifact["fresh"], target=name), executable

    check_sources()
    info = dict(schema=1, builder_image_sha256=image[7:], sources=sources,
                fixture_sha256=collection.digest(snapshot),
                started=dt.datetime.now(dt.timezone.utc).isoformat(),
                rust=run("rustc", "--version").strip(), cargo=run("cargo", "--version").strip(),
                programs={})
    for cpu in ("arm64", "amd64"):
        opts = dict(CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0", CARGO_PROFILE_TEST_DEBUG="0",
                    CARGO_PROFILE_DEV_DEBUG="0")
        flags = ["--locked", "--offline", "--release", "-j2"]
        if cpu == "amd64":
            flags.extend(["--target", "x86_64-unknown-linux-gnu"])
            opts.update(CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="x86_64-linux-gnu-gcc",
                        PKG_CONFIG_ALLOW_CROSS="1", CC_x86_64_unknown_linux_gnu="x86_64-linux-gnu-gcc",
                        PKG_CONFIG_LIBDIR_x86_64_unknown_linux_gnu="/usr/lib/x86_64-linux-gnu/pkgconfig:"
                        "/usr/share/pkgconfig:/usr/lib/aarch64-linux-gnu/pkgconfig")
        gtk, binary = program(["cargo", "test", *flags, "-p", "flow-ui", "--no-run"], "flow", opts)
        # Refuse stale or unrelated hand-prepared executables, even if they
        # happen to have the right target ISA. Never overwrite an earlier one.
        path = "/flow/gtk-perf-" + cpu
        run("sh", "-ec", 'test ! -L "$2"; if [ ! -e "$2" ]; then ln "$1" "$2"; fi; cmp "$1" "$2"',
            "verify-gtk", binary, path)
        db, history = program(["cargo", "build", *flags, "-p", "flow-history", "--example", "bench_history"],
                              "bench_history", opts)
        target = "x86_64-unknown-linux-gnu/" if cpu == "amd64" else ""
        generate.require(history == f"/flow/target/{target}release/examples/bench_history",
                         "unexpected SQLite benchmark output")
        info["programs"][cpu] = {"gtk": gtk, "database": db}
        print(cpu, "GTK", gtk["sha256"], "SQLite", db["sha256"])
    check_sources()
    generate.require(record.snapshot() == snapshot, "sources changed during benchmark build")
    info["finished"] = dt.datetime.now(dt.timezone.utc).isoformat()
    generate.write(result, generate.public(generate.encode(info)))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("builder")
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    build(args.builder, args.output)
