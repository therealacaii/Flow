#!/usr/bin/env python3
"""Build outside the checkout or measure on an already running isolated display."""
import argparse
import json
import math
import os
from pathlib import Path
import shlex
import subprocess
import sys

SOURCE = Path(__file__).resolve().with_name("window.cpp")
PACKAGES = {"gtk": ["gtk4", "libadwaita-1"], "qt": ["Qt6Widgets"]}


def build(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for kind, packages in PACKAGES.items():
        flags = subprocess.check_output(
            ["pkg-config", "--cflags", "--libs", *packages], text=True)
        defines = ["-DFLOW_GTK"] if kind == "gtk" else []
        subprocess.run(["g++", "-std=c++17", "-O2", "-fPIC", *defines, SOURCE,
                        "-o", directory / kind, *shlex.split(flags)],
                       stdout=sys.stderr, check=True)
    return {"built": list(PACKAGES), "directory": str(directory)}


def measure(args):
    env = os.environ.copy()
    for key in ("GDK_SCALE", "GDK_DPI_SCALE", "QT_SCALE_FACTOR", "QT_SCREEN_SCALE_FACTORS"):
        env.pop(key, None)
    if args.backend == "x11":
        env.update(GDK_BACKEND="x11", QT_QPA_PLATFORM="xcb",
                   GDK_SCALE=str(args.scale), QT_SCALE_FACTOR=str(args.scale))
    else:
        # Wayland scale comes from the compositor. Avoid applying it twice.
        env.update(GDK_BACKEND="wayland", QT_QPA_PLATFORM="wayland")
    runs = []
    for pair in range(args.pairs):
        order = ["gtk", "qt"] if pair % 2 == 0 else ["qt", "gtk"]
        for kind in order:
            data = subprocess.check_output([args.directory / kind], env=env, timeout=30)
            row = json.loads(data)
            samples = row["synthetic_selection_ms"]
            rank = math.ceil(.95 * len(samples)) - 1
            row["p95_ms"] = {key: sorted(s[key] for s in samples)[rank]
                             for key in ("callback", "graph_draw")}
            row.update(pair=pair + 1, toolkit=kind,
                       scale_matches=row["surface_scale"] == args.scale)
            runs.append(row)
    return {"backend": args.backend, "expected_scale": args.scale, "runs": runs}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("build")
    run = actions.add_parser("run")
    run.add_argument("backend", choices=["x11", "wayland"])
    run.add_argument("--scale", type=int, choices=[1, 2], default=1)
    run.add_argument("--pairs", type=int, choices=[5, 6, 7, 30], default=30)
    args = parser.parse_args()
    args.directory = args.directory.resolve()
    if args.directory.is_relative_to(SOURCE.parents[3]):
        parser.error("choose a binary directory outside the checkout")
    print(json.dumps(build(args.directory) if args.action == "build" else measure(args)))


if __name__ == "__main__":
    main()
