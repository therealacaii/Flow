#!/usr/bin/env python3
"""Verify distribution inventories without launching target executables."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess


ROOT = Path(__file__).resolve().parents[2]
ENGINE_LICENSE = {"sing-box": "GPL-3.0-or-later", "xray": "MPL-2.0"}
PRIVATE = re.compile(rb"/(?:(?<![A-Za-z]:/)(?:Users|home)/[^/\0\r\n]+/|(?:private/)?var/folders/)", re.I)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    require(path.is_file() and not path.is_symlink(), "invalid inventory input: " + path.name)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_bytes(data):
    checkout = len(ROOT.parts) > 2 and bytes(ROOT) + b"/" in data
    require(not PRIVATE.search(data) and not checkout, "private build path")
    if any(s in data for s in (b"/\0U\0s\0", b"/\0u\0s\0", b"/\0h\0o\0", b"/\0v\0a\0", b"/\0p\0r\0")):
        require(not PRIVATE.search(data.replace(b"\0", b"")), "wide private build path")


def check_stream(stream):
    # Keep path prefixes across read boundaries. Do not unpack or execute files.
    size = 0
    tail = b""
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        size += len(block)
        check_bytes(tail + block)
        tail = block[-4096:]
    return size


def check_paths(root):
    require(root.is_dir() and not root.is_symlink(), "invalid product root")
    checked = 0
    for path in root.rglob("*"):
        require(not path.is_symlink(), "unexpected link in staged product")
        require(path.is_file() or path.is_dir(), "unexpected special file in staged product")
        if not path.is_file():
            continue
        with path.open("rb") as stream:
            try:
                check_stream(stream)
            except ValueError as exc:
                # Identify the packaged member without logging the matched bytes.
                raise ValueError(f"{exc}: {path.relative_to(root)}") from None
        checked += 1
    return checked


def image_root(root):
    """Only the signed app and the installation link belong on the volume."""
    require(root.is_dir() and not root.is_symlink(), "invalid image root")
    require({p.name for p in root.iterdir()} == {"Flow.app", "Applications"}, "unexpected image root entry")
    app = root / "Flow.app"
    link = root / "Applications"
    require(app.is_dir() and not app.is_symlink() and link.is_symlink()
            and os.readlink(link) == "/Applications", "unexpected image layout")
    return app


def package_paths(root):
    require(root.is_dir() and not root.is_symlink(), "invalid package root")
    rows = {}
    for pkg in sorted(root.iterdir()):
        if pkg.suffix not in (".deb", ".rpm"):
            continue
        require(pkg.is_file() and not pkg.is_symlink() and re.fullmatch(r"flow[-_.a-z0-9]+", pkg.name),
                "unexpected package path")
        before = sha(pkg)
        # RPM fields such as Summary, Description and BuildHost are outside
        # the cpio payload. Inspect the complete container, including headers.
        with pkg.open("rb") as stream:
            container = check_stream(stream)
        commands = ([["dpkg-deb", "--ctrl-tarfile"], ["dpkg-deb", "--fsys-tarfile"]]
                    if pkg.suffix == ".deb" else [["rpm", "-qp", "--scripts"], ["rpm2cpio"]])
        sizes = []
        for cmd in commands:
            with subprocess.Popen([*cmd, pkg.resolve()], stdout=subprocess.PIPE) as proc:
                try:
                    sizes.append(check_stream(proc.stdout))
                finally:
                    proc.stdout.close()
                require(proc.wait() == 0, "could not read package payload")
        require(sizes[1] > 0 and pkg.stat().st_size == container and sha(pkg) == before,
                "empty or changed package")
        rows[pkg.name] = {"sha256": before, "package_B": container, "control_B": sizes[0], "payload_stream_B": sizes[1]}
    require(len(rows) in (8, 16) and sum(k.endswith(".deb") for k in rows) * 2 == len(rows),
            "incomplete DEB and RPM set")
    return rows


def application(name, version, path, license_id=None):
    return {"type": "application", "name": name, "version": version,
            "hashes": [{"alg": "SHA-256", "content": sha(path)}],
            "licenses": [{"license": {"id": license_id or ENGINE_LICENSE.get(name, "MIT")}}]}


def source(name, version, digest, scope, license_id):
    return {"type": "library", "name": name, "version": version,
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "licenses": [{"license": {"name": license_id}}],
            "properties": [{"name": "flow:hash:scope", "value": scope}]}


def inventory(path):
    require(not path.is_symlink(), "linked inventory")
    data = json.loads(path.read_text())
    require(data["bomFormat"] == "CycloneDX" and data["specVersion"] == "1.5", "wrong SBOM format")
    require(data["components"], "empty SBOM")
    return data


def validate(bom):
    for item in bom["components"]:
        require(item.get("name") and item.get("version") and item.get("licenses"), "incomplete component")
        for digest in item.get("hashes", []):
            require(digest["alg"] == "SHA-256" and re.fullmatch("[0-9a-f]{64}", digest["content"]), "invalid hash")
        if item.get("purl", "").startswith(("pkg:cargo/", "pkg:golang/")) or item["type"] == "application":
            require(len(item.get("hashes", [])) == 1, "missing SHA-256: " + item["name"])
    return bom


def linux(stage):
    checked = check_paths(stage)
    for name in ("flow", "flow-headless", "flow-ui", "flow-xray"):
        bom = validate(inventory(stage / "notices" / name / "sbom.cdx.json"))
        for app in (c for c in bom["components"] if c["type"] == "application"):
            require(app["name"] in ("flow", "flowctl", "flowd", "flow-netd", "xray", "sing-box"), "unknown binary")
            require(app["hashes"][0]["content"] == sha(stage / app["name"]), "stale SBOM")
    result = inventory(stage / "notices/flow/sbom.cdx.json")
    require({c["name"] for c in result["components"] if c["type"] == "application"} ==
            {"flow", "flowctl", "flowd", "flow-netd", "sing-box", "xray"}, "incomplete release")
    print("Verified four package inventories and scanned", checked, "files for local paths")
    return result


def mac(app):
    checked = check_paths(app)
    contents = app / "Contents"
    assets = contents / "Resources"
    engines = assets / "VPNEngine"
    backend = assets / "Backend"
    info = plistlib.loads((contents / "Info.plist").read_bytes())
    version = info["CFBundleShortVersionString"]
    build = info["CFBundleVersion"]
    exe = contents / "MacOS/FlowMeter"
    arch = subprocess.check_output(["lipo", "-archs", exe], text=True).strip()
    require(arch in ("arm64", "x86_64"), "unexpected Mac architecture")
    records = [application("FlowMeter", version, exe)]
    for name in ("FlowVPNHost", "FlowVPNService", "sing-box", "xray"):
        binary = contents / "Helpers" / name
        ver = version
        if name in ENGINE_LICENSE:
            path = engines / ("Source.txt" if name == "sing-box" else "Xray/Source.txt")
            ver = path.read_text().splitlines()[0].split()[-1]
        records.append(application(name, ver, binary))
    for file in (assets / "FlowPolicy.cdx.json", backend / "native/adapter.cdx.json",
                 engines / "sing-box-Go.cdx.json", engines / "xray-Go.cdx.json"):
        records.extend(inventory(file)["components"])
    site = backend / "runtime/lib/python3.12/site-packages"
    adapter = site / "mitmproxy_rs/mitmproxy_rs.abi3.so"
    # A distribution identity may have re-signed this file. Report the final bytes.
    for item in records:
        if item["name"] == "flow-local-redirector":
            item["hashes"] = [{"alg": "SHA-256", "content": sha(adapter)}]
    script = (ROOT / "Backend/prepare-runtime.sh").read_text()
    cpu = "aarch64" if arch == "arm64" else arch
    cp_hash, = re.findall(rf"arch={cpu}; digest=([0-9a-f]{{64}})", script)
    release, = re.findall(r"^release=(\d+)$", script, re.M)
    cp_version, = re.findall(r'asset="cpython-([\d.]+)\+', script)
    records.extend([
        application("CPython", cp_version, backend / "runtime/bin/python3", "Python-2.0"),
        source("python-build-standalone", f"{cp_version}+{release}", cp_hash, "prebuilt CPython archive", "PSF"),
        application("Mitmproxy Redirector archive", "2.0", site / "mitmproxy_macos/Mitmproxy Redirector.app.tar"),
    ])
    wheel = (ROOT / "Backend/requirements.lock").read_text().strip()
    version_wheel, digest = re.fullmatch(r"mitmproxy-macos==([\d.]+) --hash=sha256:([\da-f]{64})", wheel).groups()
    records.append(source("mitmproxy-macos", version_wheel, digest, "wheel", "MIT"))
    pin, = json.loads((ROOT / "Package.resolved").read_text())["pins"]
    hashes = {}
    for group in ("Sources", "Sources/CYaml"):
        path = ROOT / ".build/checkouts/Yams"
        h = hashlib.sha256()
        for name in sorted(subprocess.check_output(["git", "-C", path, "ls-files", "-z", group]).rstrip(b"\0").split(b"\0")):
            h.update(name + b"\0" + bytes.fromhex(sha(path / name.decode())))
        hashes[group] = h.hexdigest()
    records.append(source("Yams", pin["state"]["version"], hashes["Sources"], "SwiftPM Sources tree", "MIT"))
    records.append(source("CYaml", pin["state"]["revision"], hashes["Sources/CYaml"], "Yams CYaml source tree", "MIT"))
    unique = {}
    for entry in records:
        key = (entry["type"], entry["name"], entry["version"])
        require(unique.setdefault(key, entry) == entry, "conflicting records for " + entry["name"])
    print("Verified macOS", arch, "build", build, "and scanned", checked, "files for local paths")
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": f"Flow macOS {arch}",
                                       "version": f"{version}+{build}"}},
            "components": list(unique.values())}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("linux", "mac", "image", "packages"))
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path, nargs="?")
    args = parser.parse_args()
    if args.platform == "image":
        require(not args.output, "unexpected file argument")
        count = check_paths(image_root(args.root))
        require(count > 0, "empty application")
        print("Checked disk image root and installation link")
        print("Checked", count, "files for private paths")
        raise SystemExit(0)
    if args.platform == "packages":
        require(not args.output, "unexpected file argument")
        print(json.dumps(package_paths(args.root), sort_keys=True))
        raise SystemExit(0)
    require(args.output, "provide the inventory output path")
    result = validate((mac if args.platform == "mac" else linux)(args.root))
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(len(result["components"]), "inventory entries")
