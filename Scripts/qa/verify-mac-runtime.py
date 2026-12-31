#!/usr/bin/env python3
"""Verify deployment targets and the sealed Redirector without installing it."""
import importlib.util
from pathlib import Path
import platform
import plistlib
import re
import subprocess
import sys
import tarfile
import tempfile


def version(text):
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", text):
        raise ValueError(f"Unknown deployment target: {text}")
    parts = tuple(map(int, text.split(".")))
    return parts + (0,) * (3 - len(parts))


def check(binary, architecture, minimum):
    if not binary.is_file() or binary.is_symlink():
        raise ValueError("Missing or linked executable: " + binary.name)
    subprocess.run(["lipo", "-verify_arch", architecture, binary], check=True)
    info = subprocess.check_output(["vtool", "-arch", architecture, "-show-build", binary], text=True)
    field = "version" if "LC_VERSION_MIN_MACOSX" in info else "minos"
    targets = re.findall(rf"(?m)^\s*{field}\s+([0-9.]+)\s*$", info)
    if len(targets) != 1 or version(targets[0]) > minimum:
        raise ValueError(f"{binary.name}: incompatible macOS target {targets}")


def main(app, arch):
    if not __debug__ or arch not in {"arm64", "x86_64"} or platform.machine() != arch:
        raise SystemExit("Run with the target application's Python, without -O.")
    app = app.resolve(strict=True)
    contents = app / "Contents"
    backend = contents / "Resources/Backend"
    python = backend / "runtime/bin/python3"
    if Path(sys.executable).resolve() != python:
        raise SystemExit("Use the Python inside the verified image.")
    minimum = version(plistlib.loads((contents / "Info.plist").read_bytes())["LSMinimumSystemVersion"])
    binaries = [contents / "Helpers/xray", python]
    for glob in ("*.so", "*.dylib"):
        binaries.extend((backend / "runtime/lib").rglob(glob))
    for binary in binaries:
        check(binary, arch, minimum)
    import mitmproxy_macos
    import mitmproxy_rs
    from mitmproxy_rs.local import LocalRedirector, start_local_redirector
    if not callable(start_local_redirector) or not LocalRedirector.describe_spec("/Synthetic.app/"):
        raise ValueError("Missing local redirector interface")
    if any(hasattr(mitmproxy_rs, name) for name in ("certs", "dns", "wireguard", "contentviews")):
        raise ValueError("Unexpected upstream Python extension")
    spec = importlib.util.spec_from_file_location("service", backend / "service.py")
    service = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(service)
    archive = Path(mitmproxy_macos.__file__).parent / "Mitmproxy Redirector.app.tar"
    if service.digest(archive) != service.ARCHIVE_HASH:
        raise ValueError("Redirector archive mismatch")
    with tempfile.TemporaryDirectory(prefix="flow-runtime-qa-") as work:
        with tarfile.open(archive) as tar:
            tar.extractall(work, filter="data")
        host = Path(work) / service.HOST.name
        service.validate_host(host)
        extension = service.IDENT + ".network-extension"
        check(host / "Contents/MacOS/Mitmproxy Redirector", arch, minimum)
        check(host / "Contents/Library/SystemExtensions" / (extension + ".systemextension")
              / "Contents/MacOS" / extension, arch, minimum)
    print(f"PASS: {arch}, {len(binaries)} runtime files, Redirector signature and deployment targets")


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2])
