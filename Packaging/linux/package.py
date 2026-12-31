"""Offline packaging. Never load a target executable on the build host."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from notices import ENGINES, PACKAGES, PACKAGE_VERSION, RELEASE, VERSION

HERE = Path("Packaging/linux")
NET = Path("linux/flow-netd")
DOC = Path("usr/share/doc")
LIB = Path("usr/libexec/flow")
ARCHES = {
    "amd64": ("x86_64", "Advanced Micro Devices X86-64", "/lib64/ld-linux-x86-64.so.2"),
    "arm64": ("aarch64", "AArch64", "/lib/ld-linux-aarch64.so.1"),
}
PROGRAMS = PACKAGES["flow"]
DESKTOP = HERE / "io.flowvpn.Flow.desktop"
SCRIPTS = (
    ("preinst", "pre", "PREIN", "guard.sh"),
    ("prerm", "preun", "PREUN", "guard.sh"),
    ("postinst", "posttrans", "POSTTRANS", "finish.sh"),
    ("postrm", "postun", "POSTUN", "finish.sh"),
)
INFO = {
    "flow": ("Flow VPN client", "Desktop client, CLI, services, sing-box and Xray.",
             "MIT AND GPL-3.0-or-later AND MPL-2.0"),
    "flow-headless": ("Flow VPN services", "CLI, user daemon, system tunnel service and sing-box.",
                      "MIT AND GPL-3.0-or-later"),
    "flow-ui": ("Flow desktop client", "GTK interface for the Flow user daemon.", "MIT"),
    "flow-xray": ("Xray for Flow", "Optional Xray engine for Flow.", "MPL-2.0"),
}
DEPS = {
    "control": {
        "common": "libc6 (>= 2.36), libgcc-s1",
        "core": "libsystemd0, systemd, libpam-systemd, dbus-user-session, "
                "curl, iproute2, nftables, polkitd, ca-certificates, util-linux",
        "ui": "libgtk-4-1 (>= 4.8), libadwaita-1-0 (>= 1.2), libglib2.0-0t64, "
              "libpango-1.0-0, libcairo2, libgdk-pixbuf-2.0-0",
        "secret": "libsecret-tools",
        "base": f"flow-headless (= {PACKAGE_VERSION})",
    },
    "flow.spec": {
        "common": "glibc >= 2.36, libgcc",
        "core": "systemd-libs, systemd, systemd-pam, dbus, polkit, "
                "ca-certificates, /usr/bin/curl, /usr/bin/setsid, iproute, nftables",
        "ui": "gtk4 >= 4.8, libadwaita >= 1.2, glib2, pango, cairo, gdk-pixbuf2",
        "secret": "/usr/bin/secret-tool",
        "base": f"flow-headless = {PACKAGE_VERSION}",
    },
}


def check(ok, message):
    if not ok:
        raise SystemExit(message)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def digest(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def sha(path):
    with path.open("rb") as stream:
        return digest(stream)


def validate_elf(path, machine, loader):
    text = output("readelf", "-W", "-h", "-l", "-d", "-V", path)
    for field, value in (("Class", "ELF64"), ("Data", "2's complement, little endian"),
                         ("Machine", machine), ("Type", "(?:EXEC|DYN)")):
        check(re.search(rf"^\s*{field}:\s+{value}(?:\s|$)", text, re.M),
              f"{path}: invalid ELF {field}")
    check(re.search(r"^\s*LOAD\s", text, re.M) and
          re.search(r"Entry point address:\s+0x0*[1-9a-f]", text),
          f"{path}: not an executable")
    interpreters = re.findall(r"Requesting program interpreter: ([^]]+)", text)
    check(interpreters == [loader] or
          (not interpreters and "(NEEDED)" not in text and " INTERP " not in text),
          f"{path}: unsupported dynamic loader")
    for version in re.findall(r"Name: GLIBC_(\S+)", text):
        if version == "ABI_DT_RELR":  # introduced in glibc 2.36
            continue
        check(re.fullmatch(r"\d+(?:\.\d+)+", version) and
              tuple(map(int, version.split("."))) <= (2, 36, 0),
              f"{path}: unsupported GLIBC_{version}")


def install(source, dest, mode=0o644):
    check(not source.is_symlink() and source.is_file() and source.stat().st_size,
          f"missing, empty or unsafe input: {source}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, dest)
    dest.chmod(mode)


def validate_inputs(src):
    check({p.name for p in src.iterdir()} == {*PROGRAMS, "notices", "engines.sha256"},
          "unexpected or missing files in INPUT")
    manifest = src / "engines.sha256"
    check(manifest.is_file() and not manifest.is_symlink(), "invalid engine manifest")
    hashes = {}
    for line in manifest.read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](sing-box|xray)", line)
        check(match and match[2] not in hashes, "invalid engine manifest")
        hashes[match[2]] = match[1]
    check(hashes.keys() == ENGINES.keys(), "incomplete engine manifest")
    notices = src / "notices"
    check(notices.is_dir() and not notices.is_symlink(), "invalid notices")
    for item in notices.rglob("*"):
        check(not item.is_symlink() and re.fullmatch(r"[\w.+@-]+", item.name, re.ASCII),
              f"unsafe notice: {item}")
    subprocess.run(["desktop-file-validate", DESKTOP], check=True)
    return hashes


def documentation(src, root, package, binaries):
    dest = root / DOC / package / "notices"
    generated = src / package
    install(generated / "sbom.cdx.json", dest / "sbom.cdx.json")
    bom = json.loads((dest / "sbom.cdx.json").read_text())
    apps = [c for c in bom["components"] if c["type"] == "application"]
    check(len(apps) == len(binaries) and
          {c["name"]: c["hashes"] for c in apps} == binaries, "SBOM binary mismatch")
    if package != "flow-xray":
        install(Path("LICENSE"), dest.parent / "copyright")
        install(generated / "Rust-LICENSES.txt", dest / "Rust-LICENSES.txt")
    if "sing-box" in binaries:
        for name in ("sing-box-LICENSE", "GPL-3.0.txt"):
            install(src / name, dest / name)
        for name in ("build.sh", "sing-box-inherited-tun.patch", "flow_linux.go",
                     "sing-box-managed-tun.patch", "gate_linux.go", "gate_linux_test.go"):
            check(sha(src / name) == sha(Path("linux/engines") / name), "prebuilt engine source mismatch")
            install(Path("linux/engines") / name, dest / name)
    if "xray" in binaries:
        install(src / "Xray-LICENSE", dest / "Xray-LICENSE")
    if binaries.keys() & ENGINES.keys():
        install(generated / "modules.txt", dest / "modules.txt")
        for engine in binaries.keys() & ENGINES.keys():
            license_text = f"{engine}-Go-LICENSES.txt"
            install(src / license_text, dest / license_text)
            for entry in ("go.mod", "go.sum"):
                name = f"{engine}.{entry}"
                check(sha(src / name) == sha(Path("linux/engines/pins") / engine / entry),
                      "prebuilt engine module selection mismatch")
                install(src / name, dest / name)
        if "sing-box" in binaries:
            check(sha(src / "sources.sh") == sha(Path("linux/engines/pins/sources.sh")),
                  "prebuilt engine build inputs mismatch")
            install(src / "sources.sh", dest / "sources.sh")
        sources = []
        if "sing-box" in binaries:
            version = ENGINES["sing-box"]
            sources.append(f"sing-box {version} https://github.com/SagerNet/sing-box/tree/v{version}")
        if "xray" in binaries:
            version = ENGINES["xray"]
            sources.append(f"Xray-core {version} https://github.com/XTLS/Xray-core/tree/v{version}")
        (dest / "Sources").write_text("\n".join(sources) + "\n")
    if package == "flow":
        install(Path("Cargo.lock"), dest.parent / "metadata/Cargo.lock")


def stage(src, root, machine, loader, package, hashes):
    binaries = {}
    manifest = []
    for name in PACKAGES[package]:
        path = root / ("usr/bin" if name in ("flow", "flowctl") else LIB) / name
        install(src / name, path, 0o755)
        digest_hex = sha(path)
        binaries[name] = [{"alg": "SHA-256", "content": digest_hex}]
        if name in ENGINES:
            check(digest_hex == hashes[name], f"{name}: SHA-256 mismatch")
            manifest.append(f"{digest_hex}  {name}\n")
        validate_elf(path, machine, loader)
    if manifest:
        name = "xray.sha256" if package == "flow-xray" else "engines.sha256"
        (root / LIB / name).write_text("".join(manifest))
    documentation(src / "notices", root, package, binaries)
    files = []
    if "flowd" in binaries:
        files.extend((
            (NET / "flow-netd.service", "lib/systemd/system"),
            (NET / "org.flowvpn.Net1.service", "share/dbus-1/system-services"),
            (NET / "org.flowvpn.Net1.conf", "share/dbus-1/system.d"),
            (NET / "org.flowvpn.Net1.policy", "share/polkit-1/actions"),
            (HERE / "flowd.service", "lib/systemd/user"),
        ))
    if "flow" in binaries:
        files.extend((
            (DESKTOP, "share/applications"),
            (DESKTOP.with_suffix(".svg"), "share/icons/hicolor/scalable/apps"),
        ))
    for file, dest in files:
        install(file, root / "usr" / dest / file.name)


def conflicts(package):
    return [p for p in PACKAGES if p != "flow"] if package == "flow" else ["flow"]


def render(template, package, arch, expected):
    summary, description, license_id = INFO[package]
    deps = DEPS[template]
    requires = []
    extra = []
    if package != "flow-xray":
        requires.append(deps["common"])
    if "flowd" in PACKAGES[package]:
        requires.append(deps["core"])
        extra.append("Suggests: systemd-resolved\n")
    else:
        requires.append(deps["base"])
    if "flow" in PACKAGES[package]:
        requires.append(deps["ui"])
    if package == "flow":
        requires.append(deps["secret"])
    scripts = []
    if template == "flow.spec" and package != "flow-ui":
        extra.extend(("Requires(pre): coreutils, /usr/bin/flock\n",
                      "Requires(preun): coreutils, /usr/bin/flock\n",
                      "Requires(posttrans): coreutils\n", "Requires(postun): coreutils\n"))
        for _, section, _, script in SCRIPTS:
            # Expand literal percent signs once in the spec, never as RPM macros.
            body = (HERE / script).read_text().rstrip("\n").replace("%", "%%")
            if section == "postun":
                # The old package receives a positive remaining-instance
                # count during upgrades. Only posttrans may open the gate.
                body = 'if [ "${1:-0}" -gt 0 ]; then exit 0; fi\n' + body
            scripts.append(f"%{section}\n{body}\n")
    files = sorted(name for name in expected if not name.startswith("/usr/share/doc/"))
    if "flowd" in PACKAGES[package]:
        files.append(f"%dir /{LIB}")
    values = {
        "VERSION": VERSION, "RELEASE": RELEASE,
        "NAME": package, "ARCH": arch, "SUMMARY": summary, "DESCRIPTION": description,
        "LICENSE": license_id, "DEPS": ", ".join(requires),
        "CONFLICTS": ", ".join(conflicts(package)), "EXTRA": "".join(extra),
        "SCRIPTS": "\n".join(scripts), "FILES": "\n".join(files),
    }
    return re.sub(r"@([A-Z]+)@", lambda m: values[m[1]], (HERE / template).read_text())


def verify_deb(path, arch, expected, work, package):
    for key, value in (("Package", package), ("Version", PACKAGE_VERSION), ("Architecture", arch),
                       ("Conflicts", ", ".join(conflicts(package)))):
        check(output("dpkg-deb", "-f", path, key) == value, f"invalid DEB {key}")
    if package in ("flow-ui", "flow-xray"):
        check(DEPS["control"]["base"] in output("dpkg-deb", "-f", path, "Depends").split(", "),
              "DEB headless requirement mismatch")
    control = work / "control"
    subprocess.run(["dpkg-deb", "-e", path, control], check=True)
    for name, _, _, script in SCRIPTS:
        actual = control / name
        if package == "flow-ui":
            check(not actual.exists(), f"unexpected DEB {name}")
        else:
            check(actual.read_bytes() == (HERE / script).read_bytes() and
                  stat.S_IMODE(actual.stat().st_mode) == 0o755, f"DEB {name} mismatch")
    actual = {}
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", path], stdout=subprocess.PIPE) as proc:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            for entry in archive:
                check(entry.uid == entry.gid == 0, "DEB owner mismatch")
                if entry.isdir():
                    continue
                name = "/" + entry.name.removeprefix("./")
                check(entry.isfile() and name not in actual, f"invalid DEB entry {name}")
                actual[name] = (stat.S_IFREG | entry.mode, digest(archive.extractfile(entry)))
        proc.stdout.read()
        check(proc.wait() == 0, "DEB extraction failed")
    check(actual == expected, "DEB payload mismatch")


def verify_rpm(path, arch, expected, package):
    subprocess.run(["rpm", "-K", "--nosignature", path], check=True)
    query = ["rpm", "-qp", "--qf"]
    check(output(*query, "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}", path)
          == f"{package}-{PACKAGE_VERSION}.{arch}", "RPM identity mismatch")
    check(set(output(*query, "[%{CONFLICTNAME}\\n]", path).splitlines()) == set(conflicts(package)),
          "RPM conflicts mismatch")
    if package in ("flow-ui", "flow-xray"):
        check(DEPS["flow.spec"]["base"] in output("rpm", "-qp", "--requires", path).splitlines(),
              "RPM headless requirement mismatch")
    for _, _, tag, script in SCRIPTS:
        body = subprocess.check_output([*query, "%{" + tag + "}", path], text=True)
        wanted = "(none)" if package == "flow-ui" else (HERE / script).read_text()
        if tag == "POSTUN" and package != "flow-ui":
            wanted = 'if [ "${1:-0}" -gt 0 ]; then exit 0; fi\n' + wanted
        check(body.rstrip("\n") == wanted.rstrip("\n"), f"RPM {tag} mismatch")
    fmt = "[%{FILENAMES} %{FILEMODES} %{FILEUSERNAME} %{FILEGROUPNAME} %{FILEDIGESTS}\\n]"
    actual = {}
    for line in output(*query, fmt, path).splitlines():
        name, mode, owner, group, *hashes = line.split()
        check(owner == group == "root", "RPM owner mismatch")
        if not stat.S_ISDIR(int(mode)):
            check(len(hashes) == 1 and name not in actual, f"invalid RPM entry {name}")
            actual[name] = (int(mode), hashes[0])
    check(actual == expected, "RPM payload mismatch")


def build_pair(arch, src, work, package, hashes, installed):
    rpm_arch, machine, loader = ARCHES[arch]
    sources = work / "SOURCES"
    root = sources / "payload"
    stage(src, root, machine, loader, package, hashes)
    expected = {"/" + str(p.relative_to(root)): (p.stat().st_mode, sha(p))
                for p in root.rglob("*") if p.is_file()}
    if package != "flow":
        check(installed.isdisjoint(expected), f"overlapping split package files: {package}")
        installed.update(expected)
    spec = work / "flow.spec"
    spec.write_text(render("flow.spec", package, rpm_arch, expected))
    subprocess.run(["rpmbuild", "-bb", "--target", rpm_arch,
                    "--define", "_buildhost flow-builder.invalid",
                    "--define", "use_source_date_epoch_as_buildtime 1",
                    "--define", "clamp_mtime_to_source_date_epoch 1",
                    "--define", f"_topdir {work}", spec], check=True)
    rpm = work / "RPMS" / rpm_arch / f"{package}-{PACKAGE_VERSION}.{rpm_arch}.rpm"
    verify_rpm(rpm, rpm_arch, expected, package)

    (root / "DEBIAN").mkdir()
    if package != "flow-ui":
        for name, _, _, script in SCRIPTS:
            install(HERE / script, root / "DEBIAN" / name, 0o755)
    (root / "DEBIAN/control").write_text(render("control", package, arch, expected))
    deb = work / f"{package}_{PACKAGE_VERSION}_{arch}.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", root, deb], check=True)
    verify_deb(deb, arch, expected, work, package)
    return deb, rpm


def build(arch, src, dest, work):
    # Fixed packaging clock for source snapshots without a Git checkout.
    # The caller may pass the release commit timestamp for a new build.
    epoch = os.environ.setdefault("SOURCE_DATE_EPOCH", "1797513523")
    check(re.fullmatch(r"[1-9][0-9]{0,9}", epoch) and int(epoch) < 2**32, "invalid package epoch")
    os.environ["TZ"] = "UTC"
    hashes = validate_inputs(src)
    artifacts = []
    installed = set()
    for package in PACKAGES:
        artifacts.extend(build_pair(arch, src, work / package, package, hashes, installed))
    dest.mkdir(parents=True, exist_ok=True)
    for artifact in artifacts:
        target = dest / artifact.name
        with tempfile.NamedTemporaryFile(dir=dest, delete=False) as tmp:
            with artifact.open("rb") as stream:
                shutil.copyfileobj(stream, tmp)
        staged = Path(tmp.name)
        staged.chmod(0o644)
        staged.replace(target)
        print(f"{sha(target)}  {target}")


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ARCHES:
        sys.exit("usage: bash Packaging/linux/package.sh {amd64|arm64} INPUT OUTPUT")
    with tempfile.TemporaryDirectory(prefix="flow-pack-") as directory:
        build(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), Path(directory))
