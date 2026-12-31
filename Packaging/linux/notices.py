"""Generate offline license notices and a CycloneDX component inventory."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib


WORKSPACE = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]
VERSION = WORKSPACE["package"]["version"]
RELEASE = str(WORKSPACE["metadata"]["flow"]["linux-release"])
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", VERSION) or not re.fullmatch(r"[1-9][0-9]*", RELEASE):
    raise ValueError("invalid Flow package version")
PACKAGE_VERSION = f"{VERSION}-{RELEASE}"
CORE = ("flowctl", "flowd", "flow-netd", "sing-box")
PACKAGES = {
    "flow": ("flow", *CORE, "xray"),
    "flow-headless": CORE,
    "flow-ui": ("flow",),
    "flow-xray": ("xray",),
}
ENGINES = {"sing-box": "1.14.12", "xray": "26.12.22"}
CRATES = {"flow": "flow-ui", "flowctl": "flowctl", "flowd": "flowd"}


def rust_inventory(meta, hashes, programs, dest):
    roots = {CRATES[p] for p in programs if p in CRATES}
    if not roots:
        return []
    packages = {p["id"]: p for p in meta["packages"]}
    pending = [i for i in meta["workspace_members"] if packages[i]["name"] in roots]
    if len(pending) != len(roots):
        raise ValueError("missing Cargo workspace package")
    nodes = {node["id"]: node for node in meta["resolve"]["nodes"]}
    included = set()
    while pending:
        key = pending.pop()
        if key in included:
            continue
        included.add(key)
        for dep in nodes[key]["deps"]:
            if any(k["kind"] != "dev" for k in dep["dep_kinds"]):
                pending.append(dep["pkg"])
    components = []
    summary = []
    for package in sorted((packages[i] for i in included), key=lambda p: (p["name"], p["version"])):
        crate, version = package["name"], package["version"]
        item = {"type": "library", "name": crate, "version": version,
                "licenses": [{"license": {"name": package.get("license") or "see upstream license"}}]}
        components.append(item)
        if not package["source"]:
            continue
        item["purl"] = f"pkg:cargo/{crate}@{version}"
        item["hashes"] = [{"alg": "SHA-256", "content": hashes[(crate, version)]}]
        label = package.get("license") or "see upstream license"
        summary.append(f"\n{crate} {version} · {label}\nhttps://crates.io/crates/{crate}/{version}\n")
        base = Path(package["manifest_path"]).parent
        if crate == "libsqlite3-sys":
            header = (base / "sqlite3/sqlite3.h").read_text()
            sqlite, = re.findall(r'^#define SQLITE_VERSION\s+"(\d+\.\d+\.\d+)"', header, re.M)
            if tuple(map(int, sqlite.split("."))) < (3, 54, 1):
                raise ValueError("Check the bundled SQLite release before packaging")
            amalgamation = hashlib.sha256((base / "sqlite3/sqlite3.c").read_bytes()).hexdigest()
            components.append({"type": "library", "name": "SQLite", "version": sqlite,
                               "hashes": [{"alg": "SHA-256", "content": amalgamation}],
                               "properties": [{"name": "flow:hash:scope", "value": "sqlite3.c"}],
                               "licenses": [{"license": {"name": "Public domain"}}]})
            summary.append(f"\nSQLite {sqlite} · public domain\nhttps://www.sqlite.org/copyright.html\n")
        for file in sorted(base.iterdir()):
            if file.is_symlink() or not file.is_file():
                continue
            if re.match(r"^(licen[sc]e|copying|notice)([._-]|$)", file.name, re.I):
                summary.append(f"\n{file.name}\n{file.read_text(errors='replace')}\n")
    (dest / "Rust-LICENSES.txt").write_text("\n".join(summary))
    return components


def go_modules(path):
    # go version -m also prints build flags, absolute paths and VCS metadata.
    # Retain only public module coordinates, grouped by the input executable.
    result = {}
    current = None
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            current = Path(line.split(":", 1)[0]).name
            if current not in ENGINES or current in result:
                raise ValueError("unexpected Go module header")
            result[current] = []
            continue
        fields = line.split()
        if fields[0] not in ("dep", "=>"):
            continue
        if (current is None or len(fields) < 3 or
                not re.fullmatch(r"[a-zA-Z0-9][\w.-]*\.[\w.-]+(?:/[\w./~-]+)?", fields[1], re.ASCII) or
                not re.fullmatch(r"v[\w.+-]+", fields[2], re.ASCII)):
            raise ValueError("invalid or local Go dependency")
        if fields[0] == "=>":
            result[current].pop()
        result[current].append((fields[1], fields[2]))
    if result.keys() != ENGINES.keys() or not all(result.values()):
        raise ValueError("incomplete Go module inventory")
    return result


def inventory(triple, staging):
    notices = staging / "notices"
    if notices.is_symlink() or (notices / "modules.txt").is_symlink():
        raise ValueError("unsafe notices input")
    modules = go_modules(notices / "modules.txt")
    meta = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
        "--filter-platform", triple,
    ]))
    lock = tomllib.loads(Path("Cargo.lock").read_text())
    hashes = {(p["name"], p["version"]): p["checksum"] for p in lock["package"] if "checksum" in p}
    for package, programs in PACKAGES.items():
        dest = notices / package
        if dest.is_symlink():
            raise ValueError("unsafe notices directory")
        dest.mkdir(exist_ok=True)
        if any(p.is_symlink() for p in dest.iterdir()):
            raise ValueError("unsafe notice")
        components = rust_inventory(meta, hashes, programs, dest)
        lines = []
        deps = {}
        for name in programs:
            if name in modules:
                lines.append(f"{name}:\n")
                lines.extend(f"\tdep\t{mod}\t{ver}\n" for mod, ver in modules[name])
                libraries = json.loads((notices / f"{name}-Go.cdx.json").read_text())["components"]
                linked = {(c["name"], c["version"]) for c in libraries if c["name"] != "Go standard library"}
                if linked != set(modules[name]):
                    raise ValueError("Go SBOM does not match the binary")
                for item in libraries:
                    key = (item["name"], item["version"])
                    if deps.setdefault(key, item) != item:
                        raise ValueError("conflicting Go module hashes")
        if lines:
            (dest / "modules.txt").write_text("".join(lines))
        components.extend(deps[k] for k in sorted(deps))
        write_sbom(dest, triple, staging, package, programs, components)


def write_sbom(dest, triple, staging, package, programs, components):
    licenses = {"sing-box": "GPL-3.0-or-later", "xray": "MPL-2.0"}
    for name in programs:
        with (staging / name).open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        components.append({"type": "application", "name": name,
                           "version": ENGINES.get(name, PACKAGE_VERSION),
                           "licenses": [{"license": {"id": licenses.get(name, "MIT")}}],
                           "hashes": [{"alg": "SHA-256", "content": digest}]})
    (dest / "sbom.cdx.json").write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": f"{package} Linux {triple}", "version": PACKAGE_VERSION}},
        "components": components,
    }, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    inventory(sys.argv[1], Path(sys.argv[2]))
