"""Collect target-specific dependency licenses and checksums for a Darwin Rust product."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def main(triple, archive, root="flow-policy"):
    meta = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", triple,
    ]))
    packages = {p["id"]: p for p in meta["packages"]}
    graph = {node["id"]: [d["pkg"] for d in node["deps"] if any(k["kind"] != "dev" for k in d["dep_kinds"])]
             for node in meta["resolve"]["nodes"]}
    pending = [key for key, p in packages.items() if p["name"] == root and not p["source"]]
    if len(pending) != 1:
        raise ValueError("Missing or ambiguous root crate")
    root_package = packages[pending[0]]
    seen = set()
    while pending:
        key = pending.pop()
        if key not in seen:
            pending.extend(graph[key])
            seen.add(key)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    label = "Flow policy" if root == "flow-policy" else "Flow local redirector"
    lines = [f"{label} SHA-256: {digest}", triple]
    lock = (Path(meta["workspace_root"]) / "Cargo.lock").read_text()
    sums = {(name, version): digest for name, version, digest in re.findall(
        r'(?m)^name = "([^"]+)"\nversion = "([^"]+)"\nsource = "registry\+https://github.com/rust-lang/crates.io-index"\nchecksum = "([a-f0-9]{64})"', lock)}
    components = []
    for key in sorted(seen):
        crate = packages[key]
        path = Path(crate["manifest_path"]).parent
        name, version = crate["name"], crate["version"]
        if not crate["license"]:
            raise ValueError("Unknown Cargo license: " + name)
        item = {"type": "library", "name": name, "version": version,
                "licenses": [{"license": {"name": crate["license"]}}]}
        if crate["source"]:
            item.update(purl=f"pkg:cargo/{name}@{version}",
                        hashes=[{"alg": "SHA-256", "content": sums[name, version]}])
        elif name == root:
            item["hashes"] = [{"alg": "SHA-256", "content": digest}]
        components.append(item)
        if not crate["source"]:
            continue
        lines.extend(["", f"{name} {version} · {crate['license']}",
                      f"https://crates.io/crates/{name}/{version}"])
        notices = [p for p in sorted(path.iterdir()) if not p.is_symlink() and p.is_file()
                   and re.match(r"^(licen[sc]e|copying|notice)([._-]|$)", p.name, re.I)]
        if not notices:
            raise ValueError(f"No license file for {name} {version}")
        for notice in notices:
            lines.extend([notice.name, notice.read_text(encoding="utf-8")])
    archive.with_suffix(".notices.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    archive.with_suffix(".cdx.json").write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "library", "name": label, "version": root_package["version"]}},
        "components": components,
    }, ensure_ascii=False, indent=2) + "\n")
    print(archive.resolve())


if __name__ == "__main__":
    main(sys.argv[1], Path(sys.argv[2]), *sys.argv[3:])
