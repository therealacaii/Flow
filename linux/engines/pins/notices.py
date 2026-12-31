#!/usr/bin/env python3
"""Verify linked Go modules against the pinned sums and ship their notices."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile


PINS = Path(__file__).resolve().parent
ROOTS = {"sing-box": "github.com/sagernet/sing-box", "xray": "github.com/xtls/xray-core"}
LICENSE = re.compile(r"(?:LICEN[CS]ES/[^/]+|(?:LICEN[CS]E|COPYING|NOTICE|COPYRIGHT)(?:[-_.][^/]*)?)$", re.I)


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def labels(text):
    """Names of license texts found in the archive; no legal compatibility inference."""
    data = " ".join(text.lower().split())
    if "lgplv3" in data and "special exception" in data:
        return "LGPL-3.0 with upstream static/dynamic linking exception"
    if "gnu general public license" in data and "any later version" in data:
        return "GPL-3.0-or-later" if "version 3" in data else None
    if "mozilla public license" in data and "2.0" in data:
        return "MPL-2.0"
    if "apache license" in data and "2.0" in data:
        return "Apache-2.0"
    if "permission is hereby granted, free of charge" in data:
        return "MIT"
    if "redistribution and use" in data:
        return "BSD-3-Clause" if "neither the name" in data else "BSD-2-Clause"
    if "permission to use, copy" in data and "with or without fee" in data:
        return "ISC"
    if "cc0 1.0" in data:
        return "CC0-1.0"
    if "unlicense" in data:
        return "Unlicense"
    return None


def module_files(cache, name, version, expected):
    escape = lambda value: re.sub("[A-Z]", lambda c: "!" + c[0].lower(), value)
    check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.\-]+(?:/[a-zA-Z0-9_.~\-]+)*", name)
          and ".." not in name.split("/") and re.fullmatch(r"v[0-9][\w.+-]*", version), "invalid module")
    archive = cache / escape(name) / "@v" / (escape(version) + ".zip")
    check(archive.is_file() and not archive.is_symlink() and archive.resolve().is_relative_to(cache),
          "missing Go module archive: " + name)
    notices = []
    prefix = f"{name}@{version}/"
    # Same normalized directory digest as golang.org/x/mod/sumdb/dirhash.Hash1.
    # The raw ZIP has a different SHA-256, which the inventory records separately.
    manifest = hashlib.sha256()
    with zipfile.ZipFile(archive) as source:
        names = source.namelist()
        check(len(names) == len(set(names)), "duplicate Go module entry")
        for path in sorted(names):
            check(path.startswith(prefix) and "\n" not in path, "invalid Go module entry")
            data = source.read(path)
            manifest.update(f"{hashlib.sha256(data).hexdigest()}  {path}\n".encode())
            short = path[len(prefix):]
            if LICENSE.fullmatch(short) and data:
                notices.append((short, data.decode("utf-8")))
    check("h1:" + base64.b64encode(manifest.digest()).decode() == expected, "Go module mismatch: " + name)
    found = sorted({label for _, text in notices if (label := labels(text))})
    check(found, "review license text for " + name)
    component = {
        "type": "library", "name": name, "version": version,
        "purl": f"pkg:golang/{name}@{version}",
        "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(archive.read_bytes()).hexdigest()}],
        "licenses": [{"license": {"name": label}} for label in found],
        "properties": [{"name": "flow:go:sum", "value": expected},
                       {"name": "flow:hash:scope", "value": "upstream module zip"}],
    }
    return component, "\n".join(f"{filename}\n{text}" for filename, text in notices)


def collect(directory, output, engine, target, arch):
    cache = Path(subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip()).resolve()
    root = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
    version = subprocess.check_output(["go", "env", "GOVERSION"], text=True).strip()
    data = subprocess.check_output(["go", "version", "-m", engine], cwd=directory, text=True)
    lines = data.splitlines()
    check(lines[0] == f"{engine}: {version}", "wrong toolchain")
    fields = [line.split() for line in lines[1:] if line.strip()]
    check([f[1] for f in fields if f[0] == "mod"] == [ROOTS[engine]], "wrong executable")
    flags = {f[1] for f in fields if f[0] == "build"}
    check({f"GOOS={target}", f"GOARCH={arch}", "-trimpath=true"} <= flags, "unverified target")
    sums = {}
    for line in (PINS / engine / "go.sum").read_text().splitlines():
        name, tag, digest = line.split()
        sums[name, tag] = digest
    licenses = [f"Go {version} · https://go.dev/LICENSE\n{(root / 'LICENSE').read_text()}\n"]
    components = [{"type": "library", "name": "Go standard library", "version": version,
                   "licenses": [{"license": {"id": "BSD-3-Clause"}}]}]
    local_tun = engine == "sing-box" and target == "darwin"
    replacements = [i for i, f in enumerate(fields) if f[0] == "=>"]
    check(len(replacements) == int(local_tun), "unexpected Go module replacement")
    for index, parts in enumerate(fields):
        if parts[0] != "dep":
            continue
        _, name, tag, *actual = parts
        expected = sums[name, tag]
        patched = local_tun and name == "github.com/sagernet/sing-tun"
        if patched:
            check(replacements == [index + 1] and fields[index + 1] == ["=>", "./flow-sing-tun", "(devel)"],
                  "unrecognized local sing-tun")
        else:
            check(actual == [expected], "binary dependency differs from go.sum: " + name)
        item, notice = module_files(cache / "cache/download", name, tag, expected)
        if patched:
            item["modified"] = True
            item["properties"].append({"name": "flow:patches", "value": "sing-tun-darwin-uplink, sing-tun-flow-tun-guard"})
        components.append(item)
        licenses.append(f"\n{name} {tag}\n{notice}\n")
    check(len(components) > 1, "empty Go module inventory")
    (output / f"{engine}-Go-LICENSES.txt").write_text("".join(licenses))
    (output / f"{engine}-Go.cdx.json").write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components
    }, ensure_ascii=False, indent=2) + "\n")
    print(f"{engine}: {len(components)-1} Go modules, SHA-256, h1 and license texts checked")


if __name__ == "__main__":
    binaries, notices, system, cpu = sys.argv[1:]
    for program in ROOTS:
        collect(Path(binaries), Path(notices), program, system, cpu)
