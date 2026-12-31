#!/usr/bin/env python3
"""Create a self-contained, write-once Flow build report from reviewed evidence."""
import argparse
import base64
import datetime as dt
import hashlib
import html
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
import sys
import tempfile
from urllib.parse import unquote

import collection
import comparisons
import guide
import metrics
import network
import supplement

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "Scripts/security"))
import inventory


STATUSES = {"Verified", "Container tested", "Emulated", "Partial", "Experimental", "Not tested", "Unsupported"}
SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}
SOURCE_SCOPE = (".github", "Backend", "Cargo.lock", "Cargo.toml", "Package.resolved", "Package.swift",
                "Packaging", "Scripts", "Sources", "Tests", "contracts", "crates", "linux", "deny.toml",
                ".gitleaks.toml", ".gitattributes", ".gitignore", ".dockerignore", "LICENSE",
                "README.md", "README.en.md", "PRIVACY.md", "PRIVACY.en.md", "SECURITY.md", "SECURITY.en.md",
                "Docs/build.md", "Docs/build.en.md", "Docs/traffic-and-vpn.md", "Docs/traffic-and-vpn.en.md",
                "Docs/quality", "Docs/security", "Docs/reports/README.md", "Docs/reports/README.en.md",
                "Docs/reports/DESIGN.md", "Docs/images/flow-icon.png")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    result = hashlib.sha256()
    require(path.is_file() and not path.is_symlink(), "invalid evidence file")
    with path.open("rb") as file:
        for data in iter(lambda: file.read(2**20), b""):
            result.update(data)
    return result.hexdigest()


def input_hashes(folder):
    rows = {}
    for subdir in ("raw", "inventories", "supporting"):
        root = folder / subdir
        require(not root.is_symlink(), "linked input directory")
        if not root.exists():
            continue
        for path in sorted(root.iterdir()):
            require(re.fullmatch(r"[a-z0-9][a-z0-9_.-]*\.json", path.name), "unrecognized evidence path")
            rows[f"{subdir}/{path.name}"] = sha(path)
    return rows


def write(path, data):
    with path.open("x", encoding="utf-8", newline="\n") as file:
        file.write(data)


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"


PRIVATE_FIELDS = frozenset({
    "password", "passwd", "passphrase", "authorization", "proxyauthorization", "authorizationheader",
    "secret", "clientsecret", "token", "accesstoken", "refreshtoken", "idtoken", "authtoken",
    "apikey", "xapikey", "privatekey", "credential", "credentials", "cookie", "setcookie",
    "subscriptionurl", "subscriptionlink",
})


def public(text):
    # This is an additional publication guard, not a substitute for review.
    pattern = re.compile(r"(?i)(?:/Users/|/home/[^/]+/|/private/var/folders/|/var/folders/|"
                          r"file:///|(?:ss|vmess|vless|trojan|socks5|tuic|hysteria2|hy2|anytls)://|"
                          r"-----BEGIN [\w ]*PRIVATE KEY|https?://[^\s/]+@|"
                          r"[?&](?:token|secret|password|key)=|"
                          r'(?:authorization\\?["\x27]?\s*:\s*\\?["\x27]?(?:bearer|basic)\b|'
                          r"(?:github_pat_|gh[pousr]_)[a-z0-9]{20,}))")
    decoded = text
    for level in range(4):
        require(not pattern.search(decoded), "private or credential-like evidence")
        if level == 3 or not re.search(r"%[0-9a-fA-F]{2}", decoded):
            break
        decoded = unquote(decoded)
    return text


def checked_json(text):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON field")
        for key in result:
            for _ in range(3):
                if "%" not in key:
                    break
                key = unquote(key)
            normalized = re.sub(r"[^a-z0-9]", "", key.casefold())
            require(normalized not in PRIVATE_FIELDS, "private JSON field")
        return result
    value = json.loads(public(text), object_pairs_hook=unique)
    # Inspect decoded strings and keys as well. Preserve the actual file bytes
    # for offline digest verification.
    public(json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")))
    return value


def git(*args):
    return subprocess.check_output(["git", "--no-optional-locks", *args], cwd=ROOT)


def source_digest(entries, tree=None):
    state = hashlib.sha256()
    require(entries, "empty source inventory")
    if tree is not None:
        require(tree.is_dir() and not tree.is_symlink(), "invalid source root")
        tree = tree.resolve(strict=True)
    for name in sorted(entries):
        relative = Path(name)
        require(name and relative.as_posix() == name and not relative.is_absolute()
                and ".." not in relative.parts and "\\" not in name
                and all(ord(c) >= 32 for c in name), "invalid source name")
        entry = entries[name]
        require(re.fullmatch(r"[a-f0-9]{64}", entry["sha256"]) and type(entry["executable"]) is bool,
                "invalid source entry")
        if tree is not None:
            path = tree / relative
            require(path.resolve() == path and sha(path) == entry["sha256"]
                    and bool(path.stat().st_mode & 0o111) == entry["executable"], "changed source: " + name)
        mode = b"x" if entry["executable"] else b"-"
        state.update(name.encode() + b"\0" + mode + bytes.fromhex(entry["sha256"]))
    return state.hexdigest()


def source():
    files = sorted(set(git("ls-files", "-z", "-co", "--exclude-standard", "--", *SOURCE_SCOPE).split(b"\0")) - {b""})
    entries = {}
    for raw in files:
        item = ROOT / raw.decode()
        if not os.path.lexists(item):
            continue
        require(item.is_file() and item.resolve() == item, "unexpected source link")
        entries[raw.decode()] = {"executable": bool(item.stat().st_mode & 0o111), "sha256": sha(item)}
    return {"head": git("rev-parse", "HEAD").decode().strip(),
            "dirty": bool(git("status", "--porcelain", "--untracked-files=normal", "--", *SOURCE_SCOPE)),
            "source_sha256": source_digest(entries), "files": len(entries), "scope": SOURCE_SCOPE, "inventory": entries}


def versions():
    mac = plistlib.loads((ROOT / "Packaging/Info.plist").read_bytes())
    manifest = (ROOT / "Cargo.toml").read_text()
    linux, = re.findall(r'(?m)^version = "(\d+\.\d+\.\d+)"$', manifest)
    release, = re.findall(r"(?m)^linux-release = (\d+)$", manifest)
    version, build = mac["CFBundleShortVersionString"], mac["CFBundleVersion"]
    require(re.fullmatch(r"\d+\.\d+\.\d+", version) and build.isdigit(), "invalid bundle version")
    return {"version": version, "build": build, "linux": f"{linux}-{release}"}


def packages(directory, target):
    files = []
    require(not directory.is_symlink(), "linked artifact directory")
    directory = directory.resolve(strict=True)
    for file in sorted(directory.rglob("*")):
        require(not file.is_symlink(), "linked artifact")
        if not file.is_file() or file.suffix not in (".deb", ".rpm", ".dmg"):
            continue
        relative = file.relative_to(directory).as_posix()
        require(re.fullmatch(r"[a-zA-Z0-9][\w./+-]+", relative, flags=re.ASCII), "unsafe package path")
        if file.suffix == ".dmg":
            require(file.name in (f"Flow-{target['version']}.dmg", f"Flow-{target['version']}-x86_64.dmg"),
                    "unexpected DMG version")
        else:
            require(re.fullmatch(r"flow(?:-headless|-ui|-xray)?(?:_" + re.escape(target["linux"]) +
                                 r"_(?:arm64|amd64)\.deb|-" + re.escape(target["linux"]) +
                                 r"\.(?:aarch64|x86_64)\.rpm)", file.name), "unexpected Linux package version")
        arch = "x86_64" if re.search(r"amd64|x86_64", file.name) else "arm64"
        files.append({"file": relative, "name": file.name, "bytes": file.stat().st_size,
                      "platform": "macOS" if file.suffix == ".dmg" else "Linux", "arch": arch,
                      "sha256": sha(file)})
    require(files and len(files) == len({file["name"] for file in files}), "empty or duplicate package set")
    return files


def complete(files, versions):
    wanted = {f"Flow-{versions['version']}{suffix}.dmg" for suffix in ("", "-x86_64")}
    for name in ("flow", "flow-ui", "flow-headless", "flow-xray"):
        wanted.update(f"{name}_{versions['linux']}_{cpu}.deb" for cpu in ("arm64", "amd64"))
        wanted.update(f"{name}-{versions['linux']}.{cpu}.rpm" for cpu in ("aarch64", "x86_64"))
    require({v["name"] for v in files} == wanted and len(files) == len(wanted), "incomplete build matrix")
    for item in files:
        path = item["file"]
        require(re.fullmatch(r"[a-zA-Z0-9][\w./+-]+", path, re.ASCII) and ".." not in Path(path).parts
                and Path(path).name == item["name"] and re.fullmatch(r"[a-f0-9]{64}", item["sha256"])
                and item["bytes"] > 0, "unsafe artifact manifest")
        require(item["platform"] == ("macOS" if path.endswith(".dmg") else "Linux")
                and item["arch"] == ("x86_64" if re.search(r"amd64|x86_64", item["name"]) else "arm64"),
                "mismatched target in artifact manifest")


def receipts(directory, artifacts):
    # Bind tests to the exact set of deliverables, including both architectures.
    by_name = {}
    receipt = directory / "artifacts.sha256"
    require(receipt.is_file() and not receipt.is_symlink(), "invalid or absent artifact receipts")
    for line in receipt.read_text().splitlines():
        digest, name = line.split(maxsplit=1)
        name = Path(name.lstrip("*")).name
        require(name not in by_name, "duplicate checksum")
        by_name[name] = digest
    require(by_name == {a["name"]: a["sha256"] for a in artifacts}, "unverified or changed package set")


def validate_workflow(run, state):
    repo = run["repository"]
    require(repo.lower() == "therealacaii/flow" and run["ref"] == "refs/heads/main"
            and run["event"] == "workflow_dispatch"
            and run["workflow"] == f"{repo}/.github/workflows/check.yml@refs/heads/main"
            and re.fullmatch(r"[1-9][0-9]*", run["id"]) and re.fullmatch(r"[1-9][0-9]*", run["attempt"]),
            "unexpected release workflow context")
    require(re.fullmatch(r"[0-9a-f]{40}", run["sha"]) and run["sha"] == run["workflow_sha"] == state["head"]
            and not state["dirty"], "CI commit mismatch")
    jobs = {"macos", "macos-intel", "sequoia", "release-security", "release-linux", "release-codeql"}
    require(run["results"] == {key: "success" for key in jobs}, "missing or unsuccessful prerequisite job")


def validate(evidence, target):
    require(evidence["schema"] == 1 and evidence["versions"] == target, "mismatched evidence version")
    require(evidence.get("kind") in ("ci", "local"), "unknown report kind")
    require((evidence["kind"] == "ci") == ("workflow" in evidence), "missing or unexpected CI context")
    require(dt.datetime.fromisoformat(evidence["date"].replace("Z", "+00:00")).tzinfo is not None, "UTC offset required")
    require(evidence["tests"] and evidence["compatibility"] and evidence["tools"], "incomplete build evidence")
    for key in ("tests", "compatibility", "findings"):
        ids = [row["id"] for row in evidence[key]]
        require(len(ids) == len(set(ids)) and all(re.fullmatch(r"[a-zA-Z0-9._-]+", i) for i in ids),
                "invalid or duplicate evidence ID")
    test_ids = {row["id"] for row in evidence["tests"]}
    by_id = {row["id"]: row for row in evidence["tests"]}
    for row in evidence["tests"]:
        require(row["result"] in {"pass", "fail", "skipped", "partial", "not_run"}
                and row["method"] and row["platform"] and row["arch"], "invalid test result")
        for key in ("title", "expected", "observed", "limits", "reproduce"):
            require(row.get(key), f"test {row['id']} needs {key}")
            if isinstance(row[key], dict):
                require(all(row[key].get(lang) for lang in ("ru", "en")), "untranslated test field")
        if "source" in row:
            require(re.fullmatch(r"(?:raw|supporting)/[a-z0-9][a-z0-9_.-]*\.json", row["source"])
                    and row["source"] in evidence["input_sha256"], "missing raw test record")
        if row["result"] == "pass":
            require(row.get("checks") and type(row.get("exit")) is int and row["exit"] == 0,
                    "missing proof for a passing test")
        if row["result"] in ("skipped", "not_run"):
            require(row.get("exit") is None, "unrun tests cannot have successful exit codes")
        if "repeat_of" in row:
            original = by_id.get(row["repeat_of"])
            require(original and "repeat_of" not in original and original["platform"] == row["platform"]
                    and original["arch"] == row["arch"]
                    and bool(original.get("earlier")) == bool(row.get("earlier")),
                    "missing or mismatched original test")
            if "scenario" in row:
                require(sorted(k for k in row["scenario"] if k != "strict-request")
                        == sorted(original["scenario"]), "repeat changed the tested scenario")
    for row in evidence["compatibility"]:
        require(row["status"] in STATUSES, "unrecognized compatibility label")
        require(row["status"] != "Verified" or not (row.get("emulated") or row.get("container")),
                "translation and container checks are not device verification")
        require(set(row.get("tests", ())) <= test_ids, "unknown compatibility test")
        if row["status"] == "Verified":
            require(evidence["kind"] == "local" and row.get("tests")
                    and row.get("arch") in ("arm64", "x86_64") and row.get("platform") in ("macOS", "Linux")
                    and all(device_record(by_id[key], row) for key in row["tests"]),
                    "device verification needs a passing physical test for every linked record")
        require(all(row[key].get(lang) for key in ("note", "scope") for lang in ("ru", "en")),
                "untranslated compatibility conditions")
    for row in evidence["findings"]:
        require(row["severity"] in SEVERITIES and row["status"] in {"fixed", "open", "partial", "documented"},
                "invalid finding")
        for name in ("title", "impact", "fix", "residual"):
            require(all(row[name].get(lang) for lang in ("ru", "en")), "untranslated finding")
        require(row["evidence"], "finding without evidence")
        require(row.get("tests") and set(row["tests"]) <= test_ids, "finding needs matching test records")
    public(encode(evidence))


def device_record(row, target):
    return (row["result"] == "pass" and row["platform"] == target["platform"] and row["arch"] == target["arch"]
            and row.get("physical") is True and row.get("emulated") is False
            and isinstance(row.get("environment"), str) and bool(row["environment"].strip())
            and not any(row.get(flag) for flag in ("container", "earlier", "prototype", "instrumented")))


def finding_sources(findings, entries, sources=None):
    """Citations are repository paths with optional comma-separated symbol or flag names."""
    for row in findings:
        for ref in row["evidence"]:
            name, sep, labels = ref.partition(": ")
            require(name in entries, "finding cites a file outside the source inventory: " + name)
            if sep:
                terms = labels.split(", ")
                require(all(s and s.strip() == s for s in terms), "empty source citation")
                if sources is not None:
                    # The caller already checked canonical paths, file types and hashes.
                    body = (sources / name).read_text(encoding="utf-8")
                    require(all(s in body for s in terms), "missing cited symbol or flag: " + name)


def combined_bom(directory, target, files, dest):
    parts = {}
    seen = set()
    for path in sorted(directory.glob("*.cdx.json")):
        require(re.fullmatch(r"(mac|linux)-(arm64|amd64|x86_64)\.cdx\.json", path.name), "invalid inventory ID")
        os_name, cpu = path.name.split(".", 1)[0].split("-")
        key = ("macOS" if os_name == "mac" else "Linux", "x86_64" if cpu == "amd64" else cpu)
        require(key not in seen, "duplicate platform inventory")
        seen.add(key)
        bom = inventory.validate(inventory.inventory(path))
        meta = bom["metadata"]["component"]
        expected = f"{target['version']}+{target['build']}" if os_name == "mac" else target["linux"]
        require(meta["version"] == expected, "mismatched SBOM version")
        triple = "aarch64" if key[1] == "arm64" else "x86_64"
        name = f"Flow macOS {key[1]}" if os_name == "mac" else f"flow Linux {triple}-unknown-linux-gnu"
        require(meta["name"] == name, "mismatched SBOM platform or architecture")
        apps = {item["name"]: item for item in bom["components"] if item["type"] == "application"}
        required = ({"FlowMeter", "FlowVPNHost", "FlowVPNService"} if os_name == "mac"
                    else {"flow", "flowctl", "flowd", "flow-netd"})
        require(required.union(("sing-box", "xray")) <= apps.keys(), "incomplete SBOM")
        require(all(apps[k]["version"] == (target["version"] if os_name == "mac" else expected)
                    for k in required), "application version does not match package")
        # Preserve the reviewed bytes (including key order and line endings).
        write(dest / path.name, public(path.read_bytes().decode("utf-8")))
        for component in bom["components"]:
            signature = encode(component)
            parts.setdefault(signature, []).append("/".join(key))
    require(seen == {(r["platform"], r["arch"]) for r in files}, "missing or extraneous inventory")
    components = []
    for data, labels in sorted(parts.items()):
        record = json.loads(data)
        record.setdefault("properties", []).append({"name": "flow:targets", "value": ",".join(sorted(set(labels)))})
        components.append(record)
    for item in files:
        components.append({"type": "file", "name": item["name"],
                           "hashes": [{"alg": "SHA-256", "content": item["sha256"]}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "Flow",
                                       "version": f"{target['version']}+{target['build']}"}},
            "components": components}


def check_scan(bom, scan):
    engines = {v["name"]: v["hashes"][0]["content"] for v in bom["components"]
               if v["type"] == "application" and v["name"] in ("xray", "sing-box")}
    require(len(engines) == len(scan) == 2 and
            {r["executable"]: r["sha256"] for r in scan} == engines and
            all(r["symbol_matches"] == [] and isinstance(r["package_only"], list)
                and isinstance(r["module_only"], list) and r["db_updated"] and r["go"] and r["version"]
                for r in scan), "unverified Go scan")


def verify_scans(directory, kind):
    local = None
    if kind == "local":
        local = checked_json((directory / "supporting/scans.json").read_text())["go"]
        require(len(local) == 8, "eight program scans required")
    for product, arch in (("mac", "arm64"), ("mac", "x86_64"), ("linux", "arm64"), ("linux", "amd64")):
        name = f"{product}-{arch}"
        bom = inventory.inventory(directory / "inventories" / f"{name}.cdx.json")
        if local is not None:
            platform = "macos" if product == "mac" else "linux"
            cpu = "x86_64" if arch == "amd64" else arch
            scan = [r for r in local if r["platform"] == platform and r["arch"] == cpu]
        else:
            scan = checked_json((directory / "supporting" / f"go-{name}.json").read_text())
        check_scan(bom, scan)


def payload_sizes(directory, items):
    source = directory / "supporting/builds.json"
    if not source.is_file():
        return {}
    builds = checked_json(source.read_text())
    sizes = builds["file_payload_B"]
    require(set(sizes) == {a["name"] for a in items}
            and all(type(value) is int and value > 0 for value in sizes.values()),
            "incomplete installed sizes")
    for item in items:
        if item["platform"] == "Linux":
            require(builds["sha256"][item["name"]] == item["sha256"], "Linux rebuild digest mismatch")
        else:
            receipt = builds["macos"][item["arch"]]
            require(receipt["image_sha256"] == item["sha256"] and receipt["bytes"] == item["bytes"]
                    and receipt["app_bytes"] == sizes[item["name"]], "Mac image digest or size mismatch")
    return sizes


def verify_rebuild(directory, report):
    """Keep package scans and clean builds tied to the indicated binaries and source checkers."""
    path = directory / "supporting/builds.json"
    if "primary_linux_series" not in report:
        return
    require(path.is_file() and not path.is_symlink(), "missing distribution checks")
    builds = checked_json(path.read_text())
    digests = {item["name"]: item["sha256"] for item in report["artifacts"]}
    sizes = {item["name"]: item["bytes"] for item in report["artifacts"]}
    linux = {name: value for name, value in digests.items() if not name.endswith(".dmg")}
    repack = builds["repack"]
    require(builds["sha256"] == linux == repack["sha256"] and repack["identical"] is True
            and repack["toolchain_image_sha256"] == builds["toolchain_image_sha256"]
            and re.fullmatch(r"[a-f0-9]{64}", builds["toolchain_image_sha256"]), "wrong repack input")
    for cpu, arch in (("arm64", "arm64"), ("amd64", "x86_64")):
        apps = collection.applications(directory, "linux", cpu)
        wanted = {a["name"]: a["sha256"] for a in report["artifacts"]
                  if a["platform"] == "Linux" and a["arch"] == arch}
        clean = builds["clean"][cpu]
        engines = builds["go_archives"][cpu]
        require(not clean["changed"] and clean["sha256"] == {**apps, **wanted}
                and re.fullmatch(r"[a-f0-9]{64}", engines["sha256"])
                and engines["programs"] == {k: apps[k] for k in ("sing-box", "xray")},
                "rebuild does not match package or program hashes")
    receipt = builds["path_scans"]
    inventory = report["source"]["inventory"]
    require(set(receipt) == {"package", "image"} and all(
        entry["scanner_sha256"] == inventory["Scripts/security/inventory.py"]["sha256"]
        for entry in receipt.values()) and
        receipt["image"]["verify_sha256"] == inventory["Scripts/qa/verify-dmg.sh"]["sha256"],
        "different package scanner")
    for kind in ("image", "package"):
        files = receipt[kind]["files"]
        require({name: row["sha256"] for name, row in files.items()} ==
                {name: h for name, h in digests.items() if name.endswith(".dmg") == (kind == "image")},
                "incomplete path scan")
        for name, row in files.items():
            if kind == "package":
                require(row["package_B"] == sizes[name] and row["payload_stream_B"] >= builds["file_payload_B"][name]
                        and row["control_B"] >= 0,
                        "incomplete package scan")
            else:
                arch = "x86_64" if name.endswith("-x86_64.dmg") else "arm64"
                require(row["arch"] == arch and f'CFBundleVersion: {report["versions"]["build"]}' in row["checks"]
                        and f'CFBundleShortVersionString: {report["versions"]["version"]}' in row["checks"]
                        and "Checked disk image root and installation link" in row["checks"]
                        and any(re.fullmatch(r"Checked [1-9]\d* files for private paths", s) for s in row["checks"])
                        and any(s.startswith("PASS: " + arch + " image") for s in row["checks"]),
                        "incomplete mounted image scan")


def audit(evidence, lang):
    ru = lang == "ru"
    anchor = "index.html#" + ("" if ru else "en-") + "label-"
    v = evidence["versions"]
    title = "Внутренний аудит Flow" if ru else "Flow internal audit"
    if evidence.get("kind") == "ci":
        title = "Автоматические проверки Flow" if ru else "Flow automated checks"
    lines = [f"# {title} {v['version']} ({v['build']})", "",
             f"Linux {v['linux']} · {evidence['date']}", "", evidence["verdict"][lang], "",
             evidence["review"][lang], "",
             ("[HTML](index.html)" if ru else "[HTML](index.html#en-overview)") +
             " · [JSON](test-results.json) · [SBOM](sbom.cdx.json) · [SHA-256](checksums.sha256)", ""]
    lines += [row[lang] + "\n" for row in evidence["limitations"]]
    for v in evidence["findings"]:
        lines += [f"## [{v['id']}]({anchor}{v['id']}) · {v['title'][lang]}", "",
                  f"{v['severity']} · {v['component']} · {v['status']}", ""]
        for key, label in (("impact", "Последствия" if ru else "Impact"), ("fix", "Исправление" if ru else "Change"),
                           ("residual", "Остаточный риск" if ru else "Residual risk")):
            lines += [f"**{label}.** {v[key][lang]}", ""]
        lines += [("Проверка: " if ru else "Evidence: ") + ", ".join(f"`{s}`" for s in v["evidence"]), ""]
        lines += [("Записи: " if ru else "Records: ") +
                  ", ".join(f"[`{s}`]({anchor}test-{s})" for s in v["tests"]), ""]
    return "\n".join(lines)


def payload(model):
    data = json.dumps(model, ensure_ascii=False, separators=(",", ":"), allow_nan=False, sort_keys=True)
    return data.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render(model):
    template = (HERE / "index.html").read_text()
    js = (HERE / "report.js").read_text()
    styles = (HERE / "report.css").read_text()
    icon = base64.b64encode((ROOT / "Docs/images/flow-icon.png").read_bytes()).decode()
    js_hash = base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    for marker, text in (("TITLE", html.escape(model["versions"]["version"])), ("ICON", icon),
                         ("CSS", styles), ("HASH", js_hash), ("JS", js), ("DATA", payload(model))):
        require("{{" + marker + "}}" in template, "missing template slot: " + marker)
        template = template.replace("{{" + marker + "}}", text)
    return template


def view_digest(page, model):
    # Keep old templates verifiable even when a later version changes the UI.
    tag = '<script type="application/json" id="model">'
    require(page.count(tag) == 1, "missing or duplicated report model")
    before, tail = page.split(tag)
    embedded, end, after = tail.partition("</script>")
    require(end and embedded == payload(model), "HTML data differs from the verified report")
    return hashlib.sha256((before + tag + end + after).encode()).hexdigest()


def calculate(sources, output, evidence):
    versions, baselines = evidence["versions"], evidence.get("baselines", {})
    data = metrics.build(sources, output, versions, baselines)
    data["comparisons"] = comparisons.calculate(data["series"], versions, baselines)
    comparisons.write(output, data["comparisons"])
    return data


def verify_derived(directory, report, perf):
    # Rebuild from the reviewed raw records, independently of the manifest
    # covering the exported files. No executables from the report are run.
    with tempfile.TemporaryDirectory(prefix="flow-reduce-") as work:
        target = Path(work)
        recalculated = calculate((directory / "raw").glob("*.json"), target, report)
        require(encode(perf) == encode(recalculated), "measurement summary differs from raw data")
        for item in ("performance.csv", "samples.csv", "pairs.csv", "targets.csv"):
            src, actual = target / item, directory / item
            require(src.exists() == actual.exists() and (not src.exists() or sha(src) == sha(actual)),
                    "derived CSV differs from raw data: " + item)
        additional = supplement.build(directory, target, report)
        require(encode(additional) == encode(report["supplementary"]), "supplementary results differ from raw data")
        for item in ("additional-performance.csv", "additional-samples.csv"):
            src, actual = target / item, directory / item
            require(src.exists() == actual.exists() and (not src.exists() or sha(src) == sha(actual)),
                    "supplementary CSV differs from raw data: " + item)
        inventories = target / "inventories"
        inventories.mkdir()
        bom = combined_bom(directory / "inventories", report["versions"], report["artifacts"], inventories)
        require(report["components"] == len(bom["components"]) - len(report["artifacts"])
                and encode(bom) == encode(checked_json((directory / "sbom.cdx.json").read_text())),
                "aggregate SBOM differs from input inventories")
    guides = directory / "guide-sources.json"
    if report["kind"] == "local":
        content = guide.compile_guides(checked_json(guides.read_text()), report["source"]["inventory"])
        require(content == report["guides"], "data flow or privacy view differs from reviewed sources")
    else:
        require("guides" not in report and not guides.exists(), "unexpected CI policy content")
    model = view_model(report, perf)
    require(view_digest((directory / "index.html").read_text(), model) == report["view_sha256"],
            "changed HTML template")


def view_model(report, perf):
    return {**report, "metrics": perf["series"], "targets": perf["comparisons"]["targets"],
            "pairs": perf["comparisons"]["pairs"]}


def manifest(directory):
    return "".join(f"{sha(p)}  {p.relative_to(directory).as_posix()}\n"
                   for p in sorted(directory.rglob("*")) if p.is_file() and p != directory / "report-files.sha256")


def verify(directory, artifacts=None, sources=None):
    require(directory.is_dir() and not directory.is_symlink(), "invalid report directory")
    for path in directory.rglob("*"):
        mode = path.lstat().st_mode
        require(stat.S_ISREG(mode) or stat.S_ISDIR(mode), "link or special file in report")
    require((directory / "report-files.sha256").read_text() == manifest(directory), "changed report")
    report = checked_json((directory / "report.json").read_text())
    target = report["versions"]
    validate(report, target)
    entries = report["source"]["inventory"]
    require(len(entries) == report["source"]["files"] and
            report["source_sha256"] == report["source"]["source_sha256"] == source_digest(entries, sources),
            "source digest mismatch")
    finding_sources(report["findings"], entries, sources)
    if report["kind"] == "ci":
        validate_workflow(report["workflow"], report["source"])
    else:
        require(all(name in entries and entries[name]["sha256"] == digest
                    for name, digest in report["collection"]["run"]["files"].items()),
                "benchmark inputs differ from the source inventory")
    require(directory.name == f"{target['version']}-{target['build']}", "incorrect report directory")
    complete(report["artifacts"], target)
    for filename, key in (("test-results", "tests"), ("compatibility", "compatibility"), ("findings", "findings")):
        require(json.loads((directory / f"{filename}.json").read_bytes()) == report[key], "changed " + key)
    for language, name in (("ru", "security-audit.md"), ("en", "security-audit.en.md")):
        require(sha(directory / name) == report["audit_sha256"][language], "changed audit document")
    perf = json.loads((directory / "performance.json").read_bytes())
    if report.get("kind") == "ci":
        require(not perf["inputs"] and not perf["series"] and not perf["comparisons"]["pairs"]
                and not perf["comparisons"]["targets"] and not (directory / "pairs.csv").exists()
                and not (directory / "targets.csv").exists(), "unexpected CI measurements")
        for key in ("performance.csv", "samples.csv"):
            require(len((directory / key).read_text().splitlines()) == 1, "unexpected CI sample rows")
    actual = {f"raw/{key}": info["sha256"] for key, info in perf["inputs"].items()}
    require(actual == {key: value for key, value in report["input_sha256"].items() if key.startswith("raw/")},
            "unaccounted measurements")
    require(input_hashes(directory) == report["input_sha256"], "raw data or inventory changed")
    require(report["payload_bytes"] == payload_sizes(directory, report["artifacts"]), "changed installed sizes")
    verify_scans(directory, report["kind"])
    network.verify(directory, report)
    verify_rebuild(directory, report)
    collection.check(directory, report)
    verify_derived(directory, report, perf)
    hashes = "".join(f"{r['sha256']}  {r['file']}\n" for r in report["artifacts"])
    require((directory / "checksums.sha256").read_text() == hashes, "checksum mismatch")
    if artifacts:
        require(packages(artifacts, report["versions"]) == report["artifacts"], "changed release bytes")
    for path in directory.rglob("*"):
        require(not path.is_symlink(), "linked report file")
        if path.is_file():
            if path.suffix == ".json":
                checked_json(path.read_text())
            else:
                public(path.read_text())
    print("PASS:", directory.name, len(report["artifacts"]), "artifacts;", len(report["tests"]), "test records")


def build(inputs, artifacts, output):
    path = inputs / "evidence.json"
    require(not inputs.is_symlink() and path.is_file() and not path.is_symlink(), "linked evidence")
    evidence = checked_json(path.read_text())
    target = versions()
    validate(evidence, target)
    require(input_hashes(inputs) == evidence.get("input_sha256"), "evidence bytes differ from reviewed inputs")
    collection.check(inputs, evidence)
    state = source()
    require(evidence.get("source_sha256") == state["source_sha256"], "the reviewed source tree changed")
    finding_sources(evidence["findings"], state["inventory"], ROOT)
    if evidence["kind"] == "ci":
        validate_workflow(evidence["workflow"], state)
    else:
        import record
        require(record.snapshot() == evidence["collection"]["run"]["files"], "different benchmark source tree")
    files = packages(artifacts, target)
    complete(files, target)
    receipts(inputs, files)
    output.mkdir(exist_ok=True, parents=True)
    dest = output / f"{target['version']}-{target['build']}"
    require(not os.path.lexists(dest), "a report with this version/build already exists")
    with tempfile.TemporaryDirectory(dir=output, prefix=".flow-report-") as work:
        stage = Path(work) / dest.name
        stage.mkdir()
        (stage / "inventories").mkdir()
        bom = combined_bom(inputs / "inventories", target, files, stage / "inventories")
        for key in evidence["input_sha256"]:
            if key.startswith("supporting/"):
                (stage / "supporting").mkdir(exist_ok=True)
                raw = (inputs / key).read_bytes().decode("utf-8")
                require(isinstance(checked_json(raw), (list, dict)), "invalid supplemental evidence")
                write(stage / key, raw)
        data = calculate((inputs / "raw").glob("*.json"), stage, evidence)
        require(input_hashes(inputs) == evidence["input_sha256"], "evidence changed during generation")
        empty = {"versions": target}
        report = {**evidence, "source": state, "artifacts": files, "view_sha256": view_digest(render(empty), empty),
                  "payload_bytes": payload_sizes(stage, files),
                  "components": len(bom["components"]) - len(files)}
        report["supplementary"] = supplement.build(stage, stage, report)
        if report["kind"] == "local":
            documents = {name: (ROOT / name).read_bytes().decode("utf-8") for name in guide.INPUTS}
            report["guides"] = guide.compile_guides(documents, state["inventory"])
            write(stage / "guide-sources.json", public(encode(documents)))
        report["audit_sha256"] = {}
        for language, name in (("ru", "security-audit.md"), ("en", "security-audit.en.md")):
            write(stage / name, audit(report, language))
            report["audit_sha256"][language] = sha(stage / name)
        for name, value in (("report", report), ("test-results", report["tests"]),
                            ("compatibility", report["compatibility"]), ("performance", data),
                            ("sbom.cdx", bom), ("findings", report["findings"])):
            write(stage / f"{name}.json", public(encode(value)))
        write(stage / "checksums.sha256", "".join(f"{a['sha256']}  {a['file']}\n" for a in files))
        write(stage / "index.html", render(view_model(report, data)))
        write(stage / "report-files.sha256", manifest(stage))
        verify(stage, artifacts)
        require(source() == state, "the source tree changed during generation")
        # mkdir is the reservation. No concurrent builder can reuse the same version.
        dest.mkdir()
        for item in stage.iterdir():
            item.rename(dest / item.name)
    return dest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--artifacts", type=Path)
    parser.add_argument("--reports", type=Path, default=ROOT / "Docs/reports")
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--source", action="store_true")
    parser.add_argument("--sources", type=Path, help="verify archived source files and executable modes against a tree")
    args = parser.parse_args()
    if args.source:
        summary = source()
        del summary["inventory"]
        print(encode(summary))
    elif args.verify:
        verify(args.verify, args.artifacts, args.sources)
    elif args.inputs and args.artifacts:
        print(build(args.inputs, args.artifacts, args.reports))
    else:
        parser.error("pass --inputs and --artifacts or --verify")
