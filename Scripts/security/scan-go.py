#!/usr/bin/env python3
"""Scan Go executables without executing them. Keep one result per advisory and level."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def decode(stream):
    parser = json.JSONDecoder()
    offset = 0
    while offset < len(stream):
        if stream[offset].isspace():
            offset += 1
            continue
        value, offset = parser.raw_decode(stream, offset)
        yield value


def summarize(stream, binary):
    levels = ("module", "package", "function")
    results = {level: set() for level in levels}
    config, sbom = None, None
    for event in decode(stream):
        if "config" in event:
            config = event["config"]
        if "SBOM" in event:
            sbom = event["SBOM"]
        if "finding" not in event:
            continue
        item = event["finding"]
        if not re.fullmatch(r"GO-[0-9]{4}-[0-9]+", item["osv"]):
            raise ValueError("unrecognized advisory")
        frame = item["trace"][0]
        for level in levels:
            if frame.get(level):
                results[level].add(item["osv"])
    if not (config and config.get("scan_mode") == "binary" and config.get("scan_level") == "symbol"
            and sbom and sbom.get("go_version") and sbom.get("modules")
            and config.get("db_last_modified")):
        raise ValueError("incomplete govulncheck output")
    return {
        "executable": binary.name, "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "tool": config["scanner_name"], "version": config["scanner_version"],
        "db_updated": config["db_last_modified"], "go": sbom["go_version"],
        "modules": len(sbom["modules"]),
        "symbol_matches": sorted(results["function"]),
        "package_only": sorted(results["package"] - results["function"]),
        "module_only": sorted(results["module"] - results["package"] - results["function"]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--db", default="https://vuln.go.dev")
    parser.add_argument("--scanner", default="govulncheck")
    parser.add_argument("--from-json", action="store_true", help="recheck existing adjacent .scan.json files")
    opts = parser.parse_args()
    reports = []
    for name in ("sing-box", "xray"):
        binary = opts.directory / name
        if binary.is_symlink() or not binary.is_file():
            raise SystemExit("Missing or unsafe binary")
        if opts.from_json:
            data = binary.with_suffix(".scan.json").read_text()
        else:
            data = subprocess.check_output(
                [opts.scanner, "-db", opts.db, "-format", "json", "-mode", "binary", str(binary)],
                text=True, timeout=300)
        report = summarize(data, binary)
        reports.append(report)
        print(name, report["go"], len(report["symbol_matches"]), "symbol advisories;",
              len(report["package_only"]), "package only;", len(report["module_only"]), "module only")
    with opts.output.open("x", encoding="utf-8") as file:
        json.dump(reports, file, indent=2)
        file.write("\n")
    # govulncheck in JSON mode exits successfully even when it reports matches.
    return int(any(r["symbol_matches"] for r in reports))


if __name__ == "__main__":
    raise SystemExit(main())
