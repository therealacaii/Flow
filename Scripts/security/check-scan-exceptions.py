#!/usr/bin/env python3
"""Verify that the reviewed Xray checksums do not exempt a file, line or unrelated value."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / ".gitleaks.toml"
EDITION = "2.7.2-58"
REVIEWED = "26681ebfdff2ccd5538de5b2d400f166859e8e85efca3f8e68217be81d715486"


def reviewed(text):
    group = text.partition('targetRules = ["jfrog-identity-token"]')[2].partition("[[allowlists]]")[0]
    rules = group.partition("regexes = [")[2]
    pairs = []
    for expr in re.findall(r"'''(\^[^\n]+?\$)'''", rules):
        key = expr[1:].partition('"')[0].replace(r"\.", ".")
        pairs.extend((key, digest) for digest in re.findall(r"[a-f0-9]{64}", expr))
    marker = hashlib.sha256(json.dumps(sorted(pairs), separators=(",", ":")).encode()).hexdigest()
    if marker != REVIEWED:
        raise ValueError("review the exact Xray field and checksum pairs")
    return pairs


def main():
    pairs = reviewed(CONFIG.read_text())
    changed = [(key, ("a" if h[0] != "a" else "b") + h[1:]) for key, h in pairs]
    other_keys = [("XrayBridge.swift" if key == "xray" else "xray", h) for key, h in pairs]
    sample = hashlib.sha256(b"Flow synthetic negative control for the Xray path rule").hexdigest()
    with tempfile.TemporaryDirectory(prefix="flow-scan-test-") as work:
        base = Path(work)
        report = base / "Docs" / "reports" / EDITION
        (report / "raw").mkdir(parents=True)
        expected = Counter()
        for path, values in ((report / "report.json", pairs), (report / "test-results.json", changed),
                             (report / "raw/other.json", other_keys), (base / "outside.json", pairs),
                             (report.parent / "another-build/report.json", pairs)):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("[\n" + ",\n".join(json.dumps({key: h}) for key, h in values) + "\n]")
            if path != report / "report.json":
                expected.update((str(path.relative_to(base)), n) for n in range(2, 2 + len(values)))
        # A match exception must not exempt another value on the same line.
        (report / "index.html").write_text(json.dumps([{"xray": pairs[0][1]}, {"xray": sample}]))
        expected[(f"Docs/reports/{EDITION}/index.html", 1)] += 1
        result = subprocess.run(["gitleaks", "dir", "--config", CONFIG, "--redact=100",
                                 "--no-banner", "--no-color", "--report-format", "json", "--report-path", "-", "."],
                                cwd=base, capture_output=True, timeout=30)
        rows = json.loads(result.stdout or b"[]") or []
        if (result.returncode != 1 or any(r["RuleID"] != "jfrog-identity-token" for r in rows)
                or Counter((r["File"], r["StartLine"]) for r in rows) != expected):
            raise ValueError("secret scan exceptions covered an unreviewed value or location")
    print(f"PASS: {len(pairs)} reviewed digests accepted; {len(rows)} unapproved matches flagged")


if __name__ == "__main__":
    main()
