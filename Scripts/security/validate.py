#!/usr/bin/env python3
"""Fail closed on unpinned inputs, unsafe workflow triggers and broken local references."""
import json
from collections import Counter
from pathlib import Path
import re
import sys
import unicodedata
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
SHA = re.compile(r"[0-9a-f]{40}")


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def workflow(text, name):
    check("pull_request_target" not in text and "secrets: inherit" not in text, name + ": privileged trigger")
    check("persist-credentials: true" not in text and "write-all" not in text, name + ": excessive grant")
    check(re.search(r"(?m)^permissions:\s*\n  contents: read$", text), name + ": require read-only default")
    for action in re.findall(r"(?m)^\s*(?:-\s*)?uses:\s*([^\s#]+)", text):
        if action.startswith("./.github/workflows/"):
            check(re.fullmatch(r"\./\.github/workflows/[a-z0-9-]+\.ya?ml", action)
                  and (ROOT / action).is_file(), "invalid local workflow")
        else:
            owner, _, pin = action.rpartition("@")
            check("/" in owner and SHA.fullmatch(pin), name + ": unpinned external action")
    if "contents: write" in text:
        check(name == "check.yml", "unexpected repository write access")
        build, separator, publish = text.partition("\n  publish:\n")
        release = build.split("\n  release:\n")
        check(len(release) == 2 and "contents: write" not in release[0] and
              "github.event_name == 'workflow_dispatch'" in release[1] and
              "github.ref == 'refs/heads/main'" in release[1] and
              "inputs.draft_version == needs.macos.outputs.version" in release[1] and
               "--draft=false" not in release[1] and "--clobber" not in release[1],
               "the release job requires explicit approval and immutable files")
        check("draft=false" not in build and "--clobber" not in text, "unexpected release modification")
        if separator:
            gate, steps, body = publish.partition("    steps:\n")
            check(steps and "github.event_name == 'workflow_dispatch'" in gate and
                  "github.ref == 'refs/heads/main'" in gate and "inputs.publish_digest != ''" in gate and
                  "APPROVED: ${{ inputs.publish_digest }}" in body and "gh attestation verify" in body and
                  'echo "$APPROVED  manifest" | sha256sum --strict -c -' in body and
                  body.count("draft=false") == 1 and
                  'check_draft\n          gh api --method PATCH "repos/$GH_REPO/releases/$id" -F draft=false' in body,
                  "publication requires the approved draft manifest and exact main commit")


def inputs():
    for file in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
        workflow(file.read_text(), file.name)
    for image in re.findall(r"(?m)^(?:FROM |ARG DEB_SYSTEM=)(\S+)", (ROOT / "linux/Dockerfile").read_text()):
        check(image in {"toolchain", "builder", "test", "scratch", "${DEB_SYSTEM}"} or
              re.fullmatch(r"[a-z0-9./:_-]+@sha256:[0-9a-f]{64}", image), "unverified base image")
    context = (ROOT / ".dockerignore").read_bytes()
    check(context == (ROOT / "linux/Dockerfile.dockerignore").read_bytes(), "Docker context rules differ")
    docker = [v for v in context.decode().splitlines() if v and not v.startswith("#")]
    allowed = {"Cargo.lock", "Cargo.toml", "LICENSE", "contracts/", "contracts/**", "crates/", "crates/**",
               "linux/", "linux/**", "Packaging/", "Packaging/linux/", "Packaging/linux/**"}
    check(docker and docker[0] == "**" and {r[1:] for r in docker if r.startswith("!")} == allowed
          and "Packaging/*" in docker, "unexpected Docker build context")
    for file in ("Backend/requirements.lock", "Scripts/security/requirements.txt"):
        reqs = (ROOT / file).read_text().replace("\\\n", " ").splitlines()
        check(reqs and all(re.fullmatch(r"[\w.-]+==[\w.-]+(?:\s+--hash=sha256:[a-f0-9]{64})+\s*", line)
                           for line in reqs), file + ": missing exact version or SHA-256")
    for file in ("Cargo.lock", "Backend/native/Cargo.lock"):
        crates = (ROOT / file).read_text().split("[[package]]")[1:]
        check(crates, "empty Cargo graph")
        for crate in crates:
            if "\nsource =" in crate:
                check('source = "registry+https://github.com/rust-lang/crates.io-index"' in crate and
                      re.search(r'(?m)^checksum = "[a-f0-9]{64}"$', crate), "unknown Cargo source")
    pins = ROOT / "linux/engines/pins"
    constants = dict(re.findall(r"(?m)^FLOW_([A-Z_]+)=(\S+)$", (pins / "sources.sh").read_text()))
    for prefix, engine in (("SING", "sing-box"), ("XRAY", "xray")):
        version = constants[prefix + "_VERSION"]
        check(re.fullmatch(r"\d+\.\d+\.\d+", version) and SHA.fullmatch(constants[prefix + "_COMMIT"])
              and re.fullmatch("[a-f0-9]{64}", constants[prefix + "_SHA"]), "invalid engine pin")
        check(f'"{engine}": "{version}"' in (ROOT / "Packaging/linux/notices.py").read_text(), "engine version drift")
        manifest = (pins / engine / "go.mod").read_text()
        check(not re.search(r"(?m)^\s*replace\b", manifest), "unreviewed Go replacement")
        check((pins / engine / "go.sum").stat().st_size > 0, "missing Go module verification data")
    check((ROOT / "Docs/Руководство Flow.md").read_bytes() == (ROOT / "Sources/FlowMeter/ru.lproj/FlowHelp.md").read_bytes(),
          "published and bundled guides have diverged")


def anchors(path):
    text = re.sub(r"(?ms)^```.*?^```\s*$", "", path.read_text())
    names = set(re.findall(r'<a\s+id="([^"]+)"', text))
    for heading in re.findall(r"(?m)^#{1,6} +(.+)$", text):
        clean = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", heading)
        name = "".join(c for c in clean.lower() if c in "_- " or unicodedata.category(c)[0] in "LN")
        base = name.replace(" ", "-")
        candidate, suffix = base, 0
        while candidate in names:
            suffix += 1
            candidate = base + "-" + str(suffix)
        names.add(candidate)
    return names


def report_anchors(path):
    """Resolve static sections and the details that the offline report creates on demand."""
    page = path.read_text()
    prefix = '<script type="application/json" id="model">'
    check(page.count(prefix) == 1, "missing build report data")
    model = json.loads(page.split(prefix, 1)[1].split("</script>", 1)[0])
    sections = set(re.findall(r'<section id="([^"]+)"', page))
    if not model.get("guides"):
        sections.discard("dataflow")
    anchors = {name for name in sections}
    for key, tag in (("tests", "test-"), ("compatibility", "platform-"), ("findings", "")):
        anchors.update("label-" + tag + row["id"] for row in model[key])
    return anchors | {"en-" + name for name in anchors}


def links(files):
    count = 0
    problems = []
    reports = {}
    for file in files:
        text = re.sub(r"(?ms)^```.*?^```\s*$", "", file.read_text())
        for href in re.findall(r'(?:\]\(|(?:href|src)=")([^)"\n]+)', text):
            target = urlsplit(href)
            if target.scheme in {"https", "http", "mailto"}:
                continue
            resolved = (file.parent / unquote(target.path)).resolve() if target.path else file.resolve()
            if (target.scheme or target.netloc or not resolved.is_relative_to(ROOT) or not resolved.exists()
                    or (target.fragment and resolved.suffix == ".md"
                        and unquote(target.fragment) not in anchors(resolved))):
                problems.append(f"{file.relative_to(ROOT)}: {href}")
            elif (target.fragment and resolved.name == "index.html"
                  and resolved.parent.parent == ROOT / "Docs/reports"):
                if resolved not in reports:
                    reports[resolved] = report_anchors(resolved)
                if unquote(target.fragment) not in reports[resolved]:
                    problems.append(f"{file.relative_to(ROOT)}: {href}")
            count += 1
    check(not problems, "Invalid local references:\n" + "\n".join(problems[:20]))
    return count


def translations(files):
    pairs = 0
    for path in files:
        if path.name.endswith(".en.md"):
            check(path.with_name(path.name[:-6] + ".md").is_file(), "missing Russian page: " + path.name)
            continue
        translated = path.with_suffix(".en.md")
        check(translated.is_file(), "missing English page: " + path.name)
        ru, en = path.read_text(), translated.read_text()
        check(translated.name in ru and path.name in en, "missing language switch: " + path.name)
        check(ru.count("```mermaid") == en.count("```mermaid"), "diagram count differs: " + path.name)
        if path != ROOT / "README.md":
            commands = re.compile(r"(?ms)^```(?:bash|sh)\n(.*?)^```")
            check(commands.findall(ru) == commands.findall(en), "shell examples differ: " + path.name)
        pairs += 1
    return pairs


def table_rows(text):
    """Data rows in the simple pipe tables used by the build guides."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if not line.startswith("|") or line.startswith("|---") or (
                i + 1 < len(lines) and lines[i + 1].startswith("|---")):
            continue
        yield [cell.strip() for cell in line.strip("|").split("|")]


def performance_numbers(text, language):
    def values(cell):
        cell = re.sub(r"\[([^]]+)\]\([^)]+\)", r"\1", cell).replace("−", "-")
        if language == "ru":
            cell = re.sub(r"(?<!\w)\d{1,3}(?:[\u00a0\u202f ]\d{3})+(?!\d)",
                          lambda m: re.sub(r"\s", "", m[0]), cell)
            cell = re.sub(r"(?<=\d),(?=\d)", ".", cell)
        else:
            cell = re.sub(r"(?<=\d),(?=\d{3}(?:\D|$))", "", cell)
        return re.findall(r"(?<![\w.])[-+]?\d+(?:\.\d+)*", cell)
    return [[values(c) for c in row] for row in table_rows(text) if len(row) >= 3]


def check_outcomes(audit, network, report):
    levels = ("Critical", "High", "Medium", "Low", "Informational")
    statuses = ("fixed", "partial", "open", "documented")
    results = Counter((item["severity"], item["status"]) for item in report["findings"])
    expected = []
    for level in levels:
        counts = [results[level, status] for status in statuses]
        expected.append([level, str(sum(counts)), *map(str, counts)])
    actual = [[row[0], *row[2:]] for row in table_rows(audit) if row[0] in levels]
    check(actual == expected and sum(int(row[1]) for row in actual) == len(report["findings"]),
          "audit severity counts differ from the findings register")
    if "network" in report:
        p = report["network"]["primary"]
        rows = [r for r in table_rows(network) if "supporting/linux-scenarios.json)" in r[0]]
        check(len(rows) == 1 and p["series"] in rows[0][0] and rows[0][1:] == [
            f'{p["zero_exit"]}/{p["count"]}', f'{p["restored"]}/{p["tunnel"]}', f'{p["strict"]}/{p["controls"]}'],
            "network summary differs from the original run")


def published_tables():
    import summary_tables

    numbers, editions = [], set()
    for lang, suffix in (("ru", ".md"), ("en", ".en.md")):
        audit = (ROOT / "Docs/security" / ("SECURITY-AUDIT" + suffix)).read_text()
        network = (ROOT / "Docs/security" / ("NETWORK-SAFETY" + suffix)).read_text()
        perf = (ROOT / "Docs/quality" / ("PERFORMANCE" + suffix)).read_text()
        numbers.append(performance_numbers(perf, lang))
        for document in (audit, network, perf):
            ids = set(re.findall(r"\]\(\.\./reports/(\d+\.\d+\.\d+-\d+)/", document))
            check(len(ids) == 1, "expected a single reviewed build in each guide")
            editions.update(ids)
        check(len(editions) == 1, "report editions differ across guides")
        path = ROOT / "Docs/reports" / next(iter(editions)) / "report.json"
        check(path.is_file() and not path.is_symlink(), "missing report for summary tables")
        check_outcomes(audit, network, json.loads(path.read_bytes()))
    check(numbers[0] and numbers[0] == numbers[1], "translated performance table numbers differ")
    summary_tables.verify(path.parent, ROOT / "Docs/quality")


def main():
    inputs()
    files = [ROOT / (p + ext) for p in ("README", "SECURITY", "PRIVACY", "Docs/traffic-and-vpn", "Docs/build")
             for ext in (".md", ".en.md")]
    for folder in ("Docs/security", "Docs/quality", "linux"):
        files.extend((ROOT / folder).glob("*.md"))
    reports = ROOT / "Docs/reports"
    pairs = translations([*files, reports / "README.md"])
    files.extend(reports.rglob("*.md"))
    published_tables()
    print(f"PASS: workflow and dependency pins, matched guide, {pairs} language pairs, {links(files)} local references")


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        sys.exit(str(error))
