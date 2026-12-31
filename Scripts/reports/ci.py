#!/usr/bin/env python3
"""Collect a fresh CI report. Never carry the previous build's audit or measurements forward."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

import generate

REGISTRY = generate.ROOT / "Docs/reports"


def pair(ru, en):
    return {"ru": ru, "en": en}


def workflow(state, version, run_id):
    env = os.environ
    generate.require(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_RUN_ID") == run_id,
                     "run this collector in the release report job")
    needs = json.loads(env["FLOW_JOB_RESULTS"])
    generate.require(needs["macos"]["outputs"]["version"] == version["version"], "incorrect job version")
    context = dict(id=run_id, attempt=env["GITHUB_RUN_ATTEMPT"], repository=env["GITHUB_REPOSITORY"],
                   sha=env["GITHUB_SHA"], workflow_sha=env["FLOW_WORKFLOW_SHA"], ref=env["GITHUB_REF"],
                   event=env["GITHUB_EVENT_NAME"], workflow=env["GITHUB_WORKFLOW_REF"],
                   results={key: row["result"] for key, row in needs.items()})
    generate.validate_workflow(context, state)
    return context


def collect(artifacts, inputs, run_id):
    version = generate.versions()
    state = generate.source()
    generate.require(not state["dirty"], "CI requires a clean source checkout")
    generate.require(re.fullmatch(r"[1-9][0-9]+", run_id), "invalid workflow run ID")
    context = workflow(state, version, run_id)
    reserved = REGISTRY / (version["version"] + "-" + version["build"])
    generate.require(not os.path.lexists(reserved), "this build already has a registered report; use a new build number")
    link = f"https://github.com/{context['repository']}/actions/runs/{run_id}/attempts/{context['attempt']}"
    inputs.mkdir(mode=0o700, parents=True, exist_ok=False)
    receipts = []
    tests, compatibility = [], []
    dest = inputs / "inventories"
    dest.mkdir()
    support = inputs / "supporting"
    support.mkdir()
    audits = []
    for folder, product, cpu, count in (("flow-dmg", "mac", "arm64", 1), ("flow-dmg-intel", "mac", "x86_64", 1),
                                        ("flow-linux-arm64", "linux", "arm64", 8),
                                        ("flow-linux-amd64", "linux", "amd64", 8)):
        base = artifacts / folder
        files = generate.packages(base, version)
        name = f"{product}-{cpu}"
        platform, arch = ("macOS" if product == "mac" else "Linux"), ("x86_64" if cpu == "amd64" else cpu)
        generate.require(len(files) == count and all(f["platform"] == platform and f["arch"] == arch for f in files),
                         "missing CI package or incorrect target")
        sums = (base / f"hashes-{cpu}.sha256").read_text().splitlines()
        generate.require(len(sums) == count and
                         {Path(row.split()[1]).name: row.split()[0] for row in sums} ==
                         {f["name"]: f["sha256"] for f in files}, "CI package digest mismatch")
        receipts += sums
        report = base / f"{name}.cdx.json"
        bom = generate.inventory.validate(generate.inventory.inventory(report))
        shutil.copyfile(report, dest / report.name)
        scan_file = base / f"go-{cpu}.json"
        scan = generate.checked_json(scan_file.read_text())
        generate.check_scan(bom, scan)
        shutil.copyfile(scan_file, support / f"go-{name}.json")
        audits.extend(scan)
        tests.append(dict(id=name, title=pair("Проверка файлов из CI", "CI artifact verification"),
                          platform=platform, arch=arch, method="Scripts/reports/ci.py", exit=0, result="pass",
                          expected=pair("Состав, архитектура и SHA-256 совпадают с ведомостями заданий.",
                                        "File set, architecture and SHA-256 match the job manifests."),
                          observed=pair("Суммы файлов совпали. Хеши движков в результатах сканирования совпали с SBOM.",
                                        "Package hashes matched. The scanned engine hashes matched the SBOM."),
                          limits=pair("Результаты заданий переданы GitHub Actions. Подлинность запуска и тесты на устройствах требуют отдельной проверки.",
                                      "Job results come from GitHub Actions. Verify the run origin and physical devices separately."),
                          reproduce=".github/workflows/" + ("linux.yml" if product == "linux" else "check.yml"),
                          checks=[link, "SHA-256: " + str(count), "govulncheck: 0 symbol advisories",
                                  *(f"{r['executable']}: {r['go']}, DB {r['db_updated']}, "
                                    f"package only {len(r['package_only'])}, module only {len(r['module_only'])}"
                                    for r in scan)]))
        status = "Container tested" if product == "linux" else ("Emulated" if arch == "x86_64" else "Partial")
        scope = pair("Протокол CI: ", "CI run: ")
        compatibility.append(dict(id=name, title=f"{platform} {arch}", status=status, overview=True,
                                  emulated=status == "Emulated", container=product == "linux", tests=[name],
                                  note=pair("Проверки CI, без квалификации устройств", "CI checks without device qualification"),
                                  scope=pair(scope["ru"] + link, scope["en"] + link)))
    changes = subprocess.check_output(["git", "log", "-1", "--format=%s"], cwd=generate.ROOT, text=True).strip()
    evidence = dict(schema=1, kind="ci", versions=version, workflow=context, source_sha256=state["source_sha256"],
                    input_sha256=generate.input_hashes(inputs),
                    date=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), tests=tests,
                    compatibility=compatibility, findings=[], changes=[changes],
                     verdict=pair("Файлы из CI сверены с ведомостями. Проверьте запуск в GitHub и аттестацию архива перед использованием.",
                                  "CI artifacts match their manifests. Verify the GitHub run and archive attestation before use."),
                    review=pair("Ревью безопасности в этот автоматический отчёт не входит.",
                                "This automatic report includes no security review."),
                    distribution=pair("Сверьте SHA-256 с доверенной ведомостью и отдельно проверьте подпись.",
                                      "Compare SHA-256 with a trusted manifest and verify the signature separately."),
                    limitations=[pair("Нет внешнего аудита и подтверждения на физических системах Linux и Intel Mac.",
                                      "No external audit or physical Linux and Intel Mac qualification.")],
                    observations=[pair("Для этого запуска замеров нет.", "No measurements were collected for this run.")],
                    tools={"GitHub Actions": run_id,
                           **{key: ", ".join(sorted({row[field] for row in audits}))
                              for key, field in (("govulncheck", "version"), ("Go", "go"), ("Go DB", "db_updated"))}})
    generate.write(inputs / "evidence.json", generate.encode(evidence))
    generate.write(inputs / "artifacts.sha256", "\n".join(receipts) + "\n")


def prepare(artifacts, work, run_id):
    collect(artifacts, work / "inputs", run_id)
    # GitHub Release assets use a flat namespace. Match those exact names in
    # checksums.sha256 even though Actions downloads one directory per job.
    verified = work / "verified"
    verified.mkdir()
    for row in generate.packages(artifacts, generate.versions()):
        os.link(artifacts / row["file"], verified / row["name"])
    result = generate.build(work / "inputs", verified, work / "reports")
    release = work / "review"
    release.mkdir()
    for name in ("checksums.sha256", "sbom.cdx.json"):
        shutil.copyfile(result / name, release / name)
    shutil.make_archive(str(release / ("Flow-report-" + result.name)), "zip", result.parent, result.name)
    return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("artifacts", type=Path)
    cli.add_argument("work", type=Path)
    cli.add_argument("run_id")
    args = cli.parse_args()
    prepare(args.artifacts, args.work, args.run_id)
