# Flow build reports

[Русский](README.md) · [Build verification](../quality/REPRODUCIBLE-BUILDS.en.md) · [Security policy](../../SECURITY.en.md)

## Public release 2.7.2 (59)

[v2.7.2](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) includes Flow 2.7.2 (59) for macOS 15 or later and experimental Linux 0.1.0-2 packages for isolated testing only. Both GitHub Actions runs, [build and checks](https://github.com/therealacaii/Flow/actions/runs/53206498870) and [publication](https://github.com/therealacaii/Flow/actions/runs/53215698820), used commit `be2a1c671b3e789ba5e8da1badc39681532d8265`.

Extract [Flow-report-2.7.2-59.zip](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-report-2.7.2-59.zip) and open `2.7.2-59/index.html`. The `source/` folder contains the release source tree and historical reports. Use the [release SHA-256 manifest](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256) to verify installers and the [SBOM](https://github.com/therealacaii/Flow/releases/download/v2.7.2/sbom.cdx.json) to review components.

## Local candidate 2.7.2 (58)

| macOS | Linux | Scope | Files |
|---|---|---|---|
| 2.7.2 (58) | 0.1.0-2 | Local candidates, internal checks, no external audit | [HTML](2.7.2-58/index.html#en-overview) · [Audit](2.7.2-58/security-audit.en.md) · [Tests](2.7.2-58/test-results.json) · [Performance](2.7.2-58/performance.csv) · [SBOM](2.7.2-58/sbom.cdx.json) · [SHA-256](2.7.2-58/checksums.sha256) |

Measurements and internal audit findings apply only to the files in the build 58 manifest. The automated Actions report for build 59 excludes those measurements and findings.

Historical reports in Russian: [2.7.1 audit and prototypes](../Flow-Audit-2026-12-30/Flow-Audit.md), [2.5.21 review](../Проверка%20замечаний%20ревью%202.5.21.md), [2.5.13 fixes](../archive/fixes-2.5.13.md), [2.5.12 audit](../archive/audit-2.5.12.md), [2.5.12 conclusions](../archive/review-2.5.12.md), [2.4.0 audit](../archive/audit-2.4.0.md). Earlier reports have been edited for public distribution.

**Public edition of build 58.** The HTML viewer restricts link targets. Only the viewer, `view_sha256` and the file manifest changed. Measurements, test results and findings are unchanged. The [original ZIP](../archive/Flow-report-2.7.2-58.zip) is retained for comparison, SHA-256 `0f83e0e6d0b2d7e4e680c3c1c817ae51b81a714c3ba8386fb9cb30effe5709d9`. Use the public edition for viewing.

## Open a report

To review the local tests, copy the `2.7.2-58` directory and open `index.html` locally. GitHub may show its source code. The HTML embeds the data for filters and charts. Keep the adjacent files to follow links to individual JSON and CSV records.

Select a platform name to see coverage limits. Each finding links to tests with conditions, observations, limitations and reproduction steps. Choose a chart and select “View samples”. The Measurements section separates regressions against the previous version from missed targets. Language and theme changes require no network. Printing expands the records on the current filtered pages.

In Checks, choose “Run → Linux: main run” to see only the candidate’s 132 original scenarios. Choose “Linux: repeats” for follow-up results. Open a record to follow its link to the related attempt. The [raw observations](2.7.2-58/supporting/linux-scenarios.json) keep command exit status, TAP controls and network restoration separate. [Verification](../../Scripts/reports/network.py) reconciles scenarios, outcomes and package digests.

“Linux: filter checks” shows another 29 tests. One command returned 0 even though TAP saw LLMNR before filter installation. Choose “Partial” to open this record. “Earlier trials” includes the [previous build](2.7.2-58/supporting/earlier-06.json) with the same Linux version and different `flowd` digests. Compare it with the candidate separately.

In “Linux: repeats”, three repeats of the same Debian case also have a “Partial” result. Use “Linux: TCP handoff” to compare the client with and without Flow installed. Clear the filters and search for `tcp-client-` to see all 20 trials, including three on the previous build. The [raw handoff records](2.7.2-58/supporting/client-controls.json) include child exit codes for the crashes. The original interrupted DEB checks did not capture them.

Under “Interrupted measurements”, open [attempt 17](2.7.2-58/index.html#en-label-test-attempt-17-arm64-old-stream). This failure occurred during the Linux baseline test. Follow “Completed measurement” to the retry of that workload. Only the complete measurement contributes to summaries and percentiles. The original failure JSON is retained separately.

In Data and access, choose one of seven diagrams. Solid arrows trace traffic. Dotted arrows show commands and metadata. Expand “Mermaid source” to inspect the diagram. Below it, select a privacy policy section. Printing includes the selected diagram and policy section. Verification compares the [original documents in both languages](2.7.2-58/guide-sources.json) with `source.inventory`. Automated CI reports do not inherit these local audit documents.

## Verify the files

The following commands verify the local build 58 report. Run the first command from the repository root with Python 3.11 or later. The second requires the build 58 source snapshot and `FLOW_ARTIFACTS` pointing to its package directory. For build 59, see [release download verification](../quality/REPRODUCIBLE-BUILDS.en.md).

```bash
python3 -B Scripts/reports/generate.py --verify Docs/reports/2.7.2-58
python3 -B Scripts/reports/generate.py --verify Docs/reports/2.7.2-58 --artifacts "$FLOW_ARTIFACTS" --sources .
```

`report-files.sha256` covers every file in the report directory except itself. `checksums.sha256` covers the installers. Verification recalculates statistics, comparisons and CSV files from the raw JSON, rebuilds the combined SBOM and checks the data embedded in HTML. Agreement with the reference does not identify the publisher. Verify a signature or attestation from a trusted source.

`--sources .` checks the matching source snapshot. If the working tree has changed, run this command from `review` in the full kit. To verify all registered reports without Git history, run `python3 -B Scripts/reports/history.py --require-version 2.7.2-58`. It fails if the selected build directory is missing.

After verifying the report, compare both versions of the [performance tables](../quality/PERFORMANCE.en.md) with it. In the complete kit, run this command from `review`:

```bash
python3 -B Scripts/security/summary_tables.py Docs/reports/2.7.2-58
```

Expect `117 rows, 415 measurement cells` per language. The [script](../../Scripts/security/summary_tables.py) checks row labels, column headings with units, version order and rounded values across 19 tables. Review the commentary and conclusions separately. This check covers tables only.

## Prepare the next report

1. Start with a fresh directory and the exact package set. Record versions in [Info.plist](../../Packaging/Info.plist) and [Cargo.toml](../../Cargo.toml). Increment the build number for a new candidate. Start a separate run whenever binaries change.
2. Collect evidence using the [testing guide](../quality/TESTING.en.md). Remove private data, logs and keys before placing files in a shareable directory. Obtain SHA-256 digests from the tested kit. Check architectures, inventories and advisory database dates.
3. Put reviewed `evidence.json`, `artifacts.sha256` and `inventories/{mac-arm64,mac-x86_64,linux-arm64,linux-amd64}.cdx.json` in `INPUTS`. For a local report, copy `raw/` from the [full run](../quality/TESTING.en.md#measure) and assign the contents of `collection.json` to the `collection` field. Include the [Linux benchmark build receipt](2.7.2-58/supporting/linux-benchmarks.json) and [scanner results](2.7.2-58/supporting/scans.json) for these exact files in `supporting/`. See the [build 58 report](2.7.2-58/report.json) for example fields. The generator supplies `source`, `artifacts`, `payload_bytes`, `components`, `view_sha256`, `audit_sha256`, `guides` and `supplementary`.
4. Check `source_sha256` against the first command below. It reports the base commit, working-tree changes, included paths and file count. Set `input_sha256` to the reviewed hashes of all inventory files, raw and supplemental JSON records by relative name. Investigate discrepancies before changing any recorded digest.
5. Create a fresh report and verify it against the kit. The owner separately approves any publication.

To refresh the tables from a verified `mac-linux-v1` draft, pass a new directory to `--out`. The script saves two updated copies and leaves the original files unchanged. If versions or columns have changed, update the headings and table format first. After applying reviewed rows and revising the conclusions, recalculate `source_sha256` and rebuild in a fresh directory. Register only the final edition.

```bash
python3 -B Scripts/security/summary_tables.py "$DRAFT/$VERSION-$BUILD" --out "$NEW_TABLES"
```

For `Verified`, give the `platform`, `arch` and relevant test IDs in `tests`. Each linked record needs the same OS and architecture, a nonempty `environment`, `result: pass`, `physical: true` and `emulated: false`. Container, emulator, prototype and older build results cannot establish this status. See [compatibility levels](../quality/COMPATIBILITY.en.md).

For each item in `collection.other_attempts`, include a `fail` test record with `series: measurement-attempts`, the matching `attempt`, workload name in `measurement`, `started_utc`, duration in `seconds` and the command exit code. Use `source` for the [original failure JSON](../quality/TESTING.en.md#measure) when available. Set `completed_as` to the test ID for the subsequent successful run of that exact workload.

```bash
python3 -B Scripts/reports/generate.py --source
python3 -B Scripts/reports/generate.py --inputs "$INPUTS" --artifacts "$FLOW_ARTIFACTS" --reports "$REPORTS"
python3 -B Scripts/reports/generate.py --verify "$REPORTS/$VERSION-$BUILD" --artifacts "$FLOW_ARTIFACTS"
```

The [generator](../../Scripts/reports/generate.py) rejects missing packages, changes to reviewed inputs and attempts to reuse a version and build directory. The [collection check](../../Scripts/reports/collection.py) for `mac-linux-v1` requires 54 raw JSON files, matching hashes, successful exits and sequential execution. This profile describes the Apple silicon, Rosetta and Colima/QEMU lab. Define a separate profile for a different configuration.

In the [manual workflow](../../.github/workflows/check.yml), the [CI collector](../../Scripts/reports/ci.py) requires a matching commit, branch, run ID and six successful job results from `needs`. A registered version and build pair cannot be reused for a new draft. For example, once the local `2.7.2-58` report enters the registry, the next build needs a new number.

The collector reports file verification, leaves measurements empty and carries no previous audit conclusions forward. Before distribution, compare `workflow` with the exact attempt in GitHub and verify the archive attestation. Local checks cannot establish the origin of environment variables. [Long-running benchmarks](../../.github/workflows/performance.yml) run separately. The [history check](../../Scripts/reports/history.py) compares existing directories with the PR base, the previous push revision or the first parent on manual dispatch.

The Linux job [checks 16 JSON files](../../Scripts/reports/runner.py) against a single image, runner architecture, commit, DEB, executables and scripts. Twelve cover candidate measurements. Four cover XHTTP, late UDP responses, history and short connections. GTK and SQLite use separate benchmark programs. `runner.json` and `samples.sha256` describe that job only. Single-architecture native CI runs stay separate from the local comparison study.
