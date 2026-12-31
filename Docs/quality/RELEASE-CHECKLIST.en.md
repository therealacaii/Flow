# Verify a Flow release

[Русский](RELEASE-CHECKLIST.md) · [Threat model](../security/THREAT-MODEL.en.md) · [Private report](../security/RESPONSIBLE-DISCLOSURE.en.md)

Use one checklist per commit. For each file, record its name, SHA-256, version, build, OS, architecture and a link to sanitized evidence. Mark skipped checks and explain why.

## 1. Provenance and contents

- [ ] Match the commit to the reviewed source and the version to [Info.plist](../../Packaging/Info.plist) or [Cargo.toml](../../Cargo.toml). After final packaging, compare each SHA-256 with a trusted manifest. A checksum beside the download alone cannot identify the publisher.
- [ ] For each [DMG](../../Scripts/package-release.sh), check the image, version, architecture, app and helper signatures with [verify-dmg.sh](../../Scripts/qa/verify-dmg.sh) in `--static` mode. Check the signing identity separately. Ad Hoc does not identify the publisher. For Developer ID, verify the expected Team ID, trust chain and Gatekeeper assessment. Claim notarization only with Apple confirmation.
- [ ] Check the version and architecture of each [DEB and RPM](../../Packaging/linux/package.py). Keep unsigned packages in an isolated lab. For distribution, verify the package signature or a signed manifest covering its SHA-256 against a previously authenticated key. `rpm -K --nosignature` skips signature verification.
- [ ] Confirm recipients can obtain complete corresponding source for GPL components, including changes, dependencies and build scripts. Verify a build from that material for [Mac](../../Scripts/prepare-vpn-engine.sh) and [Linux](../../linux/engines/build.sh). Compare licenses and the software bill of materials (SBOM) with the payload: `Contents/Resources/VPNEngine/*-Go.cdx.json` on Mac and [sbom.cdx.json](../../Packaging/linux/notices.py) in Linux packages. Record components outside their coverage.
- [ ] Check [dependencies](../security/DEPENDENCIES.en.md) against current databases. For each match, identify the affected builds, reachability evidence and disposition. Record tool versions, database dates, warnings and exceptions. Review prebuilt third-party binaries separately.
- [ ] Verify digests after signing and notarization. Check provenance for all files, including the report and SBOM. For GitHub attestations use the commit SHA and trusted workflow path. Verify all sixteen Linux packages and both DMGs separately from the report archive.

## 2. Behavior and security

- [ ] Test a clean install and upgrades from the previous and oldest supported versions. Using test data, compare profiles, rules, history and access to secrets after restart. Verify restoration from backup. The [Mac](../../Scripts/qa/upgrade-mac.py) and [Linux](../../linux/integration/upgrade.py) fixtures cover specific migrations.
- [ ] Record results for each claimed OS and architecture pair: minimum and current macOS on Apple Silicon and Intel, and supported Linux distribution versions on arm64 and x86_64. Supplement [container checks](../../linux/integration/matrix.sh) with physical tests on each target device: boot, login, sleep, wake and network changes.
- [ ] In an isolated lab, test permission denial, local proxy and TUN separately. With protection enabled, test engine failure using the [Mac](../../Scripts/qa/kill-switch-darwin.md) or [Linux](../../linux/integration/tunnel.py) scenario. At an independent endpoint, compare IPv4, IPv6 and DNS observations with the mode’s rules. After a normal disconnect, compare routes, DNS and filters with the baseline.
- [ ] Test the entire claimed protection interval, including authorization. Record traffic before installation, with the filter active and after its loss separately. A status change cannot confirm that blocking resumed. A missing control packet leaves the result inconclusive.
- [ ] For `FLOW-06`, [repeat the Debian 13 trial](../security/NETWORK-SAFETY.en.md#how-the-interval-was-measured) with an independent observer and a delayed response to the permission prompt. Record the times of the request, polkit decision, filter installation and packet arrival. If traffic went direct before filtering, a zero exit code cannot satisfy the strict criterion.
- [ ] For `FLOW-04`, compare quota usage before and after a crash, incomplete restoration and rollback to an older copy using test stores. For `FLOW-22`, repeat the [process churn test](TESTING.en.md#additional) on both architectures. Check delivery and committed usage separately for every refusal.
- [ ] For `FLOW-13`, verify the signed app and XPC service together on an isolated Mac. After approving Redirector, compare the command, the actual route of test traffic and the state after shutdown. A successful socket write cannot confirm that the provider applied the command.
- [ ] Check Traffic on both platforms, all five periods, midnight transitions, history gaps and rule preview. Repeat cancellation during saves and engine restarts. Check keyboard navigation, screen readers, light and dark modes, the smallest window and two displays.
- [ ] Repeat the [resource comparison](PERFORMANCE.en.md) with equivalent write durability. Separate single-stream quota costs, UDP latency and delayed replies, continuous transfer throughput and [power use](TESTING.en.md#power). Report missed targets alongside the results. Recheck QEMU and Rosetta observations on hardware.

## 3. Owner decision

- [ ] Review GitHub Actions, CodeQL and secret scanning results for the exact commit. Check which jobs ran. For a manually requested draft, supply the exact version, confirm a unique build number and verify all 21 assets: 18 installers, checksums, the SBOM and the report.
- [ ] Open the [report](../reports/README.en.md) offline in both languages. Compare the raw JSON and tables. Follow a finding to its test record. Exclude personal data and confidential audit attachments. Record who reviewed the code and include a separate external assessment if available.
- [ ] For stable 3.0, request an [independent review](../security/RESPONSIBLE-DISCLOSURE.en.md#suggested-independent-audit). Compare the audited versions, hashes and modes with the support claims. For each serious issue, request retest results on the corrected build.

**Stop the release** if required evidence is missing, signatures, hashes or contents differ from expectations, GPL source is missing, data is lost, traffic or secrets leak, network recovery fails or a serious risk remains open. After a fix, repeat affected checks on the new files.

A signature cannot establish runtime safety. Merging into `main` and passing checks do not authorize publication. The owner must separately approve the exact files and SHA-256 values.
