# Flow internal security audit

[Русский](SECURITY-AUDIT.md) · [Findings register](../reports/2.7.2-58/security-audit.en.md) · [JSON](../reports/2.7.2-58/findings.json) · [Changes](SECURITY-CHANGELOG.en.md)

**Decision: isolated testing only.** Linux traffic can go directly to the network before the firewall is installed. The local packages lack authenticated publisher signatures. Live macOS TUN, Developer ID XPC and application of commands by a running Redirector remain unverified. These conditions block a public release recommendation.

Scope: local macOS 2.7.2 (58) and Linux 0.1.0-2 candidates for ARM64 and x86_64. Identification: [source tree and tools](../reports/2.7.2-58/report.json), [installer SHA-256](../reports/2.7.2-58/checksums.sha256), [CycloneDX inventory](../reports/2.7.2-58/sbom.cdx.json). The [2.7.1 study](../Flow-Audit-2026-12-30/Flow-Audit.md) remains separate.

## Reading the ratings

Severity describes the original potential impact using an internal scale without CVSS scores. `fixed` means the identified scenario was corrected with supporting tests. `partial` leaves some risk, `open` requires a decision before release, and `documented` describes a boundary or limitation. Absence of a finding does not establish safety.

| Severity | Criterion | Total | Fixed | Partial | Open | Documented |
|---|---|---:|---:|---:|---:|---:|
| Critical | Direct severe privilege boundary failure or widespread secret exposure | 0 | 0 | 0 | 0 | 0 |
| High | Loss of control over connectivity, data, distribution provenance or a release decision | 14 | 10 | 2 | 2 | 0 |
| Medium | Significant impact under additional conditions or inaccurate accounting | 12 | 10 | 1 | 0 | 1 |
| Low | Limited, recoverable impact | 1 | 1 | 0 | 0 | 0 |
| Informational | Measurement or fixture limitation | 1 | 0 | 0 | 0 | 1 |

The [register](../reports/2.7.2-58/security-audit.en.md) contains 28 findings: 21 fixed, 3 partially addressed, 2 open and 2 documented limitations. Each entry gives the component, impact, change, status, code references, tests and residual risk. Six fixes (`FLOW-23`–`FLOW-28`) concern report verification. Dependency advisory counts are separate.

## Evidence and limits

| Method | Observations | Limits |
|---|---|---|
| Automated tests | On Apple silicon, 337 Swift tests passed and two were skipped per Debug and Release run. Rosetta reported 339 tests in 36 suites including conditional skips. Both Mac targets passed 53 Python and 12 adapter tests. Each Linux target passed 205 Rust tests and a separate indicator test. | [Records](../reports/2.7.2-58/test-results.json) separate architectures, repeats and skips. Synthetic profiles, private test databases and local endpoints. |
| Repeated checks | Each Mac architecture passed 100 runs of six cancellation and server change tests. On Linux the receiver confirmed 12,288 fresh connections per architecture after the `FLOW-20` fix. | [Cancellation](../quality/TESTING.en.md#cancellation) and [short connections](../quality/TESTING.en.md#peer) used loopback. The stress exercise cannot measure reliability with an external provider. |
| Opt-in history | Before `FLOW-21`, delayed updates stored one app path and 6 B each way. After the fix, 30 tests at recording boundaries created no history rows. | [Delay controls](../reports/2.7.2-58/supporting/history-observations.json). A separate instrumented build introduced the delay and sync failure. |
| UDP owners | Two concurrent groups of the same program retained usage of 32 and 64 B after restart. The second group continued to transfer data after the first exhausted its quota. | [ARM64](../reports/2.7.2-58/supporting/group-udp-arm64.json) · [QEMU](../reports/2.7.2-58/supporting/group-udp-amd64.json). `FLOW-22` remains partial. One connection closed during neighboring process exits in an [intermediate build](../reports/2.7.2-58/supporting/pilot-load-a-arm64.json). |
| Separate filter checks | All 29 commands in `audit58-watch-06` exited with code 0. Of those, 28 scenarios passed in full. TAP detected LLMNR before filter installation in one of 12 trials with both control packets. | On Debian 13 ARM64 the packet arrived 22.58 ms after the request. In [three repeats](../reports/2.7.2-58/supporting/linux-repeats.json) TAP received five more packets before installation. Receipt time does not bound the duration of unprotected traffic. |
| Networking and installation | In `audit58-07`, 130 of 132 commands exited with code 0. The Ubuntu 26.04 ARM64 accessibility test and the Debian 13 x86_64 full DEB test under QEMU stopped early. All 84 TUN cases restored the network. All 58 trials with both control packets passed the strict interval check. | [Network tests](NETWORK-SAFETY.en.md). Shared Linux kernel and a separate TAP observer. The main run does not override the LLMNR observation in the separate filter test. |
| Static analysis and inventory | Checked lockfiles, dependency versions, Go symbols, paths, scripts, Actions configuration and SBOM structure. | [Database dates, omissions and warnings](DEPENDENCIES.en.md) · [scanner summaries](../reports/2.7.2-58/supporting/scans.json). GitHub Actions and CodeQL were not run for this working tree. |
| Internal developer assessment | Compared data flows, privilege boundaries, failure handling and recovery with observations on both platforms. | [Architecture](SECURITY-ARCHITECTURE.en.md) · [threat model](THREAT-MODEL.en.md) · [privacy](../../PRIVACY.en.md). Scenario-based review with no claim of line-by-line coverage. |
| Internal AI review | Additional reviewers checked code and supplied evidence. Follow-up findings included stale state on guard loss and during retry, the Redirector acknowledgement boundary, benchmark methodology and report history protection. | Separate reviewer contexts within the development process. Numeric conclusions use fixture results. |
| Independent third-party audit | None. | No external assessment or certification. |

Gitleaks 8.30.1 flagged 213 `jfrog-identity-token` matches in the first report draft. All 213 matched 17 verified SHA-256 digests: six Xray executables, eight `flow-xray` packages and three Swift sources. The [exception](../../.gitleaks.toml) covers only those exact field and digest pairs in this edition’s JSON and HTML. In the [control test](../../Scripts/security/check-scan-exceptions.py) the scanner accepted all 17 pairs and flagged 69 changes involving different digests, fields, files, a different report version and an adjacent value on the same line. Manual review remains necessary before publication.

[Six groups of report checks](../reports/2.7.2-58/supporting/report-guards.json) covered 11 tests with synthetic values and conflicting records. The verifier rejected missing TAP evidence, an altered result for an earlier attempt, a repeat linked to another build, `Verified` without a physical test, reserved JSON fields and inconsistent process resource totals. These checks do not authenticate the evidence provider.

## Code coverage

- **Swift, SwiftUI and AppKit.** User intent, cancellation and rechecking in [VPNModel](../../Sources/FlowMeter/VPNModel.swift); verified and stale [tunnel states](../../Sources/FlowMeter/TunnelEngine.swift); [quit conditions](../../Tests/FlowMeterTests/ApplicationTerminationTests.swift); [Rust preview via C ABI](../../Tests/FlowMeterTests/PortablePolicyTests.swift). Complex Mac conditions retain the native path.
- **Privileges and local communication.** [XPC checks](../../Sources/FlowVPNIPC/FlowVPNIPC.swift), [privileged service](../../Sources/FlowVPNService/FlowVPNService.swift), [temporary C host](../../Scripts/vpn-engine-host.c), [Linux Unix IPC](../../crates/flow-protocol/src/lib.rs), [D-Bus and polkit](../../linux/flow-netd/netd.c), [network ownership](../../linux/flow-netd/network.h), [firewall observation](../../linux/flow-netd/watch.h).
- **Profiles, rules and secrets.** [Keychain](../../Sources/FlowMeter/VPNStore.swift), [Secret Service](../../linux/flowd/src/store.rs), [import](../../crates/flow-formats/src/lib.rs), [portable format](../../crates/flow-policy/src/transfer.rs), [GTK](../../linux/flow-ui/src/vpn.rs). Experiments excluded real subscription URLs, production logs and keys.
- **Quotas, processes and history.** [Python](../../Backend/relay.py), [capture adapter](../../Backend/native/prepare.py), [Linux SQLite](../../crates/flow-history/src/budget.rs), [Mac history storage](../../Sources/FlowMeter/HistoryStore.swift), [connection ownership](../../linux/flowd/src/identity.rs) and [Go admission checks](../../linux/engines/gate_linux.go).
- **Distribution.** [Dependencies and patches](DEPENDENCIES.en.md), [build verification](../quality/REPRODUCIBLE-BUILDS.en.md), [migration and rollback](../quality/TESTING.en.md), [CI permissions](../../.github/workflows/check.yml). Available scanners and result handling were checked separately.

## Release prerequisites

`FLOW-06` and `FLOW-16` remain open. `FLOW-04`, `FLOW-13` and `FLOW-22` are partially addressed. Review [compatibility](../quality/COMPATIBILITY.en.md), repeat failure tests on target devices and complete the [release checklist](../quality/RELEASE-CHECKLIST.en.md). Avoid claims of continuous protection, anonymity, zero logging, no telemetry or leak-free operation.

For an external audit, agree on the commit, package bytes and authorized network operations. Request independent checks of helper privileges, socket and descriptor ownership, storage and migration, subscription handling, DNS during transitions and failures, recovery and signatures. Request a confidential report and a retest. See [responsible disclosure](RESPONSIBLE-DISCLOSURE.en.md).
