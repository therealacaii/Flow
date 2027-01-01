# Flow security changes

[Русский](SECURITY-CHANGELOG.md) · [Internal audit](SECURITY-AUDIT.en.md) · [Findings and tests](../reports/2.7.2-58/security-audit.en.md)

## GitHub Actions build 2.7.2 (59)

**Linux · Medium · [RUSTSEC-2026-0752](https://rustsec.org/advisories/RUSTSEC-2026-0752).** The [first release attempt](https://github.com/therealacaii/Flow/actions/runs/53149739837) stopped at `cargo audit`. A deadlock in `zbus` 6.11.1 could prevent a service from answering D-Bus calls. Both `flowd` and `flowctl` now pin the patched version 6.12.0. Checks cover `cargo audit`, both components’ tests and a private D-Bus session. The update addresses the reported deadlock. Load testing on physical machines remains outstanding.

## macOS 2.7.2 (58), Linux 0.1.0-2 · local candidates

The Mac baseline is 2.7.1 (56), commit `c5b567f2732f6de1ee439fc08d74ce998b92ab06`. The previous Linux package is 0.1.0-1. Some issues were found and corrected in intermediate development builds. This list does not imply that every issue affected the stable release.

### Both systems

- **FLOW-03, FLOW-04.** Quota stores use a [SQLite rollback journal](../../crates/flow-history/src/budget/upgrade.rs) and stronger synchronization. Storage state and committed usage are checked before admission. Mac tests cover [integrity and locking](../../Backend/test_budget_storage.py). Restoring an older consistent snapshot of the entire state remains outside the guarantees.
- **FLOW-11, FLOW-12.** Improved display string filtering and import error handling. Missing samples are distinct from zero traffic. Shutdown accounts for [pending Mac history writes](../../Tests/FlowMeterTests/ApplicationTerminationTests.swift) and [Linux archive completion](../../linux/flowd/src/archive/shutdown_tests.rs).
- **FLOW-14, FLOW-15.** sing-box 1.14.12 and Xray 26.12.22 build from pinned sources with Go 1.27.5. Updated Rust dependencies, license checks and inventories. Packaging checks digests and scans for local paths. See [dependencies](DEPENDENCIES.en.md) for scope and limits.

### Mac

- **FLOW-01, FLOW-02.** Cancelling automatic selection takes precedence over a delayed write. Losing a control channel no longer confirms orderly shutdown. Policy changes require [revision confirmation](../../Tests/FlowMeterTests/TunnelEngineTests.swift).
- **FLOW-13, FLOW-17.** The app builds the [local capture subset](../../Backend/native/prepare.py) in place of the complete `mitmproxy-rs` wheel. It verifies the extension process and the disable write. The original signed Redirector remains unchanged. It does not acknowledge applying the command. See [system logging](../../PRIVACY.en.md#app-limits-and-the-macos-system-log).
- **FLOW-18.** Expired limits require explicit renewal. A deferred rule starts timing on activation. [Update checks](../../Tests/FlowMeterTests/FlowUpdateTests.swift) require a separate Intel image.

### Linux

- **FLOW-05, FLOW-08.** Owner, generation and grant number are rechecked. Managed TUN blocks other port 53 destinations. The [fixture](../../linux/integration/managed_tun.py) cross-checks commands, the receiver and budgets.
- **FLOW-06, FLOW-07.** Traffic can go directly to the network before filter installation. A startup warning explains this limit. nftables changes retire earlier proof through [WatchGuard](../../linux/flow-netd/watch.h). The client reports uncertain state when proof is lost. Continuous protection from the command remains an open requirement.
- **FLOW-09, FLOW-10.** Temporary subscription edits are isolated from saved policy. [curl downloads](../../linux/flowd/src/store.rs) disable URL expansion. Failed downloads must preserve the current list.
- **FLOW-20.** When dialing its own engine, `flowd` could reject a valid socket before `accept` finished. It now [rechecks the same socket’s owner once](../../linux/flowd/src/identity.rs). A mismatch [prevents authentication](../../linux/flowd/src/relay.rs). [Repeat the test](../quality/TESTING.en.md#peer).
- **FLOW-21.** The [service](../../linux/flowd/src/daemon.rs) separates live activity from [history counters](../../linux/flowd/src/relay.rs). A late update after opt-in cannot add the preceding interval’s bytes or app path to history. If the service cannot confirm synchronization after replacing the settings file, it pauses collection until restart. [Check the settings](../../PRIVACY.en.md#local-data-on-linux).
- **FLOW-22.** When a neighboring process exits, `flowd` checks for evidence of termination. An unknown socket owner still stops forwarding. Concurrent [UDP checks](../../linux/flowd/src/identity/association.rs) can read the process list together. The next socket and each post-debit check require a new walk. [Test a descriptor handoff](../quality/TESTING.en.md#udp-quota).

### Distribution and unresolved items

- **FLOW-23, FLOW-24, FLOW-25.** The [network verifier](../../Scripts/reports/network.py) requires TAP evidence in monitored trials. It reconciles earlier UDP results and checks that repeats refer to the correct build.
- **FLOW-26, FLOW-27.** The [generator](../../Scripts/reports/generate.py) requires successful physical tests on the same OS and architecture for `Verified`. It rejects known credential fields when reading JSON, including escaped keys.
- **FLOW-28.** The [metrics reducer](../../Scripts/reports/metrics.py) reconciles process counters with totals for Swift, the Mac relay, Linux idle tests and UDP load. Missing energy estimates stay missing.

**FLOW-16, FLOW-19.** Ad hoc Mac signatures and unsigned Linux packages do not establish publisher identity. Physical device tests and investigation of emulation failures remain necessary. The [release workflow](../../.github/workflows/check.yml) prepares a draft after manual dispatch on `main`. Publication requires a second run with the approved manifest digest. A [history check](../../Scripts/reports/history.py) guards prior reports against edits. These local candidates were built outside Actions.
