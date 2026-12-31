# Flow internal audit 2.7.2 (58)

Linux 0.1.0-2 · 2026-12-31T08:00:42+00:00

For isolated testing only. Linux traffic may go directly to the network before the firewall is installed. The Mac system tunnel needs separate testing. The publisher is unverified.

Internal audit and AI review. Of 28 findings, 21 were fixed, 3 partially addressed, 2 remain open and 2 document limitations. Six fixes concern report verification. No third-party audit.

[HTML](index.html#en-overview) · [JSON](test-results.json) · [SBOM](sbom.cdx.json) · [SHA-256](checksums.sha256)

In the main Linux run, 130 of 132 commands exited with code 0. On Debian 13 ARM64 a separate filter check and three repeats recorded direct LLMNR before firewall installation. Failures under QEMU need investigation on physical machines.

Physical Intel Macs and Linux hosts on both architectures still need testing, including normal service startup, sleep, handoffs and desktop accessibility.

Live Redirector, actual Mac routing, hosted CodeQL and an independent external assessment remain outstanding.

## [FLOW-01](index.html#en-label-FLOW-01) · Delayed proxy start after cancellation

High · macOS · VPNModel · fixed

**Impact.** Saving an automatically selected server could finish after Stop and start the proxy again.

**Change.** Flow checks the user request, selected profile and network again before launch. Cancellation and a new selection retire the pending action.

**Residual risk.** A loopback listener cannot establish system network recovery after sleep.

Evidence: `Sources/FlowMeter/VPNModel.swift`, `Tests/FlowMeterTests/VPNModelTests.swift: interruptAutomaticProxyWinnerWrite, automaticProxyUsesOnlyLatestRequest`

Records: [`mac-arm64-debug`](index.html#en-label-test-mac-arm64-debug), [`mac-x86_64-release`](index.html#en-label-test-mac-x86_64-release), [`cancel-arm64`](index.html#en-label-test-cancel-arm64), [`cancel-x86_64`](index.html#en-label-test-cancel-x86_64)

## [FLOW-02](index.html#en-label-FLOW-02) · Stop and policy change acknowledgements

High · macOS · TunnelEngine · fixed

**Impact.** Losing the control channel could leave the app reporting a stopped session or a previous policy without confirmation from the owner.

**Change.** A sent profile requires a terminal response. Flow matches committed changes to the revision and original session. Disconnection remains available while state is uncertain.

**Residual risk.** Coverage includes the model and local channels. Real route changes and Developer ID XPC need a separate lab.

Evidence: `Sources/FlowMeter/TunnelPolicyUpdate.swift`, `Sources/FlowMeter/TunnelEngine.swift`, `Tests/FlowMeterTests/TunnelEngineTests.swift: timedOutCommitRemainsUnconfirmedUntilExactOwnerRevision, ordinaryChannelLossCannotConfirmQuit`

Records: [`mac-arm64-release`](index.html#en-label-test-mac-arm64-release), [`mac-x86_64-debug`](index.html#en-label-test-mac-x86_64-debug), [`mac-system`](index.html#en-label-test-mac-system)

## [FLOW-03](index.html#en-label-FLOW-03) · Spent quota restored after a crash

High · macOS + Linux · SQLite · fixed

**Impact.** When the WAL was lost, the fixture showed 120 B used after a confirmed 190 B debit. This made 70 B available again.

**Change.** Both quota stores use DELETE and synchronous=EXTRA. Migration folds in the previous WAL before issuing grants. History stores retain WAL.

**Residual risk.** Durability depends on filesystem and storage acknowledgements. A process crash does not simulate physical disk failure.

Evidence: `Backend/relay.py`, `Backend/test_budget_storage.py: test_committed_spend_survives_abrupt_exit_without_wal`, `crates/flow-history/src/budget/upgrade.rs: recovered_wal_is_folded_into_main_before_new_grants`

Records: [`mac-arm64-backend`](index.html#en-label-test-mac-arm64-backend), [`mac-x86_64-backend`](index.html#en-label-test-mac-x86_64-backend), [`linux-arm64-unit`](index.html#en-label-test-linux-arm64-unit), [`linux-amd64-unit`](index.html#en-label-test-linux-amd64-unit)

## [FLOW-04](index.html#en-label-FLOW-04) · Missing or replaced usage database

High · macOS + Linux · Quota · partial

**Impact.** A damaged database could be treated as a new one, losing recorded usage.

**Change.** Directory, lock, marker and schema checks stop admission on detected inconsistencies. Linux keeps private snapshots of earlier schemas.

**Residual risk.** A consistent older snapshot may go undetected. These budgets cannot serve as financial records or resist the storage owner.

Evidence: `Backend/test_budget_storage.py`, `crates/flow-history/src/budget/upgrade.rs`, `linux/integration/upgrade.py`, `linux/integration/roundtrip.py`

Records: [`mac-arm64-upgrade`](index.html#en-label-test-mac-arm64-upgrade), [`mac-x86_64-upgrade`](index.html#en-label-test-mac-x86_64-upgrade), [`upgrade-arm64-noble-1`](index.html#en-label-test-upgrade-arm64-noble-1), [`upgrade-amd64-noble-1-emu`](index.html#en-label-test-upgrade-amd64-noble-1-emu)

## [FLOW-05](index.html#en-label-FLOW-05) · Stale transfer permission

High · Linux · flowd / sing-box · fixed

**Impact.** A change in socket ownership or session generation could leave an app using a previous owner’s routing or budget decision.

**Change.** The controller checks the owner, session and request ID again. Loss of confirmation stops new grants. Managed TUN rejects unverified identities.

**Residual risk.** Ownership is observed at a point in time. A trusted broker can act for other apps. Previously admitted connections close asynchronously.

Evidence: `linux/flowd/src/identity.rs`, `linux/flowd/src/relay/managed.rs`, `linux/engines/gate_linux.go`, `linux/integration/managed_tun.py`

Records: [`ownership-arm64-noble-1`](index.html#en-label-test-ownership-arm64-noble-1), [`ownership-amd64-noble-1-emu`](index.html#en-label-test-ownership-amd64-noble-1-emu), [`tunnel-resolute-system-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-tunnel-resolute-system-managed-handoff-foreign-other-dns-check-policy), [`tunnel-resolute-system-amd64-emu-mark-qhelper-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-tunnel-resolute-system-amd64-emu-mark-qhelper-managed-handoff-foreign-other-dns-check-policy), [`association-arm64`](index.html#en-label-test-association-arm64), [`association-amd64`](index.html#en-label-test-association-amd64), [`fd-share-arm64`](index.html#en-label-test-fd-share-arm64), [`fd-share-amd64`](index.html#en-label-test-fd-share-amd64), [`quota-wait-arm64`](index.html#en-label-test-quota-wait-arm64), [`quota-wait-amd64`](index.html#en-label-test-quota-wait-amd64), [`group-udp-arm64`](index.html#en-label-test-group-udp-arm64), [`group-udp-amd64`](index.html#en-label-test-group-udp-amd64)

## [FLOW-06](index.html#en-label-FLOW-06) · Direct traffic before firewall installation

High · Linux · TUN / nftables · open

**Impact.** In the isolated network, the observer received LLMNR after the connect command. A subsequent query still found no guard. Blocking from the instant of the command was not achieved.

**Change.** The confirmation dialog, status and CLI warn about startup. The fixture distinguishes authorization, an installed filter and confirmed HTTPS connectivity.

**Residual risk.** System mode does not provide continuous protection from the button press. Avoid this mode if that property is essential. Pre-session protection needs a separate design.

Evidence: `linux/flow-netd/netd.c: method, authorize`, `linux/flow-netd/network.h: preflight, guard_install`, `linux/integration/filter_trace.py`, `linux/integration/tunnel.py: --strict-request`

Records: [`earlier-llmnr`](index.html#en-label-test-earlier-llmnr), [`tunnel-resolute-cancel`](index.html#en-label-test-tunnel-resolute-cancel), [`tunnel-resolute-cancel-amd64-emu-mark-qhelper`](index.html#en-label-test-tunnel-resolute-cancel-amd64-emu-mark-qhelper), [`strict-linux`](index.html#en-label-test-strict-linux), [`earlier-05-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-earlier-05-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`watch-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-watch-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`repeat-07-r1-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-repeat-07-r1-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`repeat-07-r2-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-repeat-07-r2-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy), [`repeat-07-r3-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-repeat-07-r3-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy)

## [FLOW-07](index.html#en-label-FLOW-07) · Stale firewall state

High · Linux · WatchGuard · fixed

**Impact.** The earlier candidate updated status only at the next check after external filter removal. The fixture recorded 5.02 s during a session and 2.99 s with a held guard.

**Change.** The system helper watches nftables and gives the client a read-only pipe. Closure retires the proof and wakes subscribers, including during engine restart.

**Residual risk.** Detection is asynchronous and cannot restore a removed guard. Sustained unrelated changes may interrupt a session. IPC timing excludes window drawing.

Evidence: `linux/flow-netd/watch.h`, `linux/flowd/src/net.rs`, `linux/flowd/src/engine.rs`, `linux/flowd/src/daemon.rs`, `linux/integration/filter_trace.py: withdraw`

Records: [`earlier-guard`](index.html#en-label-test-earlier-guard), [`tunnel-resolute-system-lost-active`](index.html#en-label-test-tunnel-resolute-system-lost-active), [`tunnel-resolute-system-lost-before`](index.html#en-label-test-tunnel-resolute-system-lost-before), [`tunnel-resolute-system-lost-retry`](index.html#en-label-test-tunnel-resolute-system-lost-retry), [`tunnel-resolute-system-lost-retry-amd64-emu-mark-qhelper`](index.html#en-label-test-tunnel-resolute-system-lost-retry-amd64-emu-mark-qhelper), [`tunnel-resolute-system-lost`](index.html#en-label-test-tunnel-resolute-system-lost)

## [FLOW-08](index.html#en-label-FLOW-08) · Handling an explicitly denied DNS destination

Medium · Linux · DNS · fixed

**Impact.** A request addressed to a blocked resolver could receive an answer from the internal resolver in managed mode.

**Change.** The internal destination is handled separately. Other port 53 destinations are blocked. Conflicting rules fail before changing the network.

**Residual risk.** Service DNS is shared and outside individual budgets. In-app DoH can look like ordinary HTTPS.

Evidence: `linux/flowd/src/net.rs`, `linux/flowd/src/engine.rs`, `linux/integration/managed_tun.py: setup, check`

Records: [`tunnel-resolute-system-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-tunnel-resolute-system-managed-handoff-foreign-other-dns-check-policy), [`tunnel-resolute-system-amd64-emu-mark-qhelper-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-tunnel-resolute-system-amd64-emu-mark-qhelper-managed-handoff-foreign-other-dns-check-policy)

## [FLOW-09](index.html#en-label-FLOW-09) · Temporary profile edits affected saved rules

High · Linux · Secret Service · fixed

**Impact.** A temporary import could lose server assignments from the saved list.

**Change.** Temporary policy and catalog are isolated. Unlock restores saved bindings. The UI explains when temporary edits expire.

**Residual risk.** The fixture used a private Secret Service session. Desktop keyrings after sleep and re-login need device tests.

Evidence: `linux/flowd/src/daemon.rs: temporary_policy`, `linux/flowd/src/store.rs`, `linux/integration/wallet.py`

Records: [`linux-arm64-desktop`](index.html#en-label-test-linux-arm64-desktop), [`linux-amd64-desktop`](index.html#en-label-test-linux-amd64-desktop)

## [FLOW-10](index.html#en-label-FLOW-10) · One subscription URL caused multiple requests

Medium · Linux · HTTPS / curl · fixed

**Impact.** curl URL expansion could generate additional requests to the provider.

**Change.** URL expansion is disabled. Tests check literal brackets, redirects, failures and size limits.

**Residual risk.** The provider sees the request and can change the subscription. Import cannot establish server trustworthiness.

Evidence: `linux/flowd/src/store.rs`, `linux/integration/subscription.py`

Records: [`protocols-arm64-noble-1`](index.html#en-label-test-protocols-arm64-noble-1), [`protocols-amd64-noble-1-emu`](index.html#en-label-test-protocols-amd64-noble-1-emu)

## [FLOW-11](index.html#en-label-FLOW-11) · Sensitive values in displayed strings

Medium · macOS + Linux · Import · fixed

**Impact.** Encoding and long labels could conceal URL-like material in server names or errors.

**Change.** Length and decoding depth are bounded. Errors use fixed messages. Ambiguous Xray settings are rejected.

**Residual risk.** An arbitrary name can itself be personal. Review any report, screenshot or CLI output before sharing.

Evidence: `Tests/FlowMeterTests/VPNImportTests.swift`, `Tests/FlowMeterTests/XrayBridgeTests.swift`, `crates/flow-formats/src/lib.rs`, `linux/integration/catalog.py`

Records: [`mac-arm64-debug`](index.html#en-label-test-mac-arm64-debug), [`linux-arm64-unit`](index.html#en-label-test-linux-arm64-unit), [`catalog-arm64-noble-1`](index.html#en-label-test-catalog-arm64-noble-1), [`catalog-amd64-noble-1-emu`](index.html#en-label-test-catalog-amd64-noble-1-emu)

## [FLOW-12](index.html#en-label-FLOW-12) · History gaps and stale data

Medium · macOS + Linux · History · fixed

**Impact.** A missing observation could appear as idle time. Queue overflow or shutdown could leave a partial archive. Paused collection could delay retention cleanup.

**Change.** Gap signals, retention maintenance and write completion checks were added. Linux reserves time for archival before waiting for network tasks.

**Residual risk.** A stalled disk may prevent even the gap marker from being written. Application and interface metrics represent different layers.

Evidence: `Sources/FlowMeter/HistoryModel.swift`, `Tests/FlowMeterTests/HistoryTests.swift`, `linux/flowd/src/archive/shutdown_tests.rs`, `linux/integration/history.py`

Records: [`mac-arm64-release`](index.html#en-label-test-mac-arm64-release), [`linux-arm64-unit`](index.html#en-label-test-linux-arm64-unit), [`history-arm64-noble-1`](index.html#en-label-test-history-arm64-noble-1), [`history-amd64-noble-1-emu`](index.html#en-label-test-history-amd64-noble-1-emu), [`retention-arm64`](index.html#en-label-test-retention-arm64), [`retention-amd64`](index.html#en-label-test-retention-amd64), [`interrupted-27-amd64-database`](index.html#en-label-test-interrupted-27-amd64-database)

## [FLOW-13](index.html#en-label-FLOW-13) · Acknowledging local capture changes

High · macOS · Redirector · partial

**Impact.** The queue could accept an update after losing contact with the provider. The app could report completion too early.

**Change.** The adapter checks its peer and message sizes, bounds its queue and distinguishes socket writes, failures and process exit. Flow asks before quitting with active limits alone.

**Residual risk.** The extension protocol does not acknowledge applying the selection. This run did not exercise a live authorized system extension.

Evidence: `Backend/native/capture/src/peer.rs`, `Backend/native/capture/src/submission.rs`, `Backend/test_shutdown.py`, `Tests/FlowMeterTests/ApplicationTerminationTests.swift`

Records: [`mac-arm64-adapter`](index.html#en-label-test-mac-arm64-adapter), [`mac-x86_64-adapter`](index.html#en-label-test-mac-x86_64-adapter), [`mac-arm64-backend`](index.html#en-label-test-mac-arm64-backend), [`mac-system`](index.html#en-label-test-mac-system)

## [FLOW-14](index.html#en-label-FLOW-14) · Dependency advisories in earlier inputs

High · Go · Rust · Python · fixed

**Impact.** Scanners flagged symbols in earlier engines and component versions embedded in a wheel. Checking Python packages alone missed these dependencies.

**Change.** Both engines were rebuilt from pinned source and Rust dependencies updated. A local adapter replaced the full wheel. Engine checksums match the inventories.

**Residual risk.** Matches do not establish reachability. Clean results are limited by the databases. The signed provider’s internal composition is not fully inventoried.

Evidence: `linux/engines/pins/sources.sh`, `Backend/native/prepare.py`, `Scripts/security/scan-go.py`, `Scripts/security/inventory.py`

Records: [`scan-go`](index.html#en-label-test-scan-go), [`scan-rust`](index.html#en-label-test-scan-rust), [`scan-python`](index.html#en-label-test-scan-python), [`scan-swift`](index.html#en-label-test-scan-swift), [`inventory`](index.html#en-label-test-inventory)

## [FLOW-15](index.html#en-label-FLOW-15) · Local paths and reused build outputs

Medium · macOS + Linux · Packaging · fixed

**Impact.** Debug data could expose the build directory. Repackaging a Mac image could affect an existing kit.

**Change.** Debug information is stripped before signing. Mac packaging requires fresh paths. Checks cover the DMG root, app files, Linux package headers and uncompressed payloads. The local ZIP accepts only listed files with matching hashes.

**Residual risk.** Pattern scanning does not decode every nested archive. Builds and publication still require independent review.

Evidence: `Scripts/build-app.sh`, `Scripts/package-release.sh`, `Scripts/qa/verify-dmg.sh`, `Scripts/security/inventory.py`, `crates/release-env.sh`

Records: [`mac-arm64-verify`](index.html#en-label-test-mac-arm64-verify), [`mac-x86_64-verify`](index.html#en-label-test-mac-x86_64-verify), [`inventory`](index.html#en-label-test-inventory)

## [FLOW-16](index.html#en-label-FLOW-16) · Local packages lack publisher authentication

High · Distribution · open

**Impact.** A checksum from the same directory cannot establish the publisher’s identity.

**Change.** Bytes and local signatures were checked. Release requires trusted provenance, signed manifests, clean installation checks and an explicit owner decision.

**Residual risk.** Mac apps have ad hoc signatures without notarization. DEBs and RPMs are unsigned. This report does not authorize distribution.

Evidence: `Scripts/qa/verify-dmg.sh`, `Packaging/linux/package.py`, `Docs/quality/RELEASE-CHECKLIST.md`

Records: [`mac-arm64-verify`](index.html#en-label-test-mac-arm64-verify), [`mac-x86_64-verify`](index.html#en-label-test-mac-x86_64-verify), [`inventory`](index.html#en-label-test-inventory), [`release-signing`](index.html#en-label-test-release-signing)

## [FLOW-17](index.html#en-label-FLOW-17) · Third-party extension system logs

Medium · macOS · Privacy · documented

**Impact.** Provider diagnostics can include socket paths, app identifiers and connection error details.

**Change.** The privacy policy describes these logging boundaries. The signed extension remains unchanged.

**Residual risk.** Retention and access depend on the OS. An unconditional no-logs claim is unsupported.

Evidence: `PRIVACY.md`, `Docs/security/SECURITY-ARCHITECTURE.md`, `Backend/native/prepare.py`

Records: [`privacy-review`](index.html#en-label-test-privacy-review), [`mac-system`](index.html#en-label-test-mac-system)

## [FLOW-18](index.html#en-label-FLOW-18) · Limit duration and Intel image selection

Low · macOS · Updates / rules · fixed

**Impact.** An expired limit could be saved. An unsuitable update image might fail to launch on Intel.

**Change.** Expired limits need explicit renewal. A deferred duration starts once. Intel accepts only an uploaded x86_64 image.

**Residual risk.** Rosetta tests do not establish startup on a physical Intel Mac.

Evidence: `Sources/FlowMeter/FlowUpdates.swift`, `Tests/FlowMeterTests/FlowUpdateTests.swift`, `Tests/FlowMeterTests/RulesTests.swift`

Records: [`mac-arm64-debug`](index.html#en-label-test-mac-arm64-debug), [`mac-x86_64-debug`](index.html#en-label-test-mac-x86_64-debug)

## [FLOW-19](index.html#en-label-FLOW-19) · Translation and clock limitations

Informational · Lab · macOS / Linux · documented

**Impact.** The virtual timebase can materially understate CPU time on Rosetta. The default Linux translator lacked required system calls.

**Change.** CPU measurement is checked against the process clock. The report identifies the translators, negative controls and networking fixture.

**Residual risk.** The Python child crashed in three binfmt runs. Explicit QEMU 10.2.1 passed 300 handoffs. The emulation failures and an isolated IPv6 startup refusal remain unexplained. Physical devices are needed for retesting.

Evidence: `Scripts/qa/measure-relay.py: cpu_clock`, `Scripts/qa/qemu-10.2.1-linux-user.patch`, `linux/integration/roundtrip.sh`, `linux/integration/ownership.py: ClientExit, monitor_transfers`, `linux/integration/client_control.py: take_over`, `linux/integration/handoff-driver.sh: sys.executable`

Records: [`earlier-rollback`](index.html#en-label-test-earlier-rollback), [`earlier-gateway`](index.html#en-label-test-earlier-gateway), [`roundtrip-noble-amd64`](index.html#en-label-test-roundtrip-noble-amd64), [`components-resolute-amd64`](index.html#en-label-test-components-resolute-amd64), [`proxy-amd64-noble-100-emu`](index.html#en-label-test-proxy-amd64-noble-100-emu), [`proxy-amd64-native-driver-3`](index.html#en-label-test-proxy-amd64-native-driver-3), [`physical-devices`](index.html#en-label-test-physical-devices), [`earlier-04-components-resolute-amd64`](index.html#en-label-test-earlier-04-components-resolute-amd64), [`earlier-04-proxy-amd64-noble-100-emu`](index.html#en-label-test-earlier-04-proxy-amd64-noble-100-emu), [`earlier-05-history-amd64-noble-1-emu`](index.html#en-label-test-earlier-05-history-amd64-noble-1-emu), [`earlier-05-matrix-resolute-amd64`](index.html#en-label-test-earlier-05-matrix-resolute-amd64), [`matrix-noble-amd64`](index.html#en-label-test-matrix-noble-amd64), [`repeat-06-r1-matrix-noble-amd64`](index.html#en-label-test-repeat-06-r1-matrix-noble-amd64), [`repeat-06-explicit-1-matrix-noble-amd64`](index.html#en-label-test-repeat-06-explicit-1-matrix-noble-amd64), [`repeat-06-native-1`](index.html#en-label-test-repeat-06-native-1), [`earlier-06-matrix-noble-amd64`](index.html#en-label-test-earlier-06-matrix-noble-amd64), [`repeat-07-r1-matrix-noble-amd64`](index.html#en-label-test-repeat-07-r1-matrix-noble-amd64), [`repeat-07-native-1`](index.html#en-label-test-repeat-07-native-1), [`matrix-trixie-amd64`](index.html#en-label-test-matrix-trixie-amd64), [`repeat-07-r1-matrix-trixie-amd64`](index.html#en-label-test-repeat-07-r1-matrix-trixie-amd64), [`repeat-07-check1-matrix-trixie-amd64`](index.html#en-label-test-repeat-07-check1-matrix-trixie-amd64), [`desktop`](index.html#en-label-test-desktop), [`atspi-tree`](index.html#en-label-test-atspi-tree), [`repeat-07-check1-desktop`](index.html#en-label-test-repeat-07-check1-desktop), [`tcp-client-binfmt-1`](index.html#en-label-test-tcp-client-binfmt-1), [`tcp-client-control-binfmt-1`](index.html#en-label-test-tcp-client-control-binfmt-1), [`tcp-client-explicit-1`](index.html#en-label-test-tcp-client-explicit-1), [`tcp-client-control-explicit-1`](index.html#en-label-test-tcp-client-control-explicit-1), [`tcp-client-baseline-binfmt-3`](index.html#en-label-test-tcp-client-baseline-binfmt-3), [`tcp-client-temphome-binfmt-1`](index.html#en-label-test-tcp-client-temphome-binfmt-1)

## [FLOW-20](index.html#en-label-FLOW-20) · False refusal when connecting to the engine

Medium · Linux · flowd / TCP · fixed

**Impact.** A healthy local proxy could return a SOCKS5 refusal before forwarding data while the kernel was still reporting incomplete socket ownership.

**Change.** The initial outbound connection to the child permits a single owner readback for the same socket. The descriptor check and subsequent owner verification remain mandatory. A mismatch prevents authentication.

**Residual risk.** The lab covered short connections and rejection of changed identities. Physical hosts and other kernel versions still need testing.

Evidence: `linux/flowd/src/identity.rs: diag::checked, verify_child_accept`, `linux/flowd/src/relay.rs: unverified_listener_receives_no_greeting_or_credentials`, `linux/integration/peer_check.py`

Records: [`early-connect-refusal`](index.html#en-label-test-early-connect-refusal), [`peer-stock-short-a`](index.html#en-label-test-peer-stock-short-a), [`peer-readback-short-a`](index.html#en-label-test-peer-readback-short-a), [`peer-unit-arm64`](index.html#en-label-test-peer-unit-arm64), [`peer-unit-amd64`](index.html#en-label-test-peer-unit-amd64), [`peer-check-arm64`](index.html#en-label-test-peer-check-arm64), [`peer-check-amd64`](index.html#en-label-test-peer-check-amd64), [`attempt-17-arm64-old-stream`](index.html#en-label-test-attempt-17-arm64-old-stream), [`bench-arm64-old-stream`](index.html#en-label-test-bench-arm64-old-stream), [`bench-arm64-stream`](index.html#en-label-test-bench-arm64-stream)

## [FLOW-21](index.html#en-label-FLOW-21) · Late counter updates crossed the opt-in boundary

High · Linux · flowd / history · fixed

**Impact.** A delayed update after opt-in could store the app path and volumes from a previous transfer. A pause and resume could also assign old bytes to a new interval.

**Change.** The service checks monitoring and recording consent before a write and when publishing its counter. Live and archived totals are separate. A sync failure after replacing settings pauses collection until restart.

**Residual risk.** A transfer spanning a switch can stay outside history. After a sync failure, the next launch reads settings from disk. Check both switches. Existing data remains subject to retention.

Evidence: `linux/flowd/src/relay.rs: configure, account_at`, `linux/flowd/src/relay/datagram.rs: account`, `linux/flowd/src/daemon.rs: apply_settings`, `linux/integration/history.py`

Records: [`earlier-05-matrix-noble-arm64`](index.html#en-label-test-earlier-05-matrix-noble-arm64), [`history-before-consent`](index.html#en-label-test-history-before-consent), [`history-after-consent`](index.html#en-label-test-history-after-consent), [`history-fsync`](index.html#en-label-test-history-fsync), [`history-unit-arm64`](index.html#en-label-test-history-unit-arm64), [`history-unit-amd64`](index.html#en-label-test-history-unit-amd64), [`history-arm64-noble-1`](index.html#en-label-test-history-arm64-noble-1), [`history-amd64-noble-1-emu`](index.html#en-label-test-history-amd64-noble-1-emu), [`history-before-immediate`](index.html#en-label-test-history-before-immediate), [`history-series-arm64`](index.html#en-label-test-history-series-arm64), [`history-series-amd64`](index.html#en-label-test-history-series-amd64)

## [FLOW-22](index.html#en-label-FLOW-22) · UDP interruption when a neighboring process exits

Medium · Linux · flowd / UDP · partial

**Impact.** The service could lose access to the descriptors of another process under the same UID before its exit status appeared. Verification stopped forwarding. One trial closed one of eight associations.

**Change.** The service rechecks process state within the original deadline. Skipping a process requires confirmation of its exit. Concurrent checks can share process reads. The next socket and each post-debit check require a new walk.

**Residual risk.** Missing evidence still causes a refusal. A closure recurred in one intermediate build trial. Its cause is unknown. A walk of visible processes establishes ownership at observation time.

Evidence: `linux/flowd/src/identity.rs: departed, confirm_exit, pid_gone`, `linux/flowd/src/identity/association.rs: UdpLookups, confirm_with_budget`, `linux/flowd/src/identity/association/tests.rs: delayed_follower_rescans_new_holder_with_the_original_budget`, `linux/integration/association_load.py`, `linux/integration/association_quota.py`

Records: [`earlier-06-fd-load-arm64`](index.html#en-label-test-earlier-06-fd-load-arm64), [`earlier-06-fd-load-amd64`](index.html#en-label-test-earlier-06-fd-load-amd64), [`early-udp-queue`](index.html#en-label-test-early-udp-queue), [`pilot-load-a-arm64`](index.html#en-label-test-pilot-load-a-arm64), [`pilot-load-b-arm64`](index.html#en-label-test-pilot-load-b-arm64), [`queue-unit-arm64`](index.html#en-label-test-queue-unit-arm64), [`queue-unit-amd64`](index.html#en-label-test-queue-unit-amd64), [`fd-load-arm64`](index.html#en-label-test-fd-load-arm64), [`fd-load-amd64`](index.html#en-label-test-fd-load-amd64), [`fd-share-arm64`](index.html#en-label-test-fd-share-arm64), [`fd-share-amd64`](index.html#en-label-test-fd-share-amd64), [`quota-wait-arm64`](index.html#en-label-test-quota-wait-arm64), [`quota-wait-amd64`](index.html#en-label-test-quota-wait-amd64), [`ci-debit-setup`](index.html#en-label-test-ci-debit-setup), [`ci-debit-test`](index.html#en-label-test-ci-debit-test), [`bench-udp-delivery-arm64`](index.html#en-label-test-bench-udp-delivery-arm64), [`bench-udp-delivery-amd64`](index.html#en-label-test-bench-udp-delivery-amd64)

## [FLOW-23](index.html#en-label-FLOW-23) · Required egress observation could be absent

High · Reports · TAP · fixed

**Impact.** A zero exit and successful restoration could pass verification without required TAP control packets.

**Change.** Verification distinguishes monitored intervals, status withdrawals and permission denials. Each requires its own observations.

**Residual risk.** Checking completeness does not broaden observer coverage or resolve FLOW-06.

Evidence: `Scripts/reports/network.py: observation, NO_TAP`, `linux/integration/tunnel.py: FilterTrace`, `Scripts/reports/test_runner.py: test_tap_fixture_cannot_pass_on_restoration_alone`

Records: [`report-tap`](index.html#en-label-test-report-tap), [`watch-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy`](index.html#en-label-test-watch-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy)

## [FLOW-24](index.html#en-label-FLOW-24) · Archived measurement could be mislabeled

High · Reports · archive · fixed

**Impact.** The summary could report a successful UDP trial while the underlying record still showed a failure.

**Change.** The verifier uses the archived program inventory, recalculates UDP outcomes and checks for missing original failures and repeats.

**Residual risk.** Internal consistency cannot establish the origin of the archived evidence. That requires trusted signatures.

Evidence: `Scripts/reports/network.py: archived, archived_udp_result`, `Scripts/reports/controls.py: association_load`, `Scripts/reports/test_runner.py: test_archived_failure_cannot_disappear_or_borrow_current_programs`

Records: [`report-archive`](index.html#en-label-test-report-archive), [`earlier-06-fd-load-arm64`](index.html#en-label-test-earlier-06-fd-load-arm64), [`earlier-06-bench-udp-tail-amd64`](index.html#en-label-test-earlier-06-bench-udp-tail-amd64)

## [FLOW-25](index.html#en-label-FLOW-25) · Repeat could point to a different build

Medium · Reports · repeats · fixed

**Impact.** A repeat could refer to a trial from an earlier build if its arguments and architecture matched.

**Change.** Repeats of the main run now require a matching original series, source record, exit status and execution conditions.

**Residual risk.** A control with a different driver remains a separate experiment.

Evidence: `Scripts/reports/network.py: repeats`, `Scripts/reports/generate.py: validate`, `Scripts/reports/test_runner.py: test_repeat_cannot_point_to_an_identical_scenario_from_another_build`

Records: [`report-repeat`](index.html#en-label-test-report-repeat), [`earlier-06-matrix-noble-amd64`](index.html#en-label-test-earlier-06-matrix-noble-amd64), [`repeat-07-r1-matrix-noble-amd64`](index.html#en-label-test-repeat-07-r1-matrix-noble-amd64)

## [FLOW-26](index.html#en-label-FLOW-26) · Verified without a device test

Medium · Reports · compatibility · fixed

**Impact.** A compatibility entry could claim device verification based on its own flags while linking to an emulated run.

**Change.** Every linked test now needs explicit physical hardware, a passing result and matching OS and architecture.

**Residual risk.** Verifying one disk image does not qualify system tunneling, sleep or other OS versions.

Evidence: `Scripts/reports/generate.py: device_record`, `Scripts/reports/test_reports.py: test_verified_status_needs_a_successful_physical_observation`

Records: [`report-device`](index.html#en-label-test-report-device), [`mac-arm64-verify`](index.html#en-label-test-mac-arm64-verify), [`physical-devices`](index.html#en-label-test-physical-devices)

## [FLOW-27](index.html#en-label-FLOW-27) · Credential fields in JSON

Medium · Reports · JSON · fixed

**Impact.** Pattern checks could accept a password field or authorization header. Reproduced with synthetic values.

**Change.** Verification rejects known credential field names after decoding, including nested objects.

**Residual risk.** An arbitrary field name or unfamiliar format may still pass. Manual review remains necessary before publication.

Evidence: `Scripts/reports/generate.py: checked_json, PRIVATE_FIELDS`, `Scripts/reports/test_reports.py: test_no_unsafe_text_or_script_interpolation`

Records: [`report-privacy`](index.html#en-label-test-report-privacy), [`actions-local`](index.html#en-label-test-actions-local), [`privacy-review`](index.html#en-label-test-privacy-review)

## [FLOW-28](index.html#en-label-FLOW-28) · Resource totals inconsistent with process counters

Medium · Reports · CPU / memory · fixed

**Impact.** The reducer accepted CPU or memory totals that disagreed with process readings. Reproduced on modified copies of benchmark records.

**Change.** Recalculation checks Swift CPU, Mac relay totals, Linux idle clock ticks and memory, and CPU costs and PSS for UDP transfers.

**Residual risk.** Consistent fields do not authenticate a record. A single TCP cost field without individual process counters cannot independently establish CPU time.

Evidence: `Scripts/reports/metrics.py: swift_cpu, relay_resources, idle_resources, udp_resources, stream_ticks`, `Scripts/reports/test_runner.py: test_resource_totals_need_matching_process_counters`, `Scripts/reports/test_resources.py: ResourceTests, reduce_fixture`

Records: [`report-resources`](index.html#en-label-test-report-resources), [`bench-mac-arm64`](index.html#en-label-test-bench-mac-arm64), [`bench-mac-relay-arm64`](index.html#en-label-test-bench-mac-relay-arm64), [`bench-mac-relay-x86_64`](index.html#en-label-test-bench-mac-relay-x86_64), [`bench-arm64-idle`](index.html#en-label-test-bench-arm64-idle), [`bench-amd64-idle`](index.html#en-label-test-bench-amd64-idle), [`bench-arm64-udp-perf`](index.html#en-label-test-bench-arm64-udp-perf), [`bench-amd64-udp-perf`](index.html#en-label-test-bench-amd64-udp-perf)
