# How to test Flow for macOS and Linux

[Русский](TESTING.md)

[Release v2.7.2](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) includes Flow 2.7.2 (59) for macOS and experimental Linux 0.1.0-2 packages for isolated testing only. [Verify your download](REPRODUCIBLE-BUILDS.en.md) before testing. See [GitHub Actions](https://github.com/therealacaii/Flow/actions/runs/53206498870) and the [release report](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-report-2.7.2-59.zip) for build 59 results.

The test environments and comparative measurements below describe the [local 2.7.2 (58) candidate run](../reports/2.7.2-58/test-results.json). To repeat it, use the build 58 source snapshot and packages. Record build 59 results separately even when the Linux package version matches.

## 1. Prepare the test environment

Start at the root of a separate checkout under a clean test account. Use cached dependencies and trusted test builds from the same revision. Block external traffic and allow loopback. Use temporary SQLite databases, fictional profiles and local responders. Keep production VPNs, password stores, keys and subscriptions out of the environment. Stop if the host requests system privileges.

Record the revision, OS and kernel versions, host and process architectures, input SHA-256 hashes, commands, exit codes, test counts and skips. Report each environment separately:

| Environment in the main run | Scope |
|---|---|
| Physical ARM64 Mac | Native arm64 processes and macOS UI |
| Apple silicon with Rosetta | Translated x86_64 execution. A native run requires an Intel Mac |
| Linux ARM64 in Colima | ARM containers sharing the VM kernel |
| Linux amd64 under QEMU | For network tests, the translator forwards `SO_MARK` and lets the helper watch `NETLINK_NETFILTER` readiness. The [fixture changes](../../Scripts/qa/qemu-10.2.1-linux-user.patch) are excluded from packages. Repeat on native amd64 |

Require exit code 0 and evidence that the intended checks ran. Record empty selections, missing tools and unavailable permissions separately. For a failure, record the first discrepancy without personal data, repeat with fresh inputs and report both outcomes.

## 2. Inspect the binaries

Set `DMG_ARM`, `DMG_INTEL`, `DEB` and `RPM` to absolute local file paths. Run the first two commands on macOS and the others on Linux with the corresponding package tools.

```bash
bash Scripts/qa/verify-dmg.sh "$DMG_ARM" arm64 --static
bash Scripts/qa/verify-dmg.sh "$DMG_INTEL" x86_64 --static
dpkg-deb -f "$DEB" Package Version Architecture
rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' "$RPM"
```

The script mounts the DMG read-only and checks its metadata against `Packaging/Info.plist` in the selected source tree. Check signatures, app and helper architectures, version 2.7.2 and the build number: 59 for the release or 58 for the local candidate. Expect `flow`, `0.1.0-2` and the target architecture for the full package (DEB: arm64/amd64, RPM: aarch64/x86_64). Package metadata alone cannot establish provenance or runtime behavior.

## 3. Check the contract and macOS

Prepare Rust with dependencies from `Cargo.lock`, Swift 6.2 or later, the macOS SDK, a graphical session and an ARM `build/Flow.app`. Export `FLOW_POLICY_ARCHIVE` with the absolute path to the matching static `.a` library. In the individual report commands, `BENCH` is the absolute path to a fresh private directory for both architectures. Use a separate shell per target. Start with a clean environment free of live test overrides. See the [macOS commands](../../.github/workflows/check.yml) and [security checks](../../.github/workflows/security.yml).

```bash
python3 -B -m unittest discover -s Scripts/security
python3 -B -m unittest discover -s Scripts/reports
python3 -B Scripts/qa/temporary-session-test.py
cargo test --locked -p flow-policy
helpers="$PWD/build/Flow.app/Contents/Helpers"
export FLOWMETER_TEST_SING_BOX="$helpers/sing-box" FLOWMETER_TEST_XRAY_HELPERS="$helpers"
export POTOK_TUNNEL_QA_CORE="$helpers/sing-box" POTOK_HAPP_SYNTHETIC_CORE="$helpers/sing-box"
swift test --no-parallel --filter PortablePolicyTests
swift test --no-parallel --filter TrafficWorkspaceTests
swift test --no-parallel --filter TrafficLedgerTests
swift test --no-parallel --filter HistoryTests
swift test --no-parallel --filter RulesTests
swift test --no-parallel --filter ApplicationTerminationTests
swift test --force-resolved-versions --no-parallel
swift test --force-resolved-versions --no-parallel -c release -Xswiftc -enable-testing
build/Flow.app/Contents/Resources/Backend/runtime/bin/python3 -B -m unittest discover -s Backend
build/Flow.app/Contents/Resources/Backend/runtime/bin/python3 -I -B Scripts/qa/upgrade-mac.py arm64
```

- **Isolation and ABI.** The `Scripts/security` tests should reject a synthetic input missing its digest. The temporary host survives a process group SIGTERM and its staging files disappear on completion. Compare [Rust and C decisions](../../crates/flow-policy/tests/contract.rs) with [Swift](../../Tests/FlowMeterTests/PortablePolicyTests.swift) on `contracts/policy/v1.json`. Confirm that `rawContractChecksEveryFallbackAcrossTheABI` ran: the ABI branch can be absent without the library. ABI errors must leave the output buffer unchanged.
- **Traffic.** In [TrafficWorkspaceTests](../../Tests/FlowMeterTests/TrafficWorkspaceTests.swift), switching between the window and panel yields receive rates of 10, 5 and 7 B/s. Pausing clears the rate list. The three-second archive contains 22 B received and 20 B sent. Check all five periods at both window heights. At noon in Los Angeles on March 8 and November 1, 2026, Today spans 11 and 13 hours respectively. Distinguish gaps from idle intervals and check that minute and detailed samples never count the same bytes twice.
- **Quotas and quit.** In the [batch commit tests](../../Backend/test_quota_batch.py), TCP waits for committed usage and UDP datagrams pass or fail as a whole. A full SQLite database preserves the last commit and stops new grants. Cancellation after commit leaves the charge intact. Quit must wait for history writes and shutdown acknowledgements. A stalled shutdown must cancel quit.
- **Rollback.** [upgrade-mac.py](../../Scripts/qa/upgrade-mac.py) needs local Git object `c5b567f2732f6de1ee439fc08d74ce998b92ab06`. Exercise 2.7.1 → 2.7.2 → 2.7.1 → 2.7.2 on one temporary history database. At step `n`, expect `101n/7n` B received/sent for the app and `23n/5n` B for the adapter at both 1 s and 60 s resolution. Check daily and monthly quotas and lock file mode `0600`.

Use a separate environment for Intel. Export `FLOW_APP_OUTPUT` with the absolute path to the Intel `Flow.app` and `FLOW_POLICY_ARCHIVE` for x86_64. Verify that the test process runs as x86_64 and executes at least one test in each configuration.

```bash
bash Scripts/qa/test-intel-mac.sh "$FLOW_APP_OUTPUT"
bash Scripts/qa/test-intel-mac.sh "$FLOW_APP_OUTPUT" release
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -B -m unittest discover -s Backend
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -I -B Scripts/qa/upgrade-mac.py x86_64
```

<a id="cancellation"></a>

Test [connection cancellation](../../Scripts/qa/check-cancellation.py) on each architecture. Set `ARCH` (`arm64` or `x86_64`), the matching test app `FLOW_APP_OUTPUT`, its `FLOW_POLICY_ARCHIVE` library and a new directory `CANCEL`. Keep the installed app out of the test. For a single pilot, replace `100` with `1` and use a separate directory.

```bash
mkdir -m 700 "$CANCEL"
python3 -B Scripts/qa/check-cancellation.py "$ARCH" "$FLOW_APP_OUTPUT" "$FLOW_POLICY_ARCHIVE" \
  "$CANCEL/runner" "$CANCEL/proxy-cancellation-$ARCH.json" --repeats 100
```

For each of 100 processes, verify six names in `passed`, `exit: 0` and `ok: true`. Each run covers 17 cases including parameter sets. In [VPNModelTests](../../Tests/FlowMeterTests/VPNModelTests.swift), stopping during a two-engine replacement must close the local port. A late server selection must never restart the cancelled operation. Network changes are simulated. The script stops at the first failed repeat.

## 4. Test Linux without host networking

Run these commands from the repository root on a prepared Linux system with GTK and the [Dockerfile dependencies](../../linux/Dockerfile). Record whether they ran on the machine or in the builder image.

```bash
cargo test --locked -j2 --workspace
cargo test --locked -j2 -p flow-history --example bench_history
```

<a id="retention"></a>

The [retention boundary test](../../crates/flow-history/examples/bench_history.rs) starts with 43,200 populated minutes. One minute later, 43,199 are in range. A daily query on the same fixture should return 1,439 minutes for the current period and 1,440 for the previous one. With a 30-day query, the previous period falls outside retention and stays empty.

In the [local proxy tests](../../linux/flowd/src/relay.rs), change consent between a successful socket write and publication of its byte count. Check both UDP directions and a settings sync failure. Confirm that a monitoring restart excludes bytes from the previous interval.

```bash
cargo test --locked -p flowd -- delayed_ udp_late_publication settings_sync_failure
```

Check results for `flow-history`, `flow-protocol`, `flow-formats` and `flow-policy`. The next commands require a local `flow-test` image from the `test` stage for the target architecture. Each run creates a fresh container. Keep host directories, sockets, displays and D-Bus out of the container. Retain `--network none` and `no-new-privileges`. Inside `/qa`, [installed.sh](../../linux/integration/installed.sh) prepares UID 10001.

```bash
docker run --pull=never --network none --security-opt no-new-privileges -e FLOW_CANCEL_RUNS=100 flow-test
docker run --pull=never --network none --security-opt no-new-privileges flow-test bash -eu -c '
  useradd -m -u 10001 flowtest
  install -d -o 10001 -g 10001 -m 0700 /run/user/10001
  setpriv --reuid=10001 --regid=10001 --clear-groups env HOME=/home/flowtest XDG_RUNTIME_DIR=/run/user/10001 \
    dbus-run-session -- timeout 60 xvfb-run -a python3 -B integration/window_exit.py
'
```

1. Expect `0.1.0-2 (IPC 1.5)` from both `flowctl` and `flowd`. The client must reject root. Check cancellation, stale commands and shared app, group and global quota usage across restarts.
2. In [history.py](../../linux/integration/history.py), the app archive stays empty before opt-in. After writes and restart, expect 15 B each way in the payload layer. Loopback must stay out of physical traffic. An invalid period returns `invalid_period`. A locked database reports `archive_gap` while live counters remain available.
3. In [desktop.sh](../../linux/integration/desktop.sh), look for separate GTK X11 results in English and Russian, Weston/Wayland at scales 1 and 2, and [AT-SPI](../../linux/integration/accessibility.py) in both languages. Check accessible names, Tab navigation, focus restoration and panel dismissal. The overall `PASS` can omit checks when Weston or AT-SPI is unavailable.
4. The second container exercises [GTK crash and normal close](../../linux/integration/window_exit.py). The same socket must carry data after reopening. The daemon, engine and session generation must survive.
5. For package rollback, obtain separate approval for a disposable environment without systemd or host system mounts. Use [roundtrip.sh](../../linux/integration/roundtrip.sh) as the specification for `-1 → -2 → -1 → -2` with two local DEBs or two RPMs of one architecture within one UTC day. Compare the [fixture values](../../linux/integration/roundtrip.py): the older version must refuse incompatible operations safely. On return, expect 990/1000 B globally, 19/130 B for the group, two history rows and the original rules. `upgrade.py` checks synthetic database migration separately.

### Reconcile live counters and history

The [2,048-pair test](../../linux/integration/history_series.py) waits for both live counters to match the transferred bytes after each echo. It then requests app and aggregate history once each, alternating query order after each transfer.

```bash
docker run --rm --pull=never --network none --security-opt no-new-privileges flow-test bash -eu -c '
  useradd -m -u 10001 flowtest
  setpriv --reuid=10001 --regid=10001 --clear-groups env HOME=/home/flowtest \
    timeout 600 python3 -B integration/history_series.py
'
```

Expect `completed: 2048`, `reopened: true`, and `[11264,11264]` for both `first` and `second`. The initial 5 B in each direction preceded consent and must stay out of history. In [history.py](../../linux/integration/history.py), check two consecutive sessions and termination of `flowd` right after the last reply. Expect 15 B each way after restart.

<a id="peer"></a>

### Short connections to one engine

Run the first two commands from the project root in the builder. On the machine with the prepared `flow-test` image, run the [short connection test](../../linux/integration/peer_check.py).

```bash
cargo test --locked -p flowd child_accept
cargo test --locked -p flowd unverified_listener_receives_no_greeting_or_credentials
docker run --rm --pull=never --network none --security-opt no-new-privileges flow-test bash -eu -c '
  useradd -m -u 10001 flowtest
  setpriv --reuid=10001 --regid=10001 --clear-groups env HOME=/home/flowtest \
    timeout 600 python3 -B integration/peer_check.py --connections 12288
'
```

Expect 12,288 for each of `connections`, `completed`, `receiver.accepted` and `receiver.handshake_ok`. Verify `handler_errors: 0`, `stage: done` and `ok: true`. Each fresh connection sends 64 KiB with monitoring off. The script stops at the first refusal. The wrong-PID test expects zero bytes at the local listener. The container runs a client matching the image architecture. The local study used an ARM64 driver even when testing x86_64 binaries.

<a id="monitor-handoff"></a>

### TCP handoff with monitoring enabled

For the [client check](../../linux/integration/ownership.py) on Debian 13, prepare the `flow-test-deb` image using `debian:trixie` from the [Linux matrix](../../linux/integration/matrix.sh). Start with the installed programs. When rules depend on socket ownership, the owner must match before admission. With monitoring alone, a connection may continue after handoff but new bytes must not count toward the previous owner.

```bash
docker run --rm --pull=never --network none --security-opt no-new-privileges flow-test-deb bash -eu -c '
  useradd -m -u 10001 flowtest
  setpriv --reuid=10001 --regid=10001 --clear-groups env HOME=/home/flowtest \
    timeout 240 python3 -B integration/ownership.py --monitor-repeats
'
```

After 100 handoffs expect `original_B: 600` and `unknown_B: 1100` in each direction. If a child process exits early, record `attempt`, `completed`, `child_phase` and `child_exit`. A value of `-11` means that child received SIGSEGV. A closed pipe alone cannot establish the cause.

For comparison, use a separate container of the same OS **without Flow installed**. As UID 10001, run `python3 -B integration/client_control.py`. This requires only Python and three files from `linux/integration`: `client_control.py`, `ownership.py` and `proxy.py`. They communicate through a local echo fixture. Keep host directories out of the container. Compare the [client results](../reports/2.7.2-58/supporting/client-controls.json) by image, architecture and Python launcher. On x86_64, the lab compared default `binfmt` with explicit QEMU 10.2.1 for both Python processes. With the package present, the x86_64 `flowd` and engines used 10.2.1 in both cases.

For an explicit QEMU repeat, stage the stock static 10.2.1 interpreter for the ARM64 host at `/qa/qemu-x86_64` in the amd64 image. The [driver](../../linux/integration/handoff-driver.sh) checks its SHA-256 and uses `sys.executable` to select the same interpreter for parent and child processes. The container's temporary directory must allow execution. For `installed`, separately arrange to run `flowd`, `sing-box` and `xray` through this translator. The lab used `exec` wrappers at those paths after verifying the binaries in the disposable container. `flowctl` used `binfmt`. Leave the host system paths untouched.

Run as UID 10001 from `/qa`, using a fresh container per command. Use an image without Flow for `standalone`.

```bash
bash integration/handoff-driver.sh explicit installed
bash integration/handoff-driver.sh explicit standalone
bash integration/handoff-driver.sh temporary standalone
```

The last command uses the default Python launcher with temporary `HOME`, `XDG_RUNTIME_DIR` and `XDG_STATE_HOME`. Controls without Flow change both the route and the workload preceding handoff. A passing control cannot establish the cause of the crash.

To check accessibility tree traversal without a display, run `python3 -B linux/integration/test_accessibility_tree.py -v`. Expect five passing tests. Then repeat `desktop.sh` in both languages on a software display. Tab from the download field into the upload field. Press Ctrl+8 and check that focus leaves the field and moves to “Mode and server”. Escape must restore focus to the upload field. Check for both `PASS: AT-SPI` lines containing `upload to panel and back`. If AT-SPI dependencies are absent, the overall `PASS` cannot establish accessibility coverage.

## 5. Exercise failures on a dedicated test system

Use the [Linux scenarios](../../.github/workflows/linux.yml) in a disposable VM only with separate approval. Each scenario requires a fresh container starting with `lo` only, DNS `127.0.0.53`, `NET_ADMIN`, `/dev/net/tun` and `no-new-privileges`. Skip this stage if any prerequisite is missing. Never grant full host privileges.

- In [failures.sh](../../linux/flow-netd/tests/failures.sh), check conflicting routes, interrupted writes and a missing filter. The UID 10001 counter must increase before the filter and stay at zero after it. The marked control transport passes. A denied release preserves protection and unrelated rules.
- Repeat `--cancel`, `--system --deny`, `--system --check-policy --race --link --pause` and `--system --helper-restart` separately in [tunnel.py](../../linux/integration/tunnel.py). Permission denial leaves routes, DNS and filtering unchanged. Restart requires fresh HTTPS confirmation. Check the [egress observer](../../linux/integration/uplink.go): TAP sees both UDP controls and no unauthorized direct TCP/UDP during protection. Missing controls invalidate the result.
- Test the entire command-to-`offline` window with `--strict-request`. Separately compare the [filter witness timestamps](../../linux/integration/filter_trace.py) with TAP receipt times. Traffic can go directly to the network before installation. `--system --lost-before`, `--system --lost-active` and `--system --corrupt --lost` check withdrawal of status before HTTPS, after HTTPS and with a held filter. Subscription timestamps measure IPC delivery. Window drawing is outside this measurement.
- On macOS, follow the [dedicated VM plan](../../Scripts/qa/kill-switch-darwin.md) with an independent observer. Compare direct controls before and after protection with traffic through the synthetic proxy during protection. See `Docs/security/NETWORK-SAFETY.en.md` for authorization requirements.

On physical Macs and Linux machines of the target architectures, check sleep and wake, Wi-Fi/Ethernet transitions, system permission prompts and crash recovery on an isolated network. On Mac, check the panel on two displays and in a full-screen Space, Escape, window close and reopen, and VoiceOver. On Linux, check a real Wayland/X11 session, keyboard navigation and Orca. Verify focus and legibility in both themes at minimum window size.

<a id="measure"></a>

## 6. Repeat the `mac-linux-v1` measurements

To recalculate existing results, [verify the report](../reports/README.en.md#verify-the-files). A new run requires a dedicated Apple silicon Mac, Rosetta, local Git history through 2.7.1, a verified Yams checkout, Python 3 and an existing Colima instance. Check paths and permissions under a test account before starting the [54 cases](../../Scripts/qa/measure-suite.py). Keep the lab free of concurrent builds. Record the OS, tools, power source and background workload.

1. Prepare the [Mac test apps](../build.en.md) and their matching `flow-policy` archives. Export `FLOW_TEST_APPS` and `FLOW_TEST_POLICIES`. The first directory must contain `arm64/Flow.app` and `x86_64/Flow.app`. The second needs `arm64/libflow_policy.a` and `x86_64/libflow_policy.a`. Keep the app in `/Applications` out of this test. The runner builds and runs each architecture in turn because SwiftPM can share a `Release` directory.
2. Set `FLOW_LAB_BUILDER` to the name of the prepared trusted container in the `colima` Docker context. Set `FLOW_STAGE` and `FLOW_PREVIOUS_STAGE` to the absolute `staging` directories inside that container for the candidate and 0.1.0-1. Each needs `arm64` and `amd64` with verified copies of `flow`, `flowd`, `flowctl`, `sing-box` and `xray`. Compare the previous binaries with `collection.linux_baseline` in [the report](../reports/2.7.2-58/report.json). On the Mac, put those previous checksums in `arm64.sha256` and `amd64.sha256` in directory `BASELINE`. Use SHA-256, two spaces and the program name per line.
3. Prepare the candidate sources in `/flow` in the builder, along with Cargo dependencies and an x86_64 cross compiler. The target libraries must be under `/usr/lib/x86_64-linux-gnu` and stock QEMU 10.2.1 at `/artifacts/qemu-x86_64`. The [preparation script](../../Scripts/qa/prepare-benchmark-tools.py) compares source hashes, invokes Cargo offline in Release mode for the GTK and SQLite benchmarks and records the output hashes. If an existing `gtk-perf` differs, stop and check the builder. The [collector](../../Scripts/qa/measure-colima.py) checks ELF architectures and the translator digest.
4. Export three local image names. The lab used Ubuntu 26.04 with GTK, D-Bus and Xvfb for `FLOW_DESKTOP_ARM64` and `FLOW_DESKTOP_AMD64`, and Ubuntu 24.04 with Python 3.12 and `setpriv` for `FLOW_GENERATOR_ARM64`. Check [package versions and image hashes](../reports/2.7.2-58/supporting/environments.json) and the [test stage](../../linux/Dockerfile) dependencies. Keep UID 10001 free and use a private bus. Each container runs with loopback only and `no-new-privileges`. No system tunnel, host mounts or host display are in scope.
5. Set `RUN` to a new absolute path outside the sources. List the jobs, prepare the benchmarks, run the series and save the `collection` object for the [report generator](../reports/README.en.md#prepare-the-next-report). Copy `linux-benchmarks.json` into `supporting/` alongside `scans.json` before computing `input_sha256`.

```bash
python3 -B Scripts/qa/measure-suite.py
mkdir -m 700 "$RUN"
python3 -B Scripts/qa/prepare-benchmark-tools.py "$FLOW_LAB_BUILDER" "$RUN/linux-benchmarks.json"
python3 -B Scripts/qa/measure-suite.py --run "$RUN"
python3 -B Scripts/reports/record.py --describe "$BASELINE" "$RUN" > "$RUN/collection.json"
```

Expect `Completed: 54 of 54` and an empty failure list. To retry a **failed** case, use `--run "$RUN" --only arm64-stream`. The [recorder](../../Scripts/reports/record.py) stores results under `raw/`, the run identifier and source hashes in `receipts/run.json`, and order and timing in `receipts/steps.jsonl`. After a failure, the original attempt stays under `receipts/attempts/`. Review each nonempty error JSON for personal data and retain the exact bytes as `supporting/attempt-NUMBER-NAME.json`. Stop preparing a public report if it contains private data. A resumed run skips successful jobs. Start a fresh run to repeat a successful case or if the sources, environment or tested programs change.

In the [TCP fixture](../../linux/integration/stream.py), expect 1,314 successful receiver handshakes across 54 combinations. If `progress.phase` is `connect`, check the mode, connection index, `connect_ns`, receiver counters and `socks_rep` if available. Code 1 means general failure. `wall_s` covers the entire run. The [interrupted study](../reports/2.7.2-58/supporting/interrupted.json) retains the original failures with the earlier diagnostics.

Without the previous kit, Rosetta or Colima, run the [native CI benchmarks](../../.github/workflows/performance.yml) as a separate exercise. CI tests the current Linux version on the runner architecture. Under `mac-linux-v1`, x86_64 runs via QEMU, and the TCP/UDP generator remains ARM64 on both targets. Keep the two profiles separate.

<a id="additional"></a>

## 7. Check delayed replies and prototypes separately

On Mac, use a separate `FLOW_APP_OUTPUT` test app per architecture and a new file `NEW_JSON` outside the bundle. The [quota commit control](../../Scripts/qa/measure-debits.py) uses temporary databases and the 2.7.1 and candidate sources. Expect 27 rows of 101 timed charges plus 16 warm-ups each.

```bash
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -I -B \
  Scripts/qa/measure-debits.py "$FLOW_APP_OUTPUT" "$NEW_JSON"
```

On Linux, use the prepared `flow-test` image for the [Xray comparison](../../linux/integration/xhttp_perf.py), [late UDP replies](../../linux/integration/udp_tail.py) and [delivery to the gateway](../../linux/integration/udp_delivery.py). Select a separate directory `EXTRA` and a fresh container per trial. These commands use the image architecture for the app and generator. In the local study the generator ran on ARM64 even for the x86_64 binaries.

```bash
mkdir -m 700 "$EXTRA"
for fixture in xhttp_perf udp_tail udp_delivery association_check association_load group_datagrams; do
  opts=()
  if [[ "$fixture" == association_load ]]; then opts=(--ulimit nofile=8192:8192); fi
  docker run --rm --pull=never --network none --security-opt no-new-privileges "${opts[@]}" flow-test bash -eu -c '
    useradd -m -u 10001 flowtest
    setpriv --reuid=10001 --regid=10001 --clear-groups env HOME=/home/flowtest \
      timeout 1200 python3 -B "integration/$1.py"
  ' flow-measure "$fixture" > "$EXTRA/$fixture.json"
done
```

For XHTTP, expect 18 rows: standalone Xray and Flow, 1, 8 and 64 connections, three trials each. All replies must match the requests. For UDP expect 27 rows: three paths at three rates with three repetitions. Check `sent = by_1s + later + unanswered` in each row. `ok: true` indicates completion. Check for missing replies separately and compare with the [criteria and observations](PERFORMANCE.en.md).

For `udp_delivery`, expect 18 rows: three paths, six repetitions, 2,048 sends per run over 64 associations. All sockets share the 512 packets/s rate. `not_at_gateway` lists request IDs unseen by the test gateway at inspection. `gateway_send_failed` lists requests for which the gateway could not confirm sending a reply. `closed` lists the indices of closed TCP control connections. Each surviving association receives one new probe with a distinct ID after the timing window. Its result leaves `unanswered` unchanged. The kernel UDP counters cover the whole container network namespace.

In [association_check](../../linux/integration/association_check.py), check 12 cases: a child holds the TCP control socket, the UDP socket or both, with and without a pending reply, with and without quotas. Expect two successful transfers with duplicate descriptors in one process. Once the child shares a descriptor, the new request must stay out of the gateway. With quotas enabled, expect 4 B for the request already sent and 0 B for the refused request.

Repeat `association_check.py --with-neighbors` in a fresh container. While the child holds the socket, another process starts 96 short-lived children. Expect `child_exits: 96` and `delivered_after: 0` in each of the 12 rows.

In [association_load](../../linux/integration/association_load.py), another process under the same UID opens 0, 1,024 or 4,096 extra descriptors. Repeat each case while that process starts and reaps 96 children. Expect 96 replies across eight associations and an empty `closed` list in each of the six rows. Each trial ends at the first missed reply. Check both `sent` and `received`.

In [group_datagrams](../../linux/integration/group_datagrams.py), two groups of the same program send requests over four warm associations. The gateways hold their replies until all four requests arrive. Expect 24 B total usage after warm-up and 72 B after the parallel exchange. Once the first group reaches its quota, its next two requests must fail while the second group continues. After restart expect group usage of 32 and 64 B, totaling 96 B. During the exchange, the app sends and receives 48 B each way.

<a id="udp-quota"></a>

### Socket handoff during a quota debit

The [pre-commit test](../../linux/integration/association_quota.py) needs a fresh container from the local `flow-builder` image (`builder` stage). The [build script](../../linux/integration/association_quota.sh) uses the offline Cargo cache. It copies the sources to a temporary directory, adds a synchronization point to that copy and checks that the regular `flowd` lacks its marker. Keep the test binary in the lab.

```bash
docker run --rm --pull=never --network none --security-opt no-new-privileges \
  flow-builder bash linux/integration/association_quota.sh
```

Check three cases in each direction. Both requests pass in the control case, with 48 B used after reopening the database, including warm-up. In the other cases, a second process acknowledges receipt of a duplicate TCP or UDP socket before the writer commits. Expect `duplicate_ack: true`, one 4 B debit, no delivery after the handoff and `followup_B: 0`. The final `reopened_B` value is 14 B on upload and 18 B on download. A later refusal to forward the packet leaves the committed debit intact.

For the [prototype comparison](../../linux/integration/toolkit/series.py), use a separate ARM64 Linux container with UID 10001, GTK 4, libadwaita, Qt 6 Widgets with the Wayland plugin, `g++`, `pkg-config`, D-Bus, Xvfb, xauth and Weston. From the source root run `python3 -B linux/integration/toolkit/series.py "$NEW_WORK"` with a new directory outside the sources. Save the four JSON output lines as separate files. For each `backend` and `expected_scale` combination, expect 60 launches, 30 per prototype. Check the run ID, hashes of both programs and their sources, and the times in `receipt`.

<a id="power"></a>

## 8. Measure power on a physical laptop

1. Use one test laptop on one power plan. Record the model, OS, brightness, charge, radios and background processes. Wait for a stable temperature. For whole-device power, use an external meter or a battery energy counter with known resolution.
2. Alternate between idle without Flow and idle with Flow running, VPN off and window closed. Measure each state for 15 to 30 minutes. Use at least three pairs and alternate their order. Run separate series for the panel, proxy and any authorized system tunnel. Use controlled traffic for network tests.
3. Record energy at the start and end, duration and sleep events. Divide joules consumed by elapsed seconds. Compare the power difference in watts within each pair. Report variation and measurement uncertainty. Mark the result inconclusive if the instrument cannot resolve 0.2 W.
4. On Linux, record the available `powercap` domains and counter ranges. Account for wraparound. Do not sum overlapping domains. On Mac, separate `ri_energy_nj` process estimates from laptop readings. Leave missing counters blank.
