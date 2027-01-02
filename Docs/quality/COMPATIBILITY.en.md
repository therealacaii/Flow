# Flow compatibility

[Русский](COMPATIBILITY.md) · [Verify a build](REPRODUCIBLE-BUILDS.en.md)

[Release v2.7.2](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) provides separate DMGs for Apple silicon and Intel Macs running macOS 15 or later. Pre-release checks for Flow 2.7.2 (59) included [launching the app from the DMG on macOS 15.8.3](https://github.com/therealacaii/Flow/actions/runs/53197514264/job/164762030208). The Intel build ran under Rosetta.

Linux 0.1.0-2 packages are experimental and intended for isolated testing only. The [release checks](https://github.com/therealacaii/Flow/actions/runs/53206498870) used containers for Linux. Testing on physical Intel Macs and Linux machines of both architectures remains outstanding.

All tables below, the [JSON matrix](../reports/2.7.2-58/compatibility.json) and the [test records](../reports/2.7.2-58/test-results.json) cover the local macOS 2.7.2 (58) and Linux 0.1.0-2 candidates. `Not tested` refers to that local run. Build 59 has a [separate Actions report](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-report-2.7.2-59.zip).

## Coverage labels

| Status | Meaning |
|---|---|
| Verified | The specific, limited check ran on the named physical device. No extrapolation to other modes. |
| Container tested | The check ran in a container on a shared kernel without translating the target code. |
| Emulated | Execution used Rosetta or QEMU. This label takes precedence even inside a container. |
| Partial | A subset was covered or a required property still needs verification. |
| Experimental | The mode is intended for testing and has known limitations. |
| Not tested | No confirmed result for this build. |
| Unsupported | The platform, format or scenario is outside this distribution. |

## Systems and installers

| Target | ARM64 | x86_64 | Scope |
|---|---|---|---|
| macOS 27.3.1 | Partial | Emulated | Apple M4 Pro with Rosetta for the second target. Native ARM64 file and local runtime check: Verified. System tunneling and full desktop behavior remain unverified. |
| macOS 15 and 26 | Not tested | Not tested | `15.0` is the deployment target. Earlier releases cannot establish startup for this candidate. |
| Ubuntu 24.04 LTS | Container tested | Emulated | DEB. The main x86_64 run passed. In one of [three repeats](../reports/2.7.2-58/supporting/linux-repeats.json), the client closed its pipe before replying. Python crashed on the previous build, followed by [six successful repeats](../reports/2.7.2-58/supporting/earlier-06-linux-repeats.json). |
| Ubuntu 26.04 LTS | Container tested | Emulated | DEB. Installation and module checks passed. The ARM64 accessibility fixture failed to handle a missing AT-SPI node. A separate run passed on X11 and Wayland with the same programs. |
| Debian 13 | Container tested | Emulated | DEB. The ARM64 observer again saw [LLMNR before firewall installation](../reports/2.7.2-58/index.html#en-label-test-watch-tunnel-trixie-system-managed-handoff-foreign-other-dns-check-policy). The [full package test](../reports/2.7.2-58/index.html#en-label-test-matrix-trixie-amd64) on x86_64 stopped while waiting for a test client. |
| Fedora 45 | Container tested | Emulated | RPM. Workstation is the target edition. Tests used a Fedora container. Full desktop and SELinux qualification are pending. |

Mac: `Flow-2.7.2.dmg` for Apple silicon and `Flow-2.7.2-x86_64.dmg` for Intel. These are separate apps. Ad hoc signatures do not authenticate the publisher. Neither image is notarized.

Linux: `arm64` and `amd64` in DEB names; `aarch64` and `x86_64` in RPM. The [full package and add-ons](../../linux/README.en.md) were tested separately. `flow-headless` does not require GTK or Xray. `flow-ui` and `flow-xray` need the exact same `flow-headless` release. Packages are unsigned. Six executables were checked per target. SQLite is bundled in `flowd`. Requirements include glibc 2.36 or later and, for the GUI, GTK 4.8 and libadwaita 1.2 or later. See [dependencies](../security/DEPENDENCIES.en.md).

Linux containers shared the ARM64 `6.8.0-117-generic` kernel. In the x86_64 TUN tests, polkit, `systemd-resolved` and networking tools remained ARM64. The fixture used a [modified QEMU](../../Scripts/qa/qemu-10.2.1-linux-user.patch) for socket support. Missing capabilities were tested for safe refusal. The emulation crashes have not been attributed to a specific component.

In [additional Debian trials](../reports/2.7.2-58/supporting/client-controls.json), the Python client under QEMU 7.0.0 received SIGSEGV during TCP handoff with both the local candidate and the previous build. When launched explicitly under QEMU 10.2.1, the client completed all 300 handoffs on the candidate. The first interrupted DEB test did not capture the child exit status. See [method and limits](../security/NETWORK-SAFETY.en.md).

## Features

| Action | Mac | Linux |
|---|---|---|
| Live rates and history | One [Traffic section](../../Sources/FlowMeter/FlowWorkspace.swift). Panel and window share the model. `nettop` and interface counters are separate. | The same [five periods](../../linux/flow-ui/src/network/periods.rs). App history is opt-in and covers only local proxy traffic. Managed TUN has live app readings. |
| Ranges and comparison | Today starts at local midnight. Seven and 30 days are rolling ranges. Custom intervals are available. | Equivalent date semantics, with minute-aligned archive queries. Requires IPC 1.5. On either system the previous interval can exceed 30-day retention. |
| Proxy | Local engines and synthetic fixtures. Live external Happ: Not tested. | Local SOCKS5 TCP/UDP and HTTP CONNECT. Seven protocols tested with local endpoints. Separate Xray for XHTTP. [Test method](../security/NETWORK-SAFETY.en.md). |
| System tunnel | Full, selected IP ranges or selected sites and apps according to settings. Real routes and DNS were left untouched in this run. | Experimental. One numeric IPv4 or global IPv6 server using TCP transport. Standard TUN disallows direct rules, other servers, app rules and active limits. [Compatibility checks](../../linux/flowd/src/net.rs). |
| Application controls and quotas | Signed third-party Redirector, local Python and Rust backend. Local-time quota calendar. | Local proxy and experimental managed TUN. Launch groups cover a registered POSIX session. Quota calendar in UTC. Service DNS is excluded. |
| Portable rules | Shared preview via C ABI with complex conditions handled in Swift. | `flow-routes` v1 transfers ordering and conditions. Local bindings and confirmation are required. [Transfer limits](../../linux/routes.en.md). |
| Window and service | Closing the workspace leaves the menu bar app running. Quitting with an active connection or limits requires confirmation. | Unprivileged GTK client, `flowctl`, Waybar and optional StatusNotifierItem. Window crash and separate UI removal were exercised with a live local proxy. |

Xvfb and Weston results cannot establish behavior under GNOME, Plasma, Orca or physical display scaling. Mac checks still need VoiceOver, full-screen Spaces, two displays and accessibility settings. Both platforms need physical sleep, network handoff and independent clean-install verification.

## Progress toward 3.0

Stages refer to the [original plan](../Flow-Audit-2026-12-30/Flow-Audit.md#linux-plan). Version numbers reflect the actual files.

| Stage | Available | Remaining |
|---|---|---|
| L0. Prototype | TUN creation and handoff, permission denial, [GTK and Qt comparison](PERFORMANCE.en.md), package trial. | Check system policy on a regular workstation. |
| L1. Service and CLI | `flowd` keeps the proxy running after the window closes. [Tests](../../linux/integration/window_exit.py) cover GTK restart, socket, process and generation. | Repeat with normal `systemd --user` startup and logout. |
| L2. Workspace | Import, panel, Traffic, status, diagnostics and [keyboard controls](../../linux/integration/accessibility.py). | Live GNOME, Plasma and XFCE sessions, Orca. |
| L3. System TUN | The unprivileged engine receives a descriptor. Tests cover routes, DNS, IPv4/IPv6, TCP and UDP inside TUN. | Real networks, interactive polkit and another VPN client. |
| L4. Protection and recovery | The client receives notice on filter loss. [Tests](../security/NETWORK-SAFETY.en.md) cover helper and engine crashes, retries and network recovery. | Protection from the connect command failed its criterion. Physical sleep and network handoff remain untested. |
| L5. Installation | DEB/RPM. All eight OS and architecture pairs completed the revision cycle 1 → 2 → 1 → 2 with data retention. | Publisher signatures, normal PID 1, security policies and investigation of emulation failures. |
| L6. Rules | [Application rules](../../linux/integration/routing.py), [POSIX groups](../../linux/integration/groups.py), multiple servers in local mode. | Flatpak and Proton: Not tested. No separate cgroup binding. |
| L7. Accounting and limits | Interface and proxy payload accounting, per-app and [group quotas](../../linux/integration/group_datagrams.py) for TCP/UDP, UTC calendar boundaries. | High UDP cost at 64 associations. Uncertain ownership stops forwarding. Global per-app BPF accounting is outside this kit. |
| L8. Two architectures | ARM64 and x86_64 packages for all four systems. [Rebuilds](REPRODUCIBLE-BUILDS.en.md) compared. | Device tests and maintenance costs. AppImage, Snap, musl and other distributions: Unsupported in this kit. |

There are eight Linux installers per architecture. In [audit58-07](../reports/2.7.2-58/supporting/linux-scenarios.json), 64 of 65 ARM64 commands and 66 of 67 x86_64 commands under QEMU exited with code 0. Durations totaled 579.02 s and 965.94 s respectively, including failures. Installation and rollback tests ran one at a time; other tests ran up to two at a time. Totals exclude image preparation, repeats and manual investigation. Estimating ongoing maintenance requires two release cycles.

### Mac and shared components

| Goal | Result in 2.7.2 (58) | Acceptance criteria still open |
|---|---|---|
| 2.7.2. User actions | Cancellation during delayed writes, explicit renewal of expired limits, a 15-minute period starting on activation and a pre-connect scope warning. | Repeat on a live desktop with real system dialogs. |
| 2.8. Rule clarity | Combine site and app conditions, review related addresses, [compare draft and saved policy](../../Sources/FlowMeter/RoutingRuleViews.swift) and inspect active state when available. | Check understanding of scope with 6–8 users. |
| 2.8.x. Statistics | Panel and window share a model. Missing samples have a distinct state. Archive writes use a queue. Server selection reuses unchanged labels. | Building the labels in isolation took longer. Visible window and panel timing remains open. |
| 2.9. Recovery | [Local proxy retries](../../Sources/FlowMeter/ProxyRetry.swift) after 2, 4 and 8 s. [Protected processes](../../Sources/FlowMeter/GuardedRetry.swift) back off to 30 s plus up to 10% jitter. Tested the return to 2.7.1 storage with synthetic data. | Live XPC, sleep, handoff, Developer ID, notarization and clean installation. |
| Shared layer | Local preview of portable conditions via Rust and a C ABI. [Contract tests](../../Tests/FlowMeterTests/PortablePolicyTests.swift) cover partial data, normalization and ordering. Transfers create a draft with local bindings. | Nonportable conditions need review on the second system. |
| 3.0. Coordinated release | Retains the 2.7.1 panel, SwiftUI, AppKit, XPC and Keychain. Both platforms document mode boundaries and [remaining risks](../security/SECURITY-AUDIT.en.md). | Independent audit, hardware qualification and [release conditions](RELEASE-CHECKLIST.en.md). Stable 3.0 status remains pending. |
