# Flow security architecture

[Русский](SECURITY-ARCHITECTURE.md) · [Threat model](THREAT-MODEL.en.md)

macOS [2.7.2 (58), `CFBundleShortVersionString` and `CFBundleVersion`](../../Packaging/Info.plist) · Linux [0.1.0-2, `version` and `linux-release`](../../Cargo.toml), [`PACKAGE_VERSION`](../../Packaging/linux/notices.py).

Solid arrows trace data in one direction. Dotted arrows carry commands, file descriptors or metadata. TUN refers to a virtual network interface. The sources below each diagram also cover its arrows.

## macOS: local proxy

```mermaid
flowchart LR
  F[Flow] -. configuration via stdin .-> H[FlowVPNHost]
  H -. launch and supervision .-> C[sing-box]
  H -. readiness .-> F
  A[Client] -->|HTTP or SOCKS on loopback| C
  C -->|profile dependent| X[Xray] --> V[Server]
  C -->|if Happ is selected| Y[Local Happ SOCKS]
  C --> V
  C -->|direct rule| D[Destination]
  C -. name lookup .-> R[System DNS]
```

The processes run as the user. Flow writes the length and configuration to an input pipe. The helper checks that the core owns the listener and responds to SOCKS. Flow handles retries after unexpected termination. Listener readiness says nothing about server reachability. [VPNModel.connect](../../Sources/FlowMeter/VPNModel.swift), [VPNEngine.launch, publishIfReady, unexpectedExit](../../Sources/FlowMeter/VPNEngine.swift), [owns_listener, socks_ready, supervise](../../Scripts/vpn-engine-host.c).

The `mixed` inbound listens on IPv4 loopback without a user list. Rules apply to requests sent to this port. Clients can use their own DNS and open other connections outside the proxy. [VPNEngine.configuration](../../Sources/FlowMeter/VPNEngine.swift).

When Happ is selected, Flow checks the third-party process signature and Team ID, finds its local port and probes the connection. Further routing depends on Happ. [startThroughHapp](../../Sources/FlowMeter/VPNModel+Happ.swift), [isHapp, verifiedNode](../../Sources/FlowMeter/HappRelay.swift).

## macOS: TUN with temporary elevation

```mermaid
flowchart LR
  F[Flow as user] -. administrator prompt .-> O[osascript]
  O -. staged copies and SHA-256 .-> H[FlowVPNHost as root]
  F -. Unix socket: profile and commands .-> H
  H -. status .-> F
  H -. stdin .-> C[sing-box as root]
  H -. domains .-> S[SCDynamicStore]
  A[Applications] -->|selected routes| T[utun] --> C
  C --> P[Policy outputs]
```

When the app cannot establish an eligible Team ID, it requests a one-time administrator launch. The script copies the helper and core into a private root directory and checks SHA-256 against values from the app. Trust in those values depends on the origin of the build. [BundledTunnelLauncher.launch](../../Sources/FlowMeter/TunnelProfile.swift), [signingTeam, stageAndRun](../../Sources/FlowVPNIPC/FlowVPNIPC.swift).

## macOS: TUN through the registered service

```mermaid
flowchart LR
  F[Flow as user] -. registration .-> M[SMAppService]
  F -. XPC: socket path and hashes .-> S[FlowVPNService as root]
  S -. client UID and staged file checks .-> H[FlowVPNHost as root]
  F -. Unix socket: profile .-> H
  H -. guard status .-> F
  H -. launch .-> C[sing-box as root]
  H -. protected session: TUN descriptor .-> B[Backup process as root]
  A[Applications] --> T[utun] --> C --> P[Policy outputs]
```

With an eligible signature, Flow requires an enabled service. Missing approval stops startup. Both XPC peers require the expected identifier, a Developer ID certificate and a matching developer team. The service accepts one launch per connection, rejects UID 0 clients, gets the UID from XPC and validates the path and digest formats. It also checks the signatures of the staged copies. [RegisteredTunnelService.requireApproval, init](../../Sources/FlowMeter/RegisteredTunnelService.swift), [listener, runTunnel](../../Sources/FlowVPNService/FlowVPNService.swift), [signingRequirement, stageAndRun](../../Sources/FlowVPNIPC/FlowVPNIPC.swift).

### Common to both launch paths

- With protection enabled, the privileged router retains TUN while a separate user process behind an authenticated local proxy handles the primary server. This lets Flow switch the primary server independently of the router. [PreparedTunnel.init](../../Sources/FlowMeter/VPNTunnelConfig.swift), [ProtectedPrimarySession.replace](../../Sources/FlowMeter/ProtectedPrimarySession.swift), [VPNEngine.start](../../Sources/FlowMeter/VPNEngine.swift).
- Flow creates a `0700` directory. On the Unix socket, the app expects root and the helper checks the user's UID. Transfers have timeouts. The helper checks the initial message size (up to 2 MiB), digest, structure and exclusive system session lock. It receives core configuration that may contain secrets. [TunnelControl.accept, TunnelPeer.send, TunnelPayload](../../Sources/FlowMeter/TunnelProfile.swift), [connect_tunnel, matches_digest, run_host](../../Scripts/vpn-engine-host.c).
- sing-box sets routes using included and excluded networks. Full mode configures DNS over HTTPS (DoH); port 53 interception requires full mode without a direct default. IP range mode retains system DNS. The helper registers a local resolver for selected domains. The server name itself may need resolution before startup. [bootstrapAddresses, configuration, scopedDNS](../../Sources/FlowMeter/VPNTunnelConfig.swift), [register_site_dns](../../Scripts/vpn-engine-host.c).
- An ordinary session terminates its child core on loss of control. With protection enabled, the supervisor and backup can retain the TUN descriptor across router restarts. Queued packets may be discarded. Coverage depends on the routes. Flow tracks local readiness, server reachability and stop confirmation separately. Closing the channel after profile delivery does not establish cleanup. [supervise, supervise_guarded, supervisor_backup, drop_waiting_packets](../../Scripts/vpn-engine-host.c), [monitor, verifySessionEnd, holdRetainedGuard](../../Sources/FlowMeter/TunnelEngine.swift).

## macOS: application limits

```mermaid
flowchart LR
  F[Flow] -. JSON: commands and rule revision .-> P[Python and Rust/PyO3 adapter]
  P -. status and observations .-> F
  P -. Unix socket: app selection .-> E[Redirector extension]
  A[Applications] -->|new flows| E
  E -->|individual sockets for TCP and UDP flows| P
  E -->|outside selection| S[Normal macOS handling]
  P -. usage .-> Q[Quota database]
```

For the Python process, Flow builds only the local redirection and stream functions from `mitmproxy_rs`. The build checks the pinned revision's archive against a SHA-256 digest and applies an ad hoc signature to the compiled module. Mitmproxy Redirector and its network extension retain their original code and signatures. Before launch, Python checks both executable hashes and the bundle signature. [native/build.sh](../../Backend/prepare-runtime.sh), [revision, digest, codesign](../../Backend/native/build.sh), [assemble](../../Backend/native/prepare.py), [mitmproxy_rs.local, Stream](../../Backend/native/bridge/lib.rs), [prepare_host, validate_host](../../Backend/service.py).

The adapter opens a Unix socket in a randomized `0700` directory. For the control connection it obtains an audit token from the OS kernel and checks the extension signature, identifier and Team ID. Each flow must present the same peer token. Accepting the control connection and reading the initial flow message each have a five-second timeout. The message limit is 64 KiB. [listener, control, Peer.matches, handshake](../../Backend/native/capture/src/peer.rs), [flow_capture_token, flow_capture_verify](../../Backend/native/capture/peer.c), [protected_source](../../Backend/native/prepare.py).

`ready` means Python can receive commands; `active` reports Redirector startup. `rulesSubmitted` refers to an accepted rule revision. The adapter queues the selection when it changes. A `flow` event ties a specific observation to a rule and revision. The provider does not acknowledge enforcement of the entire revision and may leave a flow without process information to macOS. [RulesModel.start, receive, send](../../Sources/FlowMeter/RulesModel.swift), [Control.open, sync_spec, rules_submitted](../../Backend/service.py), [Policy, relay](../../Backend/relay.py), [TransparentProxyProvider.startProxy, handleNewFlow](https://github.com/mitmproxy/mitmproxy_rs/blob/029c0b30bcd4d27875eeaa6c08f54dc1c919fc01/mitmproxy-macos/redirector/network-extension/TransparentProxyProvider.swift).

When stopping an already connected module, Python sends a fresh selection that excludes all apps and waits up to 1.5 seconds for confirmation of the socket write. It then closes the local channel, awaits the startup outcome and worker completion, cancels remaining sessions and closes the database. A write timeout or shutdown failure results in `stopError`. The `stopped` event reflects local shutdown. Flow also waits for Python to exit. [Control.run, open, SUBMISSION_TIMEOUT](../../Backend/service.py), [Selection.submit, Completion.wait](../../Backend/native/capture/src/submission.rs), [local_redirector, server](../../Backend/native/prepare.py), [RulesModel.start, quitStopStatus](../../Sources/FlowMeter/RulesModel.swift).

## Linux: local proxy

```mermaid
flowchart LR
  U[flow-ui or flowctl] -. Unix socket .-> F[flowd as user]
  F -. stdin .-> C[sing-box]
  A[Client] -->|SOCKS or CONNECT| R[flowd relay]
  I[Socket and process data] -. owner .-> R
  R -->|internal SOCKS with password| C
  C -->|profile dependent| X[Xray] --> V[Server]
  C --> V
  C -->|direct rule| D[Destination]
```

The control protocol checks directory and socket ownership, peer UID, message size and read deadlines. `flowd` obtains the client's PID from the OS kernel. The UID check admits other processes under the same account. [peer_pid, receive_bounded, check_peer](../../crates/flow-protocol/src/lib.rs), [serve, accept](../../linux/flowd/src/daemon.rs).

The relay checks the local connection owner, reconfirms it for app-dependent restrictions and verifies the core process before internal authentication. The core uses a local resolver. After a failure, `flowd` limits rapid restarts. This mode does not engage the system packet filter. [identify, verify_peer](../../linux/flowd/src/identity.rs), [request, serve, login, copy](../../linux/flowd/src/relay.rs), [Launch.start, config, run](../../linux/flowd/src/engine.rs).

## Linux: system TUN

```mermaid
flowchart LR
  F[flowd as user] -. D-Bus: AcquireWatched .-> N[flow-netd as root]
  N -. authorization request .-> P[polkit]
  N -. after approval: filter then TUN and routes .-> K[OS kernel and nftables]
  N -. link DNS .-> R[systemd-resolved]
  N -. TUN and separately TCP via OpenTransport .-> F
  F -. WatchGuard: session ID .-> N
  K -. NFNLGRP_NFTABLES .-> N
  N -. read-only pipe: EOF .-> F
  K -. NETLINK_ROUTE .-> F
  F -. TUN and configuration .-> C[sing-box as user]
  A[Applications] --> T[flowtun0] --> C
  R -->|DNS| T
  C -->|optional Xray| B[flowd bridge] -->|marked TCP| V[Server IP and port]
```

`flowd` refuses to run as root. `flow-netd` runs as root with a `CAP_NET_ADMIN` capability bounding set in its systemd unit. The service checks the effective UID and system bus sender. `AcquireWatched` uses the same polkit checks as `Acquire`. `Release` also requires polkit authorization. `flowd` sends the IP address, port, transport type and session ID. The profile with credentials stays on the user side. [main](../../linux/flowd/src/main.rs), [CapabilityBoundingSet](../../linux/flow-netd/flow-netd.service), [method, authorize](../../linux/flow-netd/netd.c).

**When filtering starts.** The TAP observer received LLMNR packets (UDP/5355) after the connect request and before Flow installed the filter. The tests did not record when polkit granted approval or identify the source of the packets. After polkit approval, the service checks the initial network, local DNS stub and availability of nftables notifications. It installs the output filter with a `drop` policy before creating TUN. Initial exceptions cover loopback, a marked root TCP socket to the selected server and IPv6 neighbor discovery when needed. After setting routes and link DNS with the `~.` domain, the service adds the TUN exception. In ordinary TUN mode the VPN core handles port 53 DNS subject to block rules and sends DoH through the proxy to Cloudflare. [preflight, guard_install, setup](../../linux/flow-netd/network.h), [uses_stub, dns_set, transport](../../linux/flow-netd/netd.c), [config](../../linux/flowd/src/engine.rs), [observation method](../../linux/integration/tunnel.py).

**Descriptors and permissions.** `AcquireWatched` returns the TUN descriptor. If an older service lacks this method, `flowd` stops startup without retrying via `Acquire`. `OpenTransport` issues a TCP socket only to the current owner of a ready session. A separate `WatchGuard` call with the session ID is available to the D-Bus owner and, after owner loss, a recovery client with the same UID. The caller receives only the read end of a pipe. [method, transport](../../linux/flow-netd/netd.c), [acquire, watch_guard, Guard](../../linux/flowd/src/net.rs).

**Monitoring.** `flow-netd` subscribes to `NFNLGRP_NFTABLES` through `NETLINK_NETFILTER` before checking the actual table and keeps the privileged socket. An event, even in an unrelated table, or a monitoring error closes the pipe. `flowd` sees end of file (EOF) without the event payload. It monitors links, addresses and routes separately via `NETLINK_ROUTE`. Detection can lag behind a change. [arm_watch, retire_watch, wait_for_activity](../../linux/flow-netd/watch.h), [method](../../linux/flow-netd/netd.c), [Changes](../../linux/flowd/src/changes.rs).

**Exit verification.** When monitoring fails or the network changes, `flowd` resets the network generation to zero. At `generation = 0` the previous HTTPS check is invalid. `flowd` makes up to five `WatchGuard` attempts with increasing delays. Exhausting them can stop the tunnel. A new generation requires at least 400 ms without changes, an `active` reply to `Check`, a matching `GetSession` result and another event check. The `tunnel` status requires a fresh HTTP response to an HTTPS probe in that generation. The result lasts up to 60 seconds. [Progress.arm, TunnelWatch.tick, Witness.confirm, run](../../linux/flowd/src/engine.rs), [Observation, observed_phase, dispatch](../../linux/flowd/src/daemon.rs).

**Recovery.** If the core fails, `flowd` checks the network before retrying. The service can recognize a retained filter (`held`) even without a running core. To report `blocked` during recovery, `flowd` checks the session and obtains a fresh `WatchGuard` pipe. If the pipe closes, it reports `unverified` and rechecks in the background. On explicit disconnect, the service checks resource ownership, reverts link DNS and verifies that TUN is gone and routes are restored before removing the filter. Incomplete cleanup can leave networking blocked. [run](../../linux/flowd/src/engine.rs), [capability](../../linux/flowd/src/net.rs), [observe_guard, refresh_recovery](../../linux/flowd/src/daemon.rs), [state, release](../../linux/flow-netd/network.h).

## Linux: optional managed TUN

```mermaid
flowchart LR
  T[flowtun0] --> C[Modified sing-box]
  W[Network monitoring in flowd] -. network generation .-> G[flowd controller]
  C -. Unix socket: addresses, name, direction and size .-> G
  I[Sockets and processes] -. application and group .-> G
  G -. quota request .-> Q[flowd accounting]
  G -. permission and byte count .-> C
  C -->|admitted data| B[Same TUN transport]
  C -->|service DNS| R[DoH through proxy]
```

`flow-netd` retains network privileges. The controller in the user's `flowd` process checks core UID and PID, session freshness, flow ownership, group and rules. The core may inspect a prefix of the flow for a name. Opening a connection and transferring bytes require separate grants. Application data passes through the core; the control channel receives metadata. Service DNS is exempt from this check; other port 53 destinations are rejected. [listen, Controller.serve](../../linux/flowd/src/relay/managed.rs), [Begin, authorize, grant](../../linux/engines/gate_linux.go).

The mode requires a dedicated inbound type. An incompatible core should fail to start without falling back to ordinary TUN. An unknown owner or invalid controller reply stops admission. [config, managed_tun_requires_a_compatible_controller_and_pins_udp_destinations](../../linux/flowd/src/engine.rs), [Controller.serve](../../linux/flowd/src/relay/managed.rs), [TestInvalidOrAmbiguousGrantIsTerminal](../../linux/engines/gate_linux_test.go).

## Storage and metadata access

| Boundary | Data and privileges |
|---|---|
| macOS | Flow encrypts profiles and the probe cache with AES-GCM. A new Keychain key is accessible when unlocked on this device. The legacy vault has a separate key. [readSnapshot, publish, keychainKey, saveProbeCache](../../Sources/FlowMeter/VPNStore.swift) |
| Linux | When saving, `flowd` passes imported data through `secret-tool` to Secret Service. Settings retain a reference. Saving fails if the wallet is unavailable. Settings file permissions are checked separately. [Settings, validate_file, remember, unlock](../../linux/flowd/src/store.rs) |
| History | Counters and app information are stored separately from profiles. The Mac source is `nettop`; the Linux archive receives interface samples and counters when accounting is enabled. [netTop, processRow](../../Sources/FlowMeter/TrafficSource.swift), [sqlite3_open_v2](../../Sources/FlowMeter/HistoryStore.swift), [Archive.capture, record](../../linux/flowd/src/archive.rs) |
| Quotas | On both platforms, file-backed quota databases use the SQLite rollback journal (`journal_mode=DELETE`) and `synchronous=EXTRA`. Separate history databases retain `WAL`. [Budget.initialize](../../Backend/relay.py), [configure_writer, require_rollback_journal](../../crates/flow-history/src/budget.rs), [journal_mode](../../Sources/FlowMeter/HistoryStore.swift), [History.open](../../crates/flow-history/src/archive.rs) |
| Redirector logs | The adapter discards the launched Redirector's standard output and error streams. The provider itself calls the system logger with `.public` fields for the socket path, app selection, process information and some errors, including a flow description if handshake preparation fails. [protected_source](../../Backend/native/prepare.py), [TransparentProxyProvider.startProxy, handleNewFlow](https://github.com/mitmproxy/mitmproxy_rs/blob/029c0b30bcd4d27875eeaa6c08f54dc1c919fc01/mitmproxy-macos/redirector/network-extension/TransparentProxyProvider.swift) |
| Rust ABI on Mac | Swift passes the bytes of an imported rules document or rules and a preview query (domain, app path, IP, port and transport) to Rust. The caller owns the buffers. The contract passes neither a Keychain key nor a TUN descriptor. The library runs in Flow's address space with its privileges. [parse](../../Sources/FlowMeter/PortableRoutes.swift), [preview](../../Sources/FlowMeter/PortablePolicy.swift), [flow_routes_validate_v1, flow_policy_preview_v1](../../crates/flow-policy/src/ffi.rs) |
