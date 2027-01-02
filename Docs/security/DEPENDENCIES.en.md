# Flow dependencies

[Русский](DEPENDENCIES.md) · [Security architecture](SECURITY-ARCHITECTURE.en.md)

For [release v2.7.2](https://github.com/therealacaii/Flow/releases/tag/v2.7.2), use the [software bill of materials (SBOM)](https://github.com/therealacaii/Flow/releases/download/v2.7.2/sbom.cdx.json) and [installer checksums](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256). The release includes Flow 2.7.2 (59) for macOS and experimental Linux 0.1.0-2 packages for isolated testing only. The [Actions report archive](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-report-2.7.2-59.zip) contains inventories by OS and architecture under `2.7.2-59/inventories/`.

## Local candidate inventories for 2.7.2 (58)

The table and [combined SBOM](../reports/2.7.2-58/sbom.cdx.json) cover the local macOS 2.7.2 (58) and Linux 0.1.0-2 kit. To verify a specific file, select its OS and architecture.

| Build | CycloneDX 1.5 | Entries in `components` | `pkg:cargo` | `pkg:golang` |
|---|---|---:|---:|---:|
| macOS arm64 | [mac-arm64](../reports/2.7.2-58/inventories/mac-arm64.cdx.json) | 178 | 53 | 110 |
| macOS x86_64 | [mac-x86_64](../reports/2.7.2-58/inventories/mac-x86_64.cdx.json) | 178 | 53 | 110 |
| Linux arm64 | [linux-arm64](../reports/2.7.2-58/inventories/linux-arm64.cdx.json) | 263 | 140 | 108 |
| Linux amd64 | [linux-amd64](../reports/2.7.2-58/inventories/linux-amd64.cdx.json) | 263 | 140 | 108 |

The last two columns count entries by package URL (`purl`). The other 15 entries in each file include programs, local libraries and other components. The four inventories have no `dependencies` graph. Use the manifests and lockfiles to trace dependency chains.

## VPN engines on both platforms

Flow runs sing-box and Xray as separate processes. The [shared build settings](../../linux/engines/pins/sources.sh) specify Go 1.27.5, build tags, versions, revisions and SHA-256 digests of GitHub source archives. The scripts verify the tag archives and install Flow's `go.mod` and `go.sum` from each engine's directory. They build with `-mod=readonly` and run `go mod verify`.

| Source | Engine license | Direct and indirect modules |
|---|---|---|
| SagerNet/sing-box 1.14.12, `68c269c0f816` | GPL-3.0-or-later | [sing-box/go.mod](../../linux/engines/pins/sing-box/go.mod), including `golang.org/x/crypto` v0.62.0 |
| XTLS/Xray-core 26.12.22, `cb0b20ee851d` | MPL-2.0 | [xray/go.mod](../../linux/engines/pins/xray/go.mod), including `golang.org/x/crypto` v0.61.0 |

The engines can use different versions of the same module. `go version -m` lists the modules in each binary. The Go standard library has a separate entry (BSD-3-Clause).

- [macOS](../../Scripts/prepare-vpn-engine.sh): `Scripts/sing-box-*.patch` and additional Go files change connection ownership lookup, traffic observation, groups, TUN safeguards, failure handling, FakeIP and on-link routing. The build replaces `sing-tun` version `v0.9.7-0.20261226025414-09853d2cb194` with a local copy patched with `sing-tun-darwin-uplink` and `sing-tun-flow-tun-guard`. Extra tags enable WireGuard, OpenVPN and OpenConnect.
- [Linux](../../linux/engines/build.sh): the build applies `sing-box-inherited-tun.patch` and `sing-box-managed-tun.patch` to sing-box and adds `flow_linux.go` and `gate_linux.go`. It keeps the upstream `sing-tun` module. On both platforms the scripts build Xray with the selected modules without separate Xray source patches.

## macOS

| Component | Origin and scope |
|---|---|
| FlowMeter, FlowVPNHost, FlowVPNService | [Package.swift](../../Package.swift) and [packaging](../../Scripts/build-app.sh). The app and service share FlowVPNIPC. Only the app links the `flow-policy` 0.1.0 static library. Its direct dependencies are `serde` 1.0.230 and `serde_json` 1.0.157 from [Cargo.lock](../../Cargo.lock). |
| YAML | The only external SwiftPM dependency is jpsim/Yams 6.2.2, revision `a27b21e0c81c` in [Package.resolved](../../Package.resolved). Yams includes CYaml (libyaml). Both use MIT. With `--checkout`, the [Swift check](../../Scripts/security/check-swift.py) verifies the `Sources` and `Sources/CYaml` trees separately. |
| Python | The [runtime script](../../Backend/prepare-runtime.sh) verifies the SHA-256 digest of Astral's `python-build-standalone` 3.12.16+20261208 archive for each architecture. Flow ships CPython 3.12.16 (Python-2.0). [requirements.lock](../../Backend/requirements.lock) pins one wheel, `mitmproxy-macos` 0.12.16 (MIT), and its hash. The SBOM lists the Mitmproxy Redirector 2.0 archive separately. |
| Local capture adapter | The [build](../../Backend/native/build.sh) and [source preparation](../../Backend/native/prepare.py) scripts use a subset of mitmproxy/mitmproxy_rs 0.12.16 (`029c0b30bcd4`, MIT) with a Python bridge and peer checks. They produce `mitmproxy_rs.abi3.so` and leave the provider's system extension unchanged. |

The [adapter](../../Backend/native/Cargo.toml) directly depends on local `mitmproxy`, `anyhow`, `log`, `pyo3` 0.29.2, `pyo3-async-runtimes` and `tokio`. The [capture module](../../Backend/native/capture/Cargo.toml) also uses `prost`, `tokio-util`, `futures-util`, `tempfile` and the build dependency `cc`. A separate [Backend/native/Cargo.lock](../../Backend/native/Cargo.lock) pins these versions.

macOS 15.0 and later provides AppKit, SwiftUI, Network, SystemConfiguration, Security, CryptoKit, ServiceManagement and SQLite for [history](../../Sources/FlowMeter/HistoryStore.swift). System library versions depend on the installed OS.

## Linux

[Package contents](../../Packaging/linux/notices.py): the full `flow` package contains `flow`, `flowctl`, `flowd`, `flow-netd`, sing-box and Xray. `flow-headless` includes the CLI, both daemons and sing-box. Separate `flow-ui` and `flow-xray` packages require the same version of `flow-headless`. The SBOM table above covers the full package.

| Manifests | Direct external Rust dependencies |
|---|---|
| [flowd](../../linux/flowd/Cargo.toml), [flowctl](../../linux/flowctl/Cargo.toml) | Both use `serde_json`, `zbus` 6.12.0 and `futures-lite`. The daemon also uses `libc`, `serde`, `signal-hook`, `url`, `zeroize`, `async-io`. |
| [flow-ui](../../linux/flow-ui/Cargo.toml) | `gtk4` 0.9.7, `libadwaita` 0.7.2, `libc`, `serde_json`. |
| [Shared crates](../../crates) | `flow-policy` and `flow-protocol` use `serde` and `serde_json`. The protocol also uses `libc`. `flow-formats` adds `base64`, `percent-encoding` and `uuid` to the serialization dependencies. `flow-history` uses `serde`, `serde_json`, `libc` and `rusqlite` 0.44.0. Through `libsqlite3-sys` 0.41.0, `flowd` bundles SQLite 3.55.0 (public domain). |

[DEB and RPM requirements](../../Packaging/linux/package.py) include glibc ≥ 2.36, libgcc, systemd with PAM, D-Bus, polkit, curl, CA certificates, `setsid`, iproute and nftables. `systemd-resolved` appears under `Suggests`. The UI requires GTK ≥ 4.8, libadwaita ≥ 1.2, GLib, Pango, Cairo and GdkPixbuf. The full package also requires `secret-tool`. The distribution supplies these components.

## Licenses and checksums

[Flow's MIT license](../../LICENSE) covers the original standalone application code. Third-party code and modifications distributed as part of the engines retain their respective licenses. See `VPNEngine/`, `Backend/`, `FlowPolicy-LICENSES.txt` and `Flow-LICENSE.txt` under `Flow.app/Contents/Resources`. On Linux see `usr/share/doc/<package>/notices/`. Before redistribution, review the license texts, notices and availability of corresponding source and patches. SBOM license labels do not establish compliance.

The [SBOM generator](../../Scripts/security/inventory.py) records hashes with different scopes:

- Program hashes cover files in the inspected build. On Mac the `flow-policy` hash covers the static archive, and the adapter hash covers the final `.so` bytes.
- For crates.io packages the hashes come from archive checksums in Cargo.lock. Both [macOS](../../Scripts/policy-notices.py) and [Linux](../../Packaging/linux/notices.py) include build dependencies and exclude development-only edges. The target graph can be smaller than the full lockfile.
- [For Go](../../linux/engines/pins/notices.py), SHA-256 covers the upstream ZIP and `flow:go:sum` covers normalized contents. See `modified` and `flow:patches` for the patched `sing-tun` on Mac. For other source inputs see `flow:hash:scope`, such as `sqlite3.c`.

Some local modules and the Go standard library lack individual hashes. The inventories do not enumerate all internal components of the prebuilt Python and Redirector archives, system libraries or the build environment.

## Verification status

For build 59, see the [GitHub Actions checks](https://github.com/therealacaii/Flow/actions/runs/53206498870). The table below lists local results for the build 58 kit dated 2026-12-30 (UTC). Database dates are listed separately.

| Check | Result for these versions |
|---|---|
| `govulncheck` v1.11.0, [binary analysis](../../Scripts/security/scan-go.py) | Database updated 2026-12-16. SHA-256 digests matched the SBOMs for both engines across four targets. All eight results have empty symbol, package and module match lists. |
| `cargo audit` | Final reports: 179 entries in the main lockfile and 56 in the adapter lockfile, with no matches or warnings. The RustSec database contained 1712 entries and supplied no update date. |
| `cargo deny` | Local `licenses`, `sources` and `bans` checks exited with code 0. Each set had three duplicate version warnings. The adapter also had one unused license allowance. Local advisory checks used `cargo audit`. |
| `pip-audit` | No matches in the final `mitmproxy-macos` report or the separate check of 30 tool packages. Database date unavailable. The wheel check does not cover Redirector internals. |
| OSV SwiftURL | No `jpsim/Yams` name matches among 68 records. Latest record modification: 2026-12-15. The name check does not assess libyaml separately. |

The [workspace Cargo.lock](../../Cargo.lock) lists `syn` 2.0.119 and 3.0.12, `windows-link` 0.2.1 and 0.101.0, and `windows-sys` 0.59.0, 0.61.2 and 0.101.0. The [adapter lockfile](../../Backend/native/Cargo.lock) has the same set except `windows-sys` 0.59.0. Windows dependencies in a lockfile do not imply a Windows client.

The `earlier` section in the [scan results](../reports/2.7.2-58/supporting/scans.json) preserves the initial findings. Before the updates, `govulncheck` reported 44 symbol matches for sing-box on Mac, 31 for sing-box on Linux and 15 for Xray per target. The earlier 184-entry Rust lockfile matched `RUSTSEC-2026-0459` and had three warnings about unmaintained dependencies. Compare exact SHA-256 digests: the earlier binaries can differ from the performance baselines. Symbol or version matches cannot establish reachability in Flow.

The internal review of build 58 covered the manifests, packaging scripts and local results. That review did not use GitHub Actions. There was no external audit. Scanner coverage depends on database contents and cannot rule out defects in local changes.

## Verification and updates

Use the release manifest to [verify build 59](../quality/REPRODUCIBLE-BUILDS.en.md). The following commands check version pins, links and [checksums for the local build 58 kit](../reports/2.7.2-58/checksums.sha256). Run them from the repository root with `FLOW_ARTIFACTS` set to the absolute path of the build 58 `artifacts` directory. Expect `OK` for every listed file.

```bash
python3 -B Scripts/security/validate.py
manifest="$PWD/Docs/reports/2.7.2-58/checksums.sha256"
(cd "$FLOW_ARTIFACTS" && shasum -a 256 -c "$manifest")
```

In the prepared CI environment, [validate-bom.py](../../Scripts/security/validate-bom.py) checks CycloneDX 1.5 structure against local schemas from `cyclonedx-python-lib` 11.14.0. The script pins SHA-256 for all three schemas. URI, date and email format annotations are disabled. Verify package bytes separately.

When updating a dependency:

1. Verify the source, revision, license and SHA-256. Update the relevant manifest and lockfile. Refresh the expected hashes for Yams. For Go, also review `sources.sh`, both module selections, `ENGINES` and whether the patches still apply.
2. Compare direct and transitive dependencies. From the repository root, repeat the [security.yml](../../.github/workflows/security.yml) checks in a prepared environment with database access. [deny.toml](../../deny.toml) sets Rust policy. Install [Python tools](../../Scripts/security/requirements.txt) separately from the app runtime.

   ```bash
   for root in . Backend/native; do
     cargo audit --file "$root/Cargo.lock"
     cargo deny --workspace --locked --manifest-path "$root/Cargo.toml" --config "$PWD/deny.toml" check advisories bans licenses sources
   done
   python3 -B Scripts/security/check-swift.py --checkout .build/checkouts/Yams
   python3 -B Scripts/security/check-swift.py
   pip-audit --disable-pip --no-deps -r Backend/requirements.lock
   pip-audit --disable-pip --no-deps -r Scripts/security/requirements.txt
   ```

3. After building each architecture, repeat `scan-go.py` and `inventory.py` as in [check.yml](../../.github/workflows/check.yml) and [linux.yml](../../.github/workflows/linux.yml). Compare engine hashes, versions, patches and notices. Resolve discrepancies before refreshing the combined SBOM and checksums. Record database dates and CI results separately.
