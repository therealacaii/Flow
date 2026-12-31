# Flow

[Русский](README.md) · [Published Mac releases](https://github.com/therealacaii/Flow/releases/latest) · [Mac help](Sources/FlowMeter/en.lproj/FlowHelp.md) · [Linux test kit](linux/README.en.md)

Flow shows which apps use your connection and how much data they transfer. You can connect to your own VPN server, choose routes for new connections and set usage limits.

The Mac client uses SwiftUI and AppKit. The Linux client uses GTK 4 and a separate user service. Closing the workspace keeps the session running. This branch includes work for ARM64 and x86_64 on both systems. Check [platform coverage](Docs/quality/COMPATIBILITY.en.md) before choosing a build.

## Get started on macOS

1. Check the [release assets](https://github.com/therealacaii/Flow/releases/latest). `Flow-X.Y.Z.dmg` is for Apple silicon. Intel needs a separate `Flow-X.Y.Z-x86_64.dmg`. If that file is missing, the release has no Intel image.
2. Before opening the image, compare its SHA-256 with the value for that filename in the release notes. For example, `shasum -a 256 "$HOME/Downloads/Flow-2.7.1.dmg"` prints the hash for version 2.7.1. Stop if it differs. The 2.7.1 build has no GitHub attestation.
3. Open a trusted image, drag Flow to Applications and start it there. Click ↑↓ in the menu bar. Local ad hoc signatures cannot identify the publisher. macOS can block an unnotarized app. See [Apple’s guidance](https://support.apple.com/en-us/102445).

On the same Mac and user account, quit the previous version before replacing it. Keep the bundle identifier and Keychain access intact. Version 2.7.0 and later can migrate 2.5.x settings and profiles if the destination has no new data. History from before the identifier change in 2.6.0 stays in the old directory.

## Check traffic and choose routes

Choose **Traffic → Now** for live download and upload rates. Switch to **Today**, **7 days**, **30 days** or **Custom range** to review usage and compare it with the preceding interval when records are available. Today starts at local midnight. A gap means that usage is unknown. The archive was called History in 2.7.1.

For example, you can route an office portal through a particular server in Safari. In VPN, import the provider’s link, choose the sites and apps mode, add the portal domain, select the server and narrow the rule to Safari. Compare the saved rules and the draft in the preview. Check the result for a second browser before saving. Existing connections may retain the old route. See [traffic and VPN behavior](Docs/traffic-and-vpn.en.md).

On Mac, the system tunnel requires administrator authorization. Per-app limits use the Mitmproxy Redirector extension. Subscription updates can disclose a persistent identifier, device type and macOS version to the provider. A lookup for related site addresses can fetch the page and its linked resources. See [privacy and retention](PRIVACY.en.md).

On Linux, use the [installation and first-run guide](linux/README.en.md). Flow runs as an ordinary user. A separate system helper requests permission for routing, DNS and filtering. **Traffic can go directly to the network until the Linux firewall is installed.** Read the [recovery procedure](linux/recovery.en.md) before testing a system tunnel.

## Security & Transparency

For **2.7.2 (59)**, check the installers against `checksums.sha256` and attestations from the same [release](https://github.com/therealacaii/Flow/releases). `Flow-report-2.7.2-59.zip` contains the Actions report, sources and [historical reports](Docs/reports/README.en.md). The benchmarks and internal audit cover local build 58. Its hashes do not identify the new DMGs.

[![Flow checks](https://github.com/therealacaii/Flow/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/check.yml)
[![Linux](https://github.com/therealacaii/Flow/actions/workflows/linux.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/linux.yml)
[![Security](https://github.com/therealacaii/Flow/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/security.yml)
[![CodeQL](https://github.com/therealacaii/Flow/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/codeql.yml)

Badges reflect `main` once the workflows have run. The local macOS 2.7.2 (58) and Linux 0.1.0-2 candidates are for isolated testing. GitHub Actions did not run for this working tree. There has been no independent third-party audit.

- [Offline HTML report](Docs/reports/2.7.2-58/index.html#en-overview) · [Report history](Docs/reports/README.en.md) · [Test records](Docs/reports/2.7.2-58/test-results.json). Open the HTML on your device. Keep the adjacent files for access to raw data.
- [Security policy](SECURITY.en.md) · [Internal audit](Docs/security/SECURITY-AUDIT.en.md) · [Changes](Docs/security/SECURITY-CHANGELOG.en.md) · [Architecture](Docs/security/SECURITY-ARCHITECTURE.en.md) · [Threat model](Docs/security/THREAT-MODEL.en.md) · [Network tests](Docs/security/NETWORK-SAFETY.en.md).
- [Privacy](PRIVACY.en.md) · [Connection diagrams in HTML](Docs/reports/2.7.2-58/index.html#en-dataflow) · [Report a security issue](Docs/security/RESPONSIBLE-DISCLOSURE.en.md).
- [Verify a build](Docs/quality/REPRODUCIBLE-BUILDS.en.md) · [Checksums](Docs/reports/2.7.2-58/checksums.sha256) · [CycloneDX SBOM](Docs/reports/2.7.2-58/sbom.cdx.json) · [Licenses and dependencies](Docs/security/DEPENDENCIES.en.md).
- [Performance](Docs/quality/PERFORMANCE.en.md) · [Testing](Docs/quality/TESTING.en.md) · [Build for macOS](Docs/build.en.md) · [Build for Linux](linux/build.en.md).

## License

The original Flow application code uses the [MIT license](LICENSE). Third-party components, including sing-box and Xray, retain their own licenses. The distribution includes notices and engine source information.
