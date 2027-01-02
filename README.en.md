<h1 align="center">
  <picture>
    <source media="(prefers-reduced-motion: reduce)" srcset="Docs/images/en/flow-banner.png">
    <img src="Docs/images/en/flow-banner.gif" width="100%" alt="Flow for macOS and Linux on ARM64 and x86_64. Choose which connections use the VPN and which go direct.">
  </picture>
</h1>

<p align="center">
  <strong>Choose which apps and sites use your VPN.</strong><br>
  Track data usage, limit transfer speeds and set quotas.
</p>

<p align="center">
  <a href="#installation">Download Flow</a>
  · <a href="Sources/FlowMeter/en.lproj/FlowHelp.md">macOS</a>
  · <a href="linux/README.en.md">Linux</a>
  · <a href="Docs/reports/README.en.md">Reports</a>
  · <a href="README.md" lang="ru">Русский</a>
</p>

## Installation

[Release 2.7.2](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) includes Flow for macOS 2.7.2 (59) and the experimental Linux build 0.1.0-2. To connect, use your own VPN server or subscription.

> **Linux is for isolated testing only.** Traffic can go outside the system tunnel before the firewall takes effect. The filter can block remote access. Keep local console access and read the [network recovery guide](linux/recovery.en.md).

| System | ARM64 | x86_64 |
|---|---|---|
| macOS 15 Sequoia or later | [Apple silicon · DMG](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-2.7.2.dmg) | [Intel · DMG](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-2.7.2-x86_64.dmg) |
| Ubuntu 24.04 / 26.04 LTS, Debian 13 | [arm64 · DEB](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow_0.1.0-2_arm64.deb) | [amd64 · DEB](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow_0.1.0-2_amd64.deb) |
| Fedora Workstation 45 | [aarch64 · RPM](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow-0.1.0-2.aarch64.rpm) | [x86_64 · RPM](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow-0.1.0-2.x86_64.rpm) |

Check your download against the [SHA-256 checksums](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256). If the hash differs, do not open the file.

**macOS.** Open the DMG, drag Flow to Applications and launch it there. Click **↑↓** in the menu bar. The app has an ad hoc signature and lacks Apple notarization. [Gatekeeper may block it](https://support.apple.com/en-us/102445).

**Linux.** Choose one full `flow` package from the table and [install it with apt or dnf](linux/README.en.md). The packages lack publisher signatures. Run the GTK 4 app or `flowctl` as a regular user. The `flowd` service keeps your connection active when you close the window. For servers without a desktop, choose `flow-headless`.

<details>
<summary><strong>Verify the download and its origin</strong></summary>

In your downloads folder, set `file` to the name of your package. Use `shasum` to print its hash and the [GitHub CLI](https://cli.github.com/) to verify its attestation.

```sh
file=Flow-2.7.2.dmg
shasum -a 256 "$file"
gh attestation verify "$file" --repo therealacaii/Flow \
  --source-digest be2a1c671b3e789ba5e8da1badc39681532d8265 \
  --signer-workflow therealacaii/Flow/.github/workflows/check.yml
```

On Linux you can use `sha256sum "$file"`. An attestation links the file to its commit and workflow. It does not establish publisher identity.

</details>

## Choose what goes through the VPN

**On Mac**, select **Selected sites and apps**. New connections that match your VPN rules use the tunnel. Other traffic goes direct.

- **By app:** send Telegram through the main server and keep video calls on the direct connection.
- **By site:** choose the office server for `portal.example.org` and its subdomains in all browsers.
- **By site and app:** narrow the rule to Safari. A second browser will use the direct route unless another rule applies.

<details>
<summary><strong>Route an office portal through the VPN in Safari</strong></summary>

1. Click **↑↓** in the menu bar. Open **VPN → Add a server or subscription…** and paste your provider’s link.
2. Choose **Selected sites and apps** and expand **VPN rules**.
3. Enter the portal address in **Domain or link**, click **Add site** and select the office server.
4. Under the site name, click **Specify App…** and choose Safari.
5. Click **Test a rule** and enter the site and browser. Compare the draft with your saved rules and, if connected, your active rules. Try another browser.
6. Click **Save** and connect. Existing connections may keep their previous route.

</details>

![macOS: select a server and assign two sites to different VPN servers](Docs/images/en/vpn-routing.png)

**On Linux**, start with a local proxy. Import your server, enable the proxy and configure one app to use it. The default address is `127.0.0.1:1080`. Open the site in that app to check the connection. Other apps keep their existing routes.

![Linux: the local proxy is active for configured apps using the Berlin example server](Docs/images/en/linux-vpn.png)

You can [transfer rules between Mac and Linux](linux/routes.en.md). The file preserves rule order and conditions, including domains and IP networks. It excludes passwords, keys and subscriptions. After import, assign local apps and servers, review the draft and save it.

## See which app is using your bandwidth

Choose **Traffic → Now** for live download and upload rates. Switch to **Today**, **7 days**, **30 days** or **Custom range** to compare usage with the preceding interval. Gaps in the chart indicate missing measurements.

![Linux: download and upload rates for the past minute with five time ranges](Docs/images/en/linux-traffic.png)

Before a video call, limit downloads in another app for 15 minutes. The limit expires when the timer runs out. On a mobile hotspot, set a daily or monthly quota instead. Quotas follow local time on Mac and UTC on Linux.

On Linux, app rules and quotas require the local proxy or the experimental [managed tunnel](linux/recovery.en.md#managed-tunnel). The managed tunnel supports one user. [Compare modes](Docs/quality/COMPATIBILITY.en.md).

<details>
<summary><strong>Use the Mac menu bar panel and measure a call</strong></summary>

Click **↑↓** to see active apps and transfer rates. From the panel you can connect to the VPN or open **Traffic**.

<p align="center">
  <a href="Docs/images/en/menu-bar.png"><img src="Docs/images/en/menu-bar.png" width="300" alt="Flow menu bar panel with download and upload rates and app totals"></a>
</p>

In **Traffic**, click **Record activity**, select your calling app and start measuring. Stop the measurement when the call ends.

![macOS: traffic history chart and data usage by app](Docs/images/en/traffic-history.png)

If a site or mail server stops responding, open **Diagnostics** to check DNS and connectivity, identify the network interface and compare results with a saved baseline.

</details>

*The illustrations use sample data. The Linux views come from GTK widgets. The English Mac images adapt an earlier layout, where the Traffic archive was called History.*

<details>
<summary><strong>Update Flow on Mac and keep your settings</strong></summary>

Choose **Quit** before replacing the previous version. Use the same Mac and user account to keep your subscriptions, VPN rules, limits and settings.

Version 2.7.0 and later can migrate profiles and settings from 2.5.x if the destination has no new data. macOS may ask for Keychain access when you first open VPN. Flow retains the original files. Traffic history from before the identifier change in 2.6.0 stays in the old folder.

</details>

## Privacy and permissions

Flow stores your history and saved profiles on your device. Network requests depend on the features you use. For example, the Mac app contacts GitHub for updates and your provider for subscription refreshes. See [privacy and retention](PRIVACY.en.md).

**Linux:** app history is off by default. If you enable it, Flow stores app paths and local proxy traffic totals for 30 days. The system tunnel requires polkit authorization for `flow-netd` to change DNS, routes and firewall rules for the entire computer.

**Mac:** the system tunnel requires administrator authorization. Per-app limits use the Mitmproxy Redirector extension. Subscription updates can disclose a persistent identifier, device type and macOS version to the provider. The `User-Agent: Potok/2.2` header preserves compatibility with subscription providers. A lookup for related addresses can fetch the site and its linked resources through the VPN. [Traffic and VPN behavior](Docs/traffic-and-vpn.en.md).

## Security and reports

**2.7.2 (59):** [Report, source and audit archive](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-report-2.7.2-59.zip) · [SHA-256](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256) · [SBOM](https://github.com/therealacaii/Flow/releases/download/v2.7.2/sbom.cdx.json) · [Build](https://github.com/therealacaii/Flow/actions/runs/53206498870) · [Publication](https://github.com/therealacaii/Flow/actions/runs/53215698820).

[![Flow checks](https://github.com/therealacaii/Flow/actions/workflows/check.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/check.yml)
[![Linux](https://github.com/therealacaii/Flow/actions/workflows/linux.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/linux.yml)
[![Security](https://github.com/therealacaii/Flow/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/security.yml)
[![CodeQL](https://github.com/therealacaii/Flow/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/therealacaii/Flow/actions/workflows/codeql.yml)

Badges show the status of `main`. For the release report, extract the ZIP and open `2.7.2-59/index.html`. We tested Intel builds through Rosetta and Linux packages in containers. The [release notes](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) list known limitations and open CodeQL alerts. There has been no independent third-party audit.

- Local build **58**: [offline report](Docs/reports/2.7.2-58/index.html#en-overview) · [report history](Docs/reports/README.en.md) · [test records](Docs/reports/2.7.2-58/test-results.json). Its measurements and checksums cover the local files only.
- [Security policy](SECURITY.en.md) · [Internal audit](Docs/security/SECURITY-AUDIT.en.md) · [Changes](Docs/security/SECURITY-CHANGELOG.en.md) · [Architecture](Docs/security/SECURITY-ARCHITECTURE.en.md) · [Threat model](Docs/security/THREAT-MODEL.en.md) · [Network tests](Docs/security/NETWORK-SAFETY.en.md).
- [Privacy](PRIVACY.en.md) · [Connection diagrams in HTML](Docs/reports/2.7.2-58/index.html#en-dataflow) · [Report a security issue](Docs/security/RESPONSIBLE-DISCLOSURE.en.md).
- [Verify a build](Docs/quality/REPRODUCIBLE-BUILDS.en.md) · [Licenses and dependencies](Docs/security/DEPENDENCIES.en.md).
- [Performance](Docs/quality/PERFORMANCE.en.md) · [Compatibility](Docs/quality/COMPATIBILITY.en.md) · [Testing](Docs/quality/TESTING.en.md).

## Documentation

- [Mac guide](Sources/FlowMeter/en.lproj/FlowHelp.md) · [Linux guide](linux/README.en.md) · [flowctl commands](linux/commands.en.md).
- [Traffic, limits and VPN routing](Docs/traffic-and-vpn.en.md).
- Build from source: [macOS](Docs/build.en.md) · [Linux](linux/build.en.md).

## License

The original Flow application code uses the [MIT license](LICENSE). Third-party components, including sing-box and Xray, retain their own licenses. The distribution includes notices and engine source information.
