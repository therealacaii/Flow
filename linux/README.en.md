# Flow for Linux

[Русский](README.md) · [Installation](#installation-in-an-isolated-test-environment) · [First launch](#first-launch) · [Documentation](#documentation)

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="../Docs/images/en/flow-banner.png">
  <img src="../Docs/images/en/flow-banner.gif" width="100%" alt="Flow: split tunneling, traffic monitoring and speed limits on macOS and Linux">
</picture>

[Release v2.7.2](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) includes the experimental Linux build 0.1.0-2 (IPC 1.5). Manage your connection from the GTK 4 window or with `flowctl`. The `flowd` user service keeps the connection active when you close the window.

Run `uname -m` to check your architecture: choose ARM64 for `aarch64` or x86_64 for `x86_64`. Download **one** full `flow` package for your system and the [SHA-256 checksums](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256).

> **For isolated testing only.** In system mode, traffic can go outside the tunnel before the filter takes effect, including while Flow waits for authorization. The filter can block remote access. Before testing, make sure you have local console access and read the [recovery instructions](recovery.en.md).

| System | ARM64 | x86_64 |
|---|---|---|
| Ubuntu 24.04 LTS, Ubuntu 26.04 LTS, Debian 13 | [arm64 DEB](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow_0.1.0-2_arm64.deb) | [amd64 DEB](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow_0.1.0-2_amd64.deb) |
| Fedora Workstation 45 | [aarch64 RPM](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow-0.1.0-2.aarch64.rpm) | [x86_64 RPM](https://github.com/therealacaii/Flow/releases/download/v2.7.2/flow-0.1.0-2.x86_64.rpm) |

These systems are test targets. Container checks do not cover OS startup, graphical login, workstation security policies or sleep on physical hardware.

## Installation in an isolated test environment

The DEB and RPM packages have no publisher signature. If your system requires one, wait for a signed package. Keep package manager checks enabled.

In the download directory, run `sha256sum FILENAME` with the package filename. Compare the result with the entry for that file in a trusted copy of `checksums.sha256` for v2.7.2. If the checksums differ, do not install the package.

On Ubuntu and Debian, run this command from the same directory:

```bash
sudo apt install "./flow_0.1.0-2_$(dpkg --print-architecture).deb"
```

On Fedora:

```bash
sudo dnf install "./flow-0.1.0-2.$(uname -m).rpm"
```

For a server, `flow-headless` provides the CLI, both services and sing-box. You can add `flow-ui` for a graphical session and `flow-xray` for XHTTP. Both add-ons require the exact same `flow-headless` release. The full `flow` package includes all components and conflicts with the separate packages.

## First launch

Open Flow from the applications menu or run `flow --panel`. Run the GUI and `flowctl` as a regular user. The user session needs D-Bus and `systemd --user`. On the first request, the client asks systemd to start `flowd.service`. Run `flowctl doctor` to see which features the installed components support.

In **Traffic**, select **Now** for live rates or **Today**, **7 days**, **30 days** or **Custom range** for a chart and comparison. Flow tracks network interfaces and apps separately. App history is off by default. When enabled, Flow stores app paths and local proxy traffic volumes for 30 days.

For a first check, open **VPN**, import a server, select the local proxy and configure one app to use its address. The default is `127.0.0.1:1080`. A `proxy` response from `flowctl status` means the local port is ready. Test the site you need in that app. Other apps keep their existing routes.

The system tunnel requires a separate `flow-netd` service and polkit authorization. It changes DNS, routes and firewall rules for the entire computer.

The experimental [managed tunnel](recovery.en.md#managed-tunnel) supports app rules, launch groups and quotas. It is designed for a single user. Flow blocks traffic from other users and unverified processes. A launch group covers a POSIX session. Compatibility with Flatpak and Proton remains unverified.

## GTK 4 interface

These examples use sample data. In Traffic, you can see download and upload rates for the past minute. Open VPN to check the local proxy address and the selected server.

![Traffic over the past minute and time range controls](../Docs/images/en/linux-traffic.png)

![Local proxy settings for the selected server](../Docs/images/en/linux-vpn.png)

## Documentation

- [Commands, modes, limits and data storage](commands.en.md)
- [Transfer rules between Linux and Mac](routes.en.md)
- [Recover from a failure and update packages](recovery.en.md)
- [Build and test in containers](build.en.md)

Flow code is available under the [MIT license](../LICENSE). Engines and dependencies have their own licenses. If your system installs documentation, see `/usr/share/doc/PACKAGE_NAME/notices/` for the package contents, source patches for sing-box and checksums. Engine manifests sit alongside the engines in `/usr/libexec/flow/`.
