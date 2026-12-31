# Flow for Linux

[Русский](README.md)

Local experimental build 0.1.0-2 (IPC 1.5). The GTK 4 window and the `flowctl` command-line client share the `flowd` user service. Closing the window keeps the connection active. The system tunnel requires a separate `flow-netd` service and polkit authorization.

| System | ARM64 | x86_64 |
|---|---|---|
| Ubuntu 24.04 LTS, Ubuntu 26.04 LTS, Debian 13 | `flow_0.1.0-2_arm64.deb` | `flow_0.1.0-2_amd64.deb` |
| Fedora Workstation 45 | `flow-0.1.0-2.aarch64.rpm` | `flow-0.1.0-2.x86_64.rpm` |

These are test targets. Container checks do not cover OS startup, graphical login, workstation security policies or physical sleep. Use the unsigned local packages only in an isolated test environment. To verify a file, obtain its SHA-256 checksum from a trusted source for the same build.

## Installation in an isolated test environment

Check the architecture with `uname -m`. Install **one** full package using your system’s package manager. On Ubuntu and Debian, run this command from the package directory:

```bash
sudo apt install "./flow_0.1.0-2_$(dpkg --print-architecture).deb"
```

On Fedora:

```bash
sudo dnf install "./flow-0.1.0-2.$(uname -m).rpm"
```

If your installation policy requires a publisher signature, wait for a signed package. Keep package manager checks enabled.

For a server, `flow-headless` provides the CLI, both services and sing-box. You can add `flow-ui` for a graphical session and `flow-xray` for XHTTP. Both add-ons require the exact same `flow-headless` release. The full `flow` package includes all components and conflicts with the separate packages.

## First launch

Open Flow from the applications menu or run `flow --panel`. Run the GUI and `flowctl` as a regular user. The user session needs D-Bus and `systemd --user`. On the first request, the client asks systemd to start `flowd.service`. Run `flowctl doctor` to see which features the installed components support.

In **Traffic**, select **Now** for live rates or **Today**, **7 days**, **30 days** or **Custom range** for a chart and comparison. Flow tracks network interfaces and apps separately. App history is off by default. When enabled, Flow stores app paths and local proxy traffic volumes for 30 days.

For a first check, open **VPN**, import a server, select the local proxy and configure one app to use its address. The default is `127.0.0.1:1080`. A `proxy` response from `flowctl status` means the local port is ready. Test the site you need in that app. Other apps keep their existing routes.

**System mode changes DNS, routes and firewall rules for the entire computer.** Traffic may go directly to the network until the filter is in place, including while Flow waits for authorization. You need local console access to the test machine because the filter can cut off remote access if the connection fails. Read the [recovery instructions](recovery.en.md) before testing.

The experimental [managed tunnel](recovery.en.md#managed-tunnel) supports app rules, launch groups and quotas. It is designed for a single user. Flow blocks traffic from other users and unverified processes. A launch group covers a POSIX session. Compatibility with Flatpak and Proton remains unverified.

## Documentation

- [Commands, modes, limits and data storage](commands.en.md)
- [Transfer rules between Linux and Mac](routes.en.md)
- [Recover from a failure and update packages](recovery.en.md)
- [Build and test in containers](build.en.md)

Flow code is available under the [MIT license](../LICENSE). Engines and dependencies have their own licenses. If your system installs documentation, see `/usr/share/doc/PACKAGE_NAME/notices/` for the package contents, source patches for sing-box and checksums. Engine manifests sit alongside the engines in `/usr/libexec/flow/`.
