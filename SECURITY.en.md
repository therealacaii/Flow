# Flow security

[Русский](SECURITY.md) · [Privacy](PRIVACY.en.md) · [Threat model](Docs/security/THREAT-MODEL.en.md)

## Report a security issue

On the repository’s [Security tab](https://github.com/therealacaii/Flow/security), choose **Report a vulnerability** if available. Otherwise, ask the [maintainer](https://github.com/therealacaii) for a private channel. Limit any public issue to a request for contact details.

In private, include the version and build, OS, architecture, mode and package source. Describe the expected and observed behavior with a synthetic profile. Remove subscription URLs, keys, passwords, other users’ data and connection history. See the [disclosure procedure](Docs/security/RESPONSIBLE-DISCLOSURE.en.md).

## Version scope

[Flow 2.7.2 (59)](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) is available for macOS 15 or later. The Linux 0.1.0-2 packages in this release are experimental and intended for isolated testing only. There is no maintenance schedule for older branches. Reports about updates and data migration from older versions are welcome.

For build 59, see the [GitHub Actions report](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-report-2.7.2-59.zip) and [installer checksums](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256). The [internal audit for 2.7.2 (58)](Docs/reports/2.7.2-58/security-audit.en.md) covers only the local macOS and Linux candidates identified by the SHA-256 digests in that report. There has been no independent external audit.

## Protection boundaries

The local proxy serves configured applications only. An HTTPS check confirms a response to one request. It cannot determine the exit IP or show that every connection uses the same path.

- On a Mac, system tunneling needs elevated privileges. In an ad hoc build, the checksums used for installing the helper and engine come from the same app. They check the copy but cannot authenticate its publisher. The Developer ID configuration includes a persistent service that verifies the client. Route retention covers selected traffic and depends on the mode. See the [macOS fixture](Scripts/qa/kill-switch-darwin.md).
- On Linux, both tunnel modes change networking for the whole machine. Traffic can go directly to the network until the firewall is installed, including during authorization. A failure may leave it in place. Keep local console access available. See [recovery](linux/recovery.en.md).

A compromised OS, a host administrator and the VPN provider’s own actions limit what Flow can protect. See the [architecture](Docs/security/SECURITY-ARCHITECTURE.en.md), [network tests](Docs/security/NETWORK-SAFETY.en.md), [security changes](Docs/security/SECURITY-CHANGELOG.en.md) and [build verification](Docs/quality/REPRODUCIBLE-BUILDS.en.md).
