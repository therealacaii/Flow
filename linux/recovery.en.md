# Restore network access after Flow stops

[Русский](recovery.md)

Use the system tunnel and perform package operations only in an isolated test environment. Traffic may go directly to the network before the filter is in place.

Work from the local console using the account that started the tunnel. Network changes require polkit authorization. During a normal disconnect, Flow removes its rules, checks DNS and only then removes the filter. Apps can then access the network directly.

1. Run `flowctl status`. If the service is unavailable, check `systemctl --user status flowd.service` and `flowctl doctor`. After a crash, `flowd` may restart. Wait for a response to `status`.
2. For `starting`, use `flowctl cancel`. For `proxy` or `tunnel`, run `flowctl disconnect` if you want to end the session. Closing the window leaves the service running.
3. If the state is `unverified` with reason `verify_exit`, the connection awaits verification. To keep the tunnel, open **Diagnostics** and check an HTTPS site you know. The server will see the request. You will need a fresh check after one minute.
4. For `blocked` with reason `engine_retry`, the service may still restart the engine. It makes up to three retries with delays of 1, 2 and 4 seconds. To restore normal connectivity in `blocked` or `unverified`, run `flowctl recover --confirm` and confirm the action in the system dialog.
5. Check `flowctl status`. A successful recovery returns `offline`. If `doctor` still reports `tunnel_conflict`, another session or routing rules still prevent a new start. Check network access without Flow.

If the state remains unclear, check `systemctl status flow-netd.service` and `resolvectl status`. Make sure the system D-Bus and a polkit agent are available. If `systemd-resolved` is unavailable, first restore the system resolver using your OS tools. Repeat the recovery command. If the `/run/flow-netd/session` journal is damaged, preserve it for the administrator. Do not manually clear nftables tables, state files, the routing table or another VPN’s rules.

## Startup requirements

System mode uses a full tunnel. The server needs a numeric IPv4 or global IPv6 address, TCP transport and a port other than 0, 53 or 853. Supported profile types are VLESS, VMess, Trojan, AnyTLS, HTTP(S) and SOCKS. XHTTP requires Xray. Direct routes and secondary server selection require local mode. Standard TUN rejects app rules, launch group rules and active limits.

Check `flowctl doctor` before connecting. You need TUN, nftables, iproute2, polkit and `systemd-resolved` with `127.0.0.53` as the only nameserver in `/etc/resolv.conf`. Flow configures DNS on its own interface. Queries travel through the tunnel to `cloudflare-dns.com` (`1.1.1.1:443`). Blocking service DNS can prevent startup. Even when Flow blocks a connection to a domain, the DNS query may reach the resolver.

Use this mode only on a test machine with local console access. Traffic may go directly to the network before the filter is in place, including while Flow waits for authorization. If this is unacceptable, do not use this mode. Once installed, the filter restricts outbound IP traffic from the computer. It allows loopback, transport from the system service to one server and required IPv6 neighbor discovery messages.

An nftables change, even in another table, may require a new HTTPS check. If a privileged process removes the filter, blocking stops. The notification arrives later and does not restore the deleted rules. Protection for forwarded traffic from other network namespaces, internet sharing and virtual machines remains unverified. Flow does not provide continuous protection before login or across reboots.

## Managed tunnel

**This mode can interrupt remote access and system services.** On a single-user test machine with local console access, select **System tunnel** → **Internet traffic control** or run `flowctl connect tunnel --managed --confirm`. You need compatible versions of `flowd`, `flowctl` and the engine from the same package. In standard mode the checkbox is off.

Flow checks the source socket, user, process and registered group before admitting TCP or UDP traffic. It denies access to other users and processes whose ownership it cannot verify. Strict checks can also stop legitimate transfers, for example if `/proc` is unavailable, a socket is shared or the process or network changes. Flow can check up to 96 concurrent flows. Reopen the connection after a network change.

This mode shares limits with the local proxy. App counters show payload admitted during the session, including bytes that may never reach the recipient. They exclude IP, TCP and UDP headers, service DNS and the outer VPN transport. App history stores only local proxy payload. System DNS uses `172.30.254.2:53`. Flow blocks queries to other servers on port 53. An app’s built-in DNS over HTTPS may pass as regular HTTPS.

A launch group does not isolate processes. Shared intermediaries and socket transfers between apps can make ownership ambiguous. Checking `/proc` reveals the current owner but cannot establish who created a packet before the first observation. If a rule depends on an unknown domain or group, Flow rejects the connection. To restore network access, follow the steps above.

## Update or remove a package

1. Disconnect and wait for `offline`. Save your work in apps started with `flowctl run` and close them. Close the windows, exit `flowctl tray` and stop any running watch commands.
2. In each user session, stop the idle service with `systemctl --user stop flowd.service`. Once Flow releases the network, you can stop the system service with `sudo systemctl stop flow-netd.service`. Running `flowctl` again may reactivate the services.
3. Update or remove the package with your system’s package manager. If the package manager interrupted installation, finish it before reconnecting. You can remove the separate `flow-ui` package while keeping `flow-headless` and the current connection.
4. After updating, check `flowctl --version` and `flowctl doctor`. Unlock saved profiles with `flowctl unlock`. Review servers, rules and remaining quotas before connecting.

Settings and SQLite files reside in `$XDG_STATE_HOME/flow` (usually `~/.local/state/flow`), and secrets in the user’s system keyring. Removing packages preserves this data. When migrating from quota schema 0, the service creates a private snapshot named `quota-before-v1.sqlite`. For schema 1, it creates `quota-before-v2.sqlite`. The current schema is 2. A snapshot contains an earlier balance. Do not replace the live ledger with it, as that could restore bytes already spent. If `quota.sqlite` goes missing or an old schema returns after initialization, the service refuses to connect. Check schema compatibility before moving state to a different version.
