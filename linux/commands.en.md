# Flow 0.1.0-2 commands for Linux (IPC 1.5)

[Русский](commands.md)

Run `flowctl [--json] COMMAND` as a regular user. For long-running operations, exit code zero means the service accepted the request. Check the final state with `flowctl status` or `flowctl watch`.

## Window and indicator

| Invocation | Result |
|---|---|
| `flow` | Opens Traffic. `Ctrl+1` shows Now and `Ctrl+4` shows Today. Other shortcuts: `Ctrl+2` VPN, `Ctrl+3` Rules, `Ctrl+5` Limits, `Ctrl+6` Diagnostics, `Ctrl+7` Settings, `Ctrl+8` Quick panel. `Ctrl+W` closes the window. |
| `flow --panel` | Opens the compact panel. `Esc` closes it. If you opened the panel from the Flow window, `Esc` returns to the previous section. |
| `flowctl tray` | Shows an icon in a session with StatusNotifierItem support. Click to open the panel. If there is no icon host, the command waits for one. |
| `flowctl watch --format waybar` | Prints one JSON line whenever the visible status changes. Includes only `text`, `class`, `tooltip`. |
| `flowctl waybar` | Prints the current status for the bar once. |

Example Waybar custom module configuration:

```json
{
  "custom/flow": {
    "exec": "flowctl watch --format waybar",
    "return-type": "json",
    "on-click": "flow --panel",
    "restart-interval": 5
  }
}
```

## Status and connection

Use both system tunnel modes only in an isolated test environment with local console access. Traffic may go directly to the network before the filter is in place, including while Flow waits for authorization.

| Command | Action |
|---|---|
| `flowctl doctor` | Checks availability of `flowd`, engines, TUN, storage and other features. May start installed services. Leaves the network configuration unchanged. |
| `flowctl status --json` | Prints the full current state, including local profile names, rules, app paths and traffic volumes. Review the output before sharing it. |
| `flowctl watch` | Streams full state snapshots as changes occur. |
| `flowctl import [--remember]` | Reads servers from standard input. Accepts one URI per line, a Base64 list or supported JSON entries. Limits: 2 MiB and 4,096 servers. |
| `flowctl subscribe [--remember]` | Reads one HTTPS URL from standard input. The request goes outside Flow VPN. Requires HTTP 200 without a redirect. Download or parsing errors leave the previous list intact. |
| `flowctl unlock` | Loads saved profiles from Secret Service. |
| `flowctl select N` | Selects a server by position in the current list, starting at 1. |
| `flowctl connect proxy [PORT]` | Opens local SOCKS5 and HTTP CONNECT listeners. The default port is 1080. Valid range: 1024 to 65535. |
| `flowctl run GROUP -- /absolute/program [arguments]` | Creates a POSIX session and registers the group. In proxy mode, sets `ALL_PROXY` and `HTTPS_PROXY`. In a managed tunnel, removes proxy variables from the launched app’s environment. |
| `flowctl connect tunnel --confirm` | Requests a full system tunnel. Requires polkit authorization. |
| `flowctl connect tunnel --managed --confirm` | Requests [experimental TCP and UDP controls](recovery.en.md#managed-tunnel) with global, per-app and group limits. Use only on a single-user test machine with local console access. |
| `flowctl diagnose HOST` | Sends an HTTPS HEAD request using curl. HTTP 503 confirms an HTTPS response, but the service reported that it was unavailable. The check does not identify the exit IP address. |
| `flowctl cancel` | Cancels a pending start. Once startup completes, use `disconnect`. |
| `flowctl disconnect` | Stops the active connection. Requires `--confirm` in `blocked` or `unverified`. |
| `flowctl recover --confirm` | Requests removal of a retained filter and restoration of network access. See [recovery](recovery.en.md). |
| `flowctl --version` | Prints the CLI and IPC protocol versions. |

To import from a private file, use `flowctl import < "$HOME/flow-servers.txt"`. Keep passwords and URLs out of command arguments. Redirect input when importing from a terminal: the client rejects interactive input that could echo secrets. The `--remember` flag saves the list using `secret-tool` and Secret Service. Without it, the temporary list lasts until `flowd` stops or another list replaces it. Each import gets new IDs, so you need to reselect servers assigned in rules.

If the keyring already contains a list, a temporary import sets `temporary_policy` to `true`. Rule edits apply to the temporary list until the next import, `unlock` or service restart. After `unlock`, the previous servers and assignments return. You cannot edit rules while the keyring is locked and there is no current list.

| `phase` | Meaning |
|---|---|
| `offline` | No active Flow session. |
| `starting`, `stopping` | The service is changing state. Direct traffic is possible before filter installation and after removal. |
| `proxy` | The local proxy is ready. Coverage depends on app settings. |
| `tunnel` | At the last check, the service verified the tunnel state and received an HTTPS response. Verification lasts up to 60 seconds and may expire sooner if the network or nftables filters change. |
| `unverified` | No current verification. For `error=verify_exit`, you can repeat the check. For `recovery_required`, run recovery. |
| `blocked` | The service detects a retained network filter. Wait for the limited retry sequence or request recovery. |
| `failed` | Startup or operation failed. Check the `error` field. |

`session` identifies the connection. `generation` changes after an engine restart or network state recheck. `revision` refers to saved settings. `applied_revision` shows the revision used to start the current session. `last_check` belongs to a specific session and generation. `observed_at` is in Unix seconds.

## Routes and traffic

| Command | Action |
|---|---|
| `flowctl policy` | Prints saved conditions in evaluation order. |
| `flowctl plan` | Reads JSON with a `query` field and optional `policy`. Returns the calculated decision and draft compatibility without a network request. |
| `flowctl explain` | Compares the decision with results for a subdomain, a different app and available address representations. |
| `flowctl apply REVISION` | Reads replacement rules from standard input and applies them if the revision matches. |
| `flowctl routes export`, `inspect`, `resolve`, `replace` | [Transfer rules](routes.en.md). |
| `flowctl monitor on` and `flowctl monitor off` | Start and stop statistics collection. Stopping resets live app counters. Rules and quotas remain in effect. |
| `flowctl archive-apps on --confirm`, `flowctl archive-apps off` | Control 30-day recording of executable paths and proxy traffic volumes. Off by default. Turning it off stops new entries. |
| `flowctl history PERIOD [INTERFACE]` | Shows measurements for one interface or totals across available interfaces. |
| `flowctl history PERIOD --apps [PATH]` | Shows proxy payload forwarded for one path or all apps. Flow records seconds with transfers. |
| `flowctl history range START END [INTERFACE]` | Queries a custom interval. For apps, replace the interface name with `--apps [PATH]`. Both boundaries are Unix seconds divisible by 60. The end minute is excluded. |
| `flowctl limit DOWN_BPS QUOTA_BYTES [UNTIL_UNIX] [--upload UP_BPS] [--period day\|month]` | Sets the global proxy limit. |
| `flowctl app-limit PATH DOWN_BPS QUOTA_BYTES [UNTIL_UNIX] [--upload UP_BPS] [--period day\|month]` | Sets an app limit in addition to the global limit. For a new rule, specify the path to an ELF executable. For a script, use its interpreter. |
| `flowctl limits` | Lists per-app limits. |
| `flowctl group-limit GROUP DOWN_BPS QUOTA_BYTES [UNTIL_UNIX] [--upload UP_BPS] [--period day\|month]` | Sets a shared limit for all registered launches under the same name and their descendants. |
| `flowctl group-limits` | Lists group limits and bytes already charged. |

In **Traffic**, select **Now**, **Today**, **7 days**, **30 days** or **Custom range**. Today starts at local midnight. The rolling 7-day and 30-day periods end at the current minute. In Custom range, enter dates and times or select 15 minutes, one hour, 24 hours or yesterday. In a narrow window, all five periods remain in one menu.

The CLI accepts `15m`, `1h`, `24h`, `today`, `7d`, `30d`. For `today`, `7d` and `range`, the service must support IPC 1.5 and `capabilities.history_range`. Example for the last six complete hours:

```bash
end=$(( $(date +%s) / 60 * 60 ))
flowctl --json history range "$(( end - 21600 ))" "$end"
```

In JSON, `history_start`, `history_end` and `history_bucket` specify the boundaries and bucket size in seconds. When `history_comparable` is `true`, `previous_history` shows the immediately preceding interval of the same length. An empty series means there were no observations. When the value is `false`, the previous interval extends beyond the retention period. `archive_gap` warns of incomplete data. Interface readings include service traffic. Adding proxy payload to these readings would count traffic twice.

Rates are in bytes per second, quotas in bytes across both directions and `UNTIL_UNIX` in Unix seconds. Zero disables a field. For example, `flowctl limit 1048576 0 --upload 524288` sets 1 MiB/s download and 512 KiB/s upload with no quota. `flowctl limit 0 0` removes the global limit. Disconnect before editing rules and limits. Calendar days and months follow UTC. Usage survives restarts and limit changes. Flow charges bytes before transmission. If the connection drops, bytes may remain charged even if the data never arrived.

For example, `flowctl group-limit work 0 1073741824 --period month` sets 1 GiB per calendar month. Launch apps with `flowctl run work -- /absolute/path`. Names are case-sensitive and allow up to 48 ASCII letters, digits, periods, hyphens and underscores. The first character must be a letter or digit. All three limits apply to the same request. If the remaining quota cannot cover a whole UDP datagram, Flow rejects it without charging any bytes.

In local proxy mode, an app can ignore the proxy settings. In either traffic control mode, a child process can leave the POSIX session. Once the session leader exits or registration is lost, Flow can no longer verify the group. If a group limit exists, unknown membership prevents transfers. When ownership of a monitored socket changes, transfers under the previous permissions stop. With proxy monitoring alone, subsequent bytes count toward the unknown app entry.

In the preview, `decision` accounts for all supplied conditions. If you enter both a domain and an IP address, `preview.separate_addresses` warns that the local proxy will receive only one of them. See `preview.proxy_actions` and `examples` for the actual alternatives. The proxy blocks transfers when information is insufficient. `preview.tunnel_error` and `preview.managed_error` refer to the supplied rules and selected server. Check the live network state separately with `doctor`.
