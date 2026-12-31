# Traffic, limits and VPN in Flow

[Русский](traffic-and-vpn.md)

On macOS and Linux, open **Traffic** to see current activity and data usage over a selected period. **The Linux version is experimental.** The two systems use different data sources and offer different VPN options.

## Time periods in Traffic

| Period | What Flow shows |
| --- | --- |
| Now | Download and upload speeds, a graph of the last minute and app activity from available sources. |
| Today | Usage since midnight in your local time zone. |
| 7 days | The last seven days up to the current time. |
| 30 days | The full history window. |
| Custom range | The last 15 minutes, hour or 24 hours, the previous calendar day (Yesterday), or dates and times you specify. |

Both ends of a custom range must fall within the last 30 days. Flow compares your selection with the interval of the same length immediately before it. For example, if you select 10:00 to 12:00, Flow uses 08:00 to 10:00 for comparison. If that earlier interval extends beyond the 30-day window, Flow shows only your selection. Check how much time Flow actually recorded. Usage during gaps is unknown.

### macOS: from current speed to usage by app

Click ↑↓ in the menu bar and expand **Apps**. In the panel and in **Now**, **Speed** shows the latest sample and **Volume** shows usage since you launched Flow. Click an app row to see its usage today. Click a spike on the one-minute graph to see each app’s usage for the selected second. These measurements work with the VPN off.

Click **Traffic** at the bottom of the panel or press ⌘1 to open **Now**. Switching sections in the sidebar preserves your selected period. While Flow is active, ⌘2 opens Diagnostics, ⌘3 opens Limits and ⌘4 opens VPN.

To find the app that used the most data yesterday, choose **Custom range → Yesterday → Volume**. Click **Full graph** to clear any selection, clear the search field and sort the app table by **Total**. For a precise interval, enter **From** and **To** and click **Show**. Selecting part of the graph narrows the summary and table to that interval. Turn on **Compare** to compare the selection or, with nothing selected, the entire visible period.

History survives restarts. Flow shows one-second samples for the last 15 minutes and one-minute totals for the last 30 days. Hatching marks gaps. **Average rate** includes only bytes recorded over a known duration. For Wi-Fi and Ethernet totals, choose **All apps** and expand **Mac network**. **All interfaces** adds up the measured bytes for both connection types.

To measure a single download, click **Record activity**, select an app and click **Start recording**. After the download, click **Stop recording**. Allow a couple of extra seconds at each end. The total includes only complete samples and counts background transfers by the selected app.

The macOS utility `nettop` reports visible TCP and UDP connections. Flow groups helper processes with their apps when it can and counts local connections. It may miss very short connections. One transfer can appear under both the app and its VPN. The physical interface has its own counter, which includes network overhead.

### Linux: interfaces and apps

In **Now**, the graph shows network speed. **Interface totals** includes data counted by the system before monitoring began. A packet can cross several interfaces. Per-app session statistics are available for the local proxy and the tunnel with Internet traffic control enabled.

In history, choose **Source → Network interfaces** or **Apps · local proxy**. For a custom interval, enter local times as `YYYY-MM-DD HH:MM` and click **Load history**. The interval excludes the ending minute. The previous period appears automatically for comparison if it fits within the history window.

To record usage by app, enable monitoring and **App history** in Settings. Flow stores executable paths and local proxy payload totals. This archive excludes managed tunnel sessions. Adding app and interface totals together counts some data twice. Turning off recording leaves existing data in place. Flow removes records older than 30 days during database maintenance. They can remain longer while the service is stopped.

In the Flow window, Ctrl+1 opens Now and Ctrl+4 opens Today. Use Ctrl+2 for VPN, Ctrl+3 for Rules, Ctrl+5 for Limits, Ctrl+6 for Diagnostics, Ctrl+7 for Settings and Ctrl+8 for Quick panel.

You can also open the quick panel with `flow --panel`. Assign this command a keyboard shortcut in your desktop settings. The tray icon requires a desktop with StatusNotifierItem support and `flowctl tray`.

## Limits

### macOS

Open **Limits → Add app** or click the sliders beside an app in Traffic. Set download and upload caps in KB/s, a quota in MB or a block on new internet connections. The app’s connections share the speed limit. Under **Rule duration**, choose a duration, an end date and time or **No expiration**. If the component is off, you can defer the start of the timer until activation.

Downloads and uploads count toward the same quota. Daily quotas reset at midnight on your Mac and monthly quotas at the start of the first day of each month. To stop transfers when the quota runs out, leave **Speed after quota (KB/s)** empty. If you enter a speed, the lower of the applicable caps applies in each direction.

Click **Turn on component** to apply saved rules. On first use, macOS may ask you to allow the signed Mitmproxy Redirector extension and add its network configuration. HTTPS traffic stays encrypted. Flow saves quota usage on disk. Turn the component on manually after restarting Flow. **Turn off component** pauses ordinary rules. Click the trash button to review and confirm deletion of the selected rule.

The component handles the selected app’s new outbound TCP and UDP connections to public addresses and the replies. Flow charges bytes in both directions when it admits them for transfer. They still count if a later write fails. The local network and proxies on the same Mac remain accessible. An ordinary rule may miss internet traffic sent through such a proxy. Existing connections and incoming connections to a server may also stay active. UDP checks covered connections to a single remote address.

**Fully offline…** launches a compatible app with incoming and outgoing IP connections blocked, including IPv4, IPv6 and local IP proxies. This applies to that launch and its child processes. Save open documents first. Flow asks you to confirm relaunching the app when entering and leaving this mode. The button is available only for verified combinations of app version, app signature and macOS build.

### Linux

In **Limits**, set a global limit or a limit for an executable or launch group. Processes started with `flowctl run` under the same group name and their children share the group limit. Enter rates in bytes per second and quotas in bytes for both directions combined. A day starts at 00:00 UTC and a calendar month at 00:00 UTC on the first day. This may differ from the start of **Today**.

The local proxy and managed tunnel share limits. Flow reserves quota before transfer. If a connection breaks, part of the reservation may remain charged. Removing the limit does not refund it. Remove all limits before starting a standard system tunnel.

## Route diagnostics on macOS

In **Diagnostics**, choose HTTPS on port 443, IMAP over TLS on 993 or SMTP over TLS on 465. Add a domain and click **Check**. Flow shows DNS results, the first address tested in each family, TCP/TLS results and the observed interface separately from the expected route comparison. For HTTPS through a system proxy, Flow shows the HTTP request result and skips direct TCP/TLS checks for individual addresses.

The mail check opens a TLS connection without signing in or sending mail. It does not negotiate STARTTLS on ports 143 or 587. You can save a baseline and repeat checks when the network changes. Results describe Flow’s own connection.

## VPN and local proxy

### Linux: experimental modes

In **VPN**, import a profile from text or a file, or download an HTTPS subscription. **Subscription requests bypass Flow’s VPN.** The provider sees your IP address. Downloaded profiles replace the current list. Check the server assignments in your rules. Disconnect before switching profiles.

- **Local proxy.** Click **Start proxy** and configure HTTP CONNECT or SOCKS5 in the app you want to use. The proxy covers only connections sent to it. UDP over SOCKS5 depends on the profile and whether Flow can verify socket ownership.
- **System tunnel.** Flow changes routes and DNS for the whole computer. Standard TUN requires a numeric server IP address and TCP transport. Direct routes, app and launch group rules and proxy limits are unavailable in this mode.
- **Internet traffic control.** Use this only on a single-user test computer with local console access. The managed tunnel uses one server and applies app and launch group rules. It blocks traffic from other users, system services and unverified apps. You may lose remote access. Usage includes TCP and UDP payload admitted for transfer and excludes headers and service DNS.

**When TUN starts, direct traffic is blocked only after authorization and filter installation. Until then, traffic can go directly to the network.** This experimental mode cannot guarantee leak protection. After startup, choose **Open HTTPS check**. A response confirms that the test resource is reachable. It does not identify the exit IP address. If Flow loses contact with `flowd`, the protection status is unknown. A tunnel failure can leave the network blocked. Releasing protection allows direct access again.

### macOS: servers and subscriptions

Open **VPN** from the menu bar panel or the window sidebar. Click **Add a server or subscription…** at the top of the VPN window. You can enter a regular HTTPS subscription or a server link, or open a text file. Flow accepts URI lists as plain text, Base64 or a JSON array of strings. Before saving, review the servers Flow recognized and the number of skipped entries. **Refresh subscription** is available in the VPN window and the menu bar panel. It requires a saved HTTPS link. If the download fails, the saved list remains available.

Flow imports compatible servers from sing-box JSON, Xray JSON and Clash/Mihomo YAML. For WireGuard, use a single-peer `.conf` file. For OpenVPN, use a client `.ovpn` file with inline credentials. Compatible sing-box JSON also supports OpenConnect, Snell, Hysteria and password-based SSH with a pinned host key. Configure routes and DNS in Flow.

Flow supports SOCKS4, SOCKS4a, SOCKS5, HTTP/HTTPS proxies, Shadowsocks (including static Outline keys), VMess, VLESS, Trojan, Hysteria2, TUIC and AnyTLS. Compatible VLESS profiles can use REALITY and XHTTP/SplitHTTP. Flow checks and connects `xhttp` and `splithttp` links through the bundled Xray engine. It skips provider notices labeled “App not supported”. If the entire list consists of these entries, ask your provider for a subscription for third-party clients or a single server link. After a refresh, Flow shows how many entries it received, how many shared the same settings and what it skipped.

### macOS: connecting and choosing a route

For a local proxy, turn off TUN in the list editor and click **Start proxy**. In the app you want to use, select HTTP or SOCKS5 and enter `127.0.0.1` and the port shown in Flow (default `2080`). **Local port ready** confirms that Flow is listening on your Mac. **Check latency** in the panel and window measures HTTPS response times from Apple through the listed servers. **Automatic** picks the best response within the available time. The **Now** row shows the active server. Click **Change…** to select a server. The note explains when your choice takes effect. The status shows the active VPN scope.

For provider compatibility, Flow sends `User-Agent: Potok/2.2` in the subscription request. This is a fixed client name and version, independent of the server address and installed Flow build. Flow requests your HTTPS URL. Separate headers tell the provider a persistent ID, the device type (Mac) and the macOS version. Links with the same scheme, host and port share an ID. On redirects to another HTTPS host or port, Flow keeps `User-Agent` and omits the ID and device headers.

Click the pencil beside the name to edit a subscription or list. You can rename it and set shared TUN, MTU, network stack and DNS settings for its servers. If changes affect the active tunnel, check its confirmed configuration. With protection enabled, some changes take effect on the next connection. Selected IP networks use macOS DNS, so changing the subscription’s DNS in this mode does not require reconnection.

**System VPN.** Choose a server manually or leave **Automatic** selected. Check the mode under **Traffic through VPN**. Click **Connect VPN** or the power icon beside the VPN status in the menu bar panel. macOS may request administrator authorization. The app includes sing-box. Wait for **VPN connected** and check **Primary server**. A successful HTTPS check to Apple covers the primary exit. A specific site may use a different route.

- Under **IP networks and exclusions…**, choose **Selected networks only → Through the VPN server**. For example, enter `10.20.0.0/16` to reach a work network. Other traffic follows the Mac’s current routes.
- **All internet traffic** covers IPv4 and IPv6 subject to exclusions. When the default route uses the proxy, Flow intercepts DNS requests on port 53 and handles them according to the current profile’s DNS settings. In **Selected sites and apps**, Flow assigns a resolver for selected names. Selected IP networks keep system DNS.
- In **Selected sites and apps**, expand **VPN rules**, add a site or app and click **Save**. The first matching rule applies. Flow temporarily adds macOS DNS rules for selected sites. If an app uses its own DNS and hides site names, use an app or IP rule.

When you save, Flow checks the assignments and tries to apply changes to the running tunnel. If you see **Saved rules haven’t been applied** and **The previous route is still active**, the tunnel is using its last confirmed configuration. Follow the prompt to fix or reapply the rules. **VPN rules unconfirmed** means the current route is unknown. Pause sensitive transfers until confirmation and check **Active VPN scope**.

You can assign a server or server group to an app or domain. **Primary and backups** uses the first available server for new connections. **Fastest available** compares latency. If the group is unavailable, matching transfers stop by default. If the assigned server or group has been removed, select a new exit for the rule.

The pattern `*.example.org` includes the base domain and its subdomains. To find related addresses, Flow requests the public page through the VPN and looks for resource and API addresses. Click a domain in the site list to see what the rule covers. If the site loads only partly, click **Record Connections… → Start Recording**, repeat the action in your browser and click **Finish Recording**. Expand the domain in the report to review routes for new connections.

If you choose an app with the folder button, the rule covers its main process and built-in helpers inside the `.app` bundle. For a single process, enter the full path to its executable. For network helpers outside the bundle, Flow uses the owning app when macOS can identify it. This lets Flow distinguish Safari’s network process from the same process serving another app.

**Kill switch for selected traffic.** With TUN on, the switch is available for **Selected sites and apps** or for selected IP networks routed **Through the VPN server**. It applies to all servers in the subscription, including XHTTP. If the engine fails, the system helpers are designed to retain the interface and selected DNS names. If the main helper stops, **Restore VPN** restarts routing with the confirmed rules on the retained interface.

If Flow closes unexpectedly, reopening it may prompt you for permission to release retained protection explicitly before reconnecting. **Disconnect VPN** releases protection. A normal quit waits for disconnection. VPN groups cannot fall back to a direct connection while the kill switch is active. Protection is designed to handle the loss of one of the two processes holding the tunnel while macOS is running. Start a new VPN session after restarting your Mac.

Click **Disconnect VPN** to end the connection. Quitting Flow also closes the tunnel. If another system VPN is already active on your Mac, Flow prompts you to disconnect it first.

**System VPN permission.** A Developer ID Application build registers the Flow helper on first connection. Allow it in **System Settings → Login Items & Extensions**, then click **Connect VPN** again. The authorization covers subsequent connections and reconnections while it remains valid. A locally signed ad hoc build requests authorization each time TUN starts. When you switch to a persistent signing identity, macOS may separately ask you to confirm access to the existing profile key.

Flow stores links, passwords and rules in the encrypted file `~/Library/Application Support/io.github.therealacaii.Flow/VPN/profiles.sealed`. macOS Keychain holds the AES-256 key. At startup, Flow passes settings to the bundled engine over a temporary local channel. For legacy profiles that connect through Happ, the remote server settings and keys remain in Happ.

### Transfer rules between macOS and Linux

On Mac, open **Order and conditions… → Transfer rules** if your build includes this menu. On Linux, open **Rules**. The `flow-routes` format preserves rule order, conditions and actions. **Domains and IP addresses appear in plain text in the JSON file.** The file excludes subscription links and keys. Reassign apps and servers on import. Check direct routes before saving. Linux launch groups are unavailable on Mac. Set the tunnel scope separately.

## Local data on macOS

Flow stores history and route diagnostics in `~/Library/Application Support/io.github.therealacaii.Flow/`. App limits, quota usage and offline launch records are in `~/Library/Application Support/Поток/Правила/`. History records data volumes, times and apps. The routes file stores domains you added and their check results. VPN profile encryption does not cover these data. The quota database has no automatic 30-day expiry.

## Who can see your data

**Flow’s author.** The current source contains no service that uploads history, profiles or connection contents to the author and no mechanism for the author to access these data remotely. Flow saves [history](../Sources/FlowMeter/HistoryStore.swift) and [VPN profiles](../Sources/FlowMeter/VPNStore.swift) on your Mac. If you choose a server run by the author, the author sees the same information as any other operator of that type of server.

**On the way to a site.** On a direct connection, your internet provider sees the destination IP address, timing and volume. With an encrypted tunnel, the provider sees the connection to the VPN server, and the VPN exit operator sees the connection to the site. HTTPS normally hides the page path, headers and request body from these intermediaries. Unencrypted HTTP leaves them exposed. The site receives the request contents and sees the VPN exit IP or your direct address. DNS resolvers receive the names you ask them to resolve. The resolver depends on the mode and DNS settings.

| When Flow on macOS contacts the network | What the recipient receives |
| --- | --- |
| [Adding or refreshing an HTTPS subscription](../Sources/FlowMeter/VPNImport.swift) | The subscription server receives a request at your URL. Flow sends the original server a persistent ID for that host and port, the device type `Mac` and the macOS version. It omits those headers on redirects to another host or port. |
| [Checking for Flow updates](../Sources/FlowMeter/FlowUpdates.swift) | `api.github.com` receives a request for the latest release, the exit IP and `User-Agent: Flow`. The request excludes subscription links and history. Automatic checks are on by default at launch and 12 hours after a successful check. After a failure, Flow retries at intervals of 30 minutes, then 1, 2, 4, 8 and finally 12 hours. You can turn off automatic checks in Settings → Updates independently of monitoring. |
| [Checking latency](../Sources/FlowMeter/VPNProbe.swift) and [checking the tunnel](../Sources/FlowMeter/TunnelUpstreamProbe.swift) | `www.apple.com` receives an HTTPS request for a test page. [Automatic server group checks](../Scripts/flowgroup/group.go) also send a DNS query to `1.1.1.1` to test UDP. |
| [Checking a route](../Sources/FlowMeter/RouteProbe.swift) | The DNS resolver receives the host name and the selected service receives a test connection. During an HTTPS check through the system proxy, the site receives an HTTP request. |
| [Finding addresses for a site rule](../Sources/FlowMeter/WebsiteDependencyScan.swift) | Flow requests the public page through the VPN and may load related scripts. Resource owners see ordinary requests from the VPN exit address. |

**Mitmproxy Redirector.** When you enable the limits component, the [local service](../Backend/service.py) tells the macOS extension which apps’ connections to redirect. The [relay](../Backend/relay.py) counts bytes and applies limits on your Mac. For HTTPS it forwards encrypted bytes. The component neither installs a root certificate nor decrypts pages. Unencrypted data passes through the component in plain text.

## Inspect Flow’s outbound connections on Mac

1. Open Flow and Terminal. For an idle baseline, choose a time when the VPN, local proxy and limits component are already off. If you need the tunnel for work, leave it on. The sample will also include connections the engine handles for other apps.
2. Start observing. This command takes 30 samples one second apart, shows TCP and UDP on all interfaces and skips DNS lookups for addresses:

   ```sh
   nettop -n -L 30 -s 1 -J interface,state,bytes_in,bytes_out -p FlowMeter -p FlowVPNHost -p FlowVPNService -p sing-box -p xray -p curl
   ```

   Find the `process_name.PID` row. The socket rows below it show local and remote addresses, interface, TCP state and byte counters. An increase in `bytes_out` between samples means the socket sent data. `Listen` alone means it is waiting for connections. Loopback addresses (`127.0.0.1` or `::1`) at both ends indicate traffic within the Mac.
3. Leave Flow idle on the first run. Repeat the command for each scenario and perform **one action after output begins**. Compare new sockets and counter changes with the idle baseline.

   | Scenario | Expected behavior based on the source |
   | --- | --- |
   | Idle, traffic monitoring only | Monitoring reads local macOS counters. It requires no external connection, so `FlowMeter` may have no socket row. |
   | Refresh subscription | `FlowMeter` requests the saved HTTPS subscription URL. For a direct connection, look for the provider’s IP or its CDN. A redirect may lead to another address. |
   | Check latency | `curl` requests `https://www.apple.com/library/test/success.html` through a local proxy. Look for a `curl` connection to `127.0.0.1` and an external socket from the engine to the VPN server under test. Testing multiple servers can produce several such connections. |
   | Adding a site to a VPN rule | `curl` requests the public HTTPS page through a local proxy and may load related scripts. On the external interface, expect traffic between the engine and VPN server. The Mac may have no separate socket to the site’s IP. |

4. If the process is missing, remove the name filter. For example, take a single sample of all visible sockets during the operation:

   ```sh
   nettop -n -L 1 -J interface,state,bytes_in,bytes_out
   ```

   `-p FlowMeter` selects only the main process. Repeating `-p` adds helpers and engines by name without walking the process tree. Other apps can also use `curl`, `sing-box` and `xray`. During the action, match each PID to the executable path and parent process ID (PPID):

   ```sh
   ps -axo pid=,ppid=,comm= | grep -E '/(FlowMeter|FlowVPNHost|FlowVPNService|sing-box|xray|curl)$'
   ```

`launchd` can start the system helper, so the app may not be its parent. System-wide samples include unrelated connections, and short requests can fall between samples. A blank row or a missing socket cannot rule out a transfer. `nettop` shows addresses and bytes. It cannot show the URL, the `Potok/2.2` header or HTTPS contents. With a VPN, the visible remote address often belongs to the tunnel server. That address alone cannot identify the destination site.
