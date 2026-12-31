# Flow Help


## Start here

Flow shows which apps use your Mac’s internet connection. You can also connect to your own VPN and set a speed limit for an app.

**Two arrows ↑↓ in the menu bar → compact panel → section in the main window.** Click the arrows, then pick a task.

1. **See which app is using the internet.** Expand Apps and choose Speed. The list shows current download and upload rates. For yesterday’s usage, choose Traffic → Custom range → Yesterday.
2. **Connect a VPN.** Click VPN at the bottom of the panel, then Add a server or subscription…. A form opens for the link from your VPN provider.
3. **Limit an app’s speed.** Click the sliders at the bottom of the panel, then Add app. Choose an application on your Mac. The New limit form opens.

## The panel and the main window

Find the section you need and put the panel away while staying connected.

1. Click ↑↓ in the menu bar. The top figures show download and upload speeds. The graph covers the last minute. The session total at the bottom includes data received and sent since the time shown.
2. Expand Apps. Choose Volume for accumulated usage or Speed for the most recent sample. Click an app to see its usage today. Click a spike on the graph to see usage for the selected second.
3. Choose a section by its name at the bottom of the panel. The panel closes and the section opens in the main window. The same sections have keyboard shortcuts.
**Traffic** (⌘1, graph) shows current speeds and usage by app over the selected period. **Diagnostics** (⌘2, connected dots) tests Flow’s connection to the selected service.
**Limits** (⌘3, sliders) opens the rules for apps. **VPN** (⌘4, network) opens servers and connection settings.
4. You can also switch sections in the main window’s sidebar. Click ↑↓ again to return to the panel.

**Reduce background activity.** Click the gear and find Monitoring. App traffic powers the graph, rates and session totals. Wi-Fi and Ethernet counters supply the figures for Mac network in Traffic. Turn both switches off to stop new measurements in Traffic. Hiding sections only changes the panel layout.

Diagnostics, VPN checks and the limits component work independently of monitoring. To stop automatic checks of saved domains, turn off Recheck when the network changes in Diagnostics. To pause rules and quota tracking, choose Turn off component in Limits.

**Updating Flow.** Quit the old version before replacing the app. Your settings and limits stay available under the same user account on the same Mac. When upgrading from 2.5.x, Flow imports diagnostic settings and loads your previous subscriptions and VPN rules when you open VPN, provided there is no newer vault. macOS may ask for Keychain access. Connect the VPN and start limits manually.

Expand the VPN row to see the server list. The power button beside the status starts or disconnects the system VPN. When an error appears, click Details… to read the message in the main window.

Expand VPN and use Server list to switch between lists if you have more than one. Click Check latency to see response times. Cancel check stops the test. The circular arrow beside the status refreshes the selected subscription.

**Escape** or a click outside hides the panel. To quit, choose **More** (three dots) → **Quit Flow** or press **⌘Q**. If the menu says “Disconnect VPN and Quit…” or “Stop Proxy and Quit…”, click Quit Flow to confirm. Pressing Return selects Cancel.

Flow stops the VPN, local proxy and limits component before quitting. Traffic may go directly to the internet once protection stops. If shutdown needs your attention, Flow stays open and displays a message.

## Traffic

Open **Traffic → Now** to see download and upload speeds, a graph of the last minute and a list of active apps. Choose Volume to see usage since you launched Flow. Measurements also work with the VPN off.

Click Traffic at the bottom of the panel or press ⌘1 to open **Now**. Switching sections in the main window’s sidebar preserves the selected period.

In the compact panel or in Now, click an app to open **Today** for that app. Click a spike on the graph to open a minute of history with that second highlighted and see how much data each app transferred.

### History: choose a custom range and compare usage

**Today** shows usage since midnight in your Mac’s time zone. **7 days** and **30 days** are rolling periods ending at the current time.

Open **Custom range**. The 15 min, Hour and 24 hours buttons immediately show the last 15 minutes, hour or 24 hours. The graph updates automatically. Yesterday shows the previous calendar day. For a fixed interval, enter dates and times in From and To, then click **Show**.

Turn on **Compare** to include the interval of the same length immediately before the one you selected. For example, if you select 10:00 to 12:00, Flow also shows usage from 08:00 to 10:00. With no selection, Flow compares the entire visible period. Both intervals must fit within the last 30 days. If the comparison requires older history, Flow shows only the selected interval.

### Which app used the most data yesterday?

1. In Traffic, choose **Custom range → Yesterday**. This covers the previous calendar day in your Mac’s time zone.
2. Choose **Volume**. Check the dates and “Recorded … of …” below the graph. If you see a selection, click Full graph to clear it. Under Apps, clear the search field and set **Sort by** to **Total**. The first app received and sent the most data combined during the time Flow measured.
3. Check the direction. If Photo Archive received 40 MB and sent 600 MB, most of its 640 MB left your Mac. Choose **Received** or **Sent** in the sorting menu to find the largest downloader or uploader separately.

For the total across network interfaces, expand **Mac network**. Leave **All interfaces** selected if you switched between Wi-Fi and Ethernet.

### Look up one app or set a limit

In **Search apps**, enter an app name or part of its path. The list shows matching apps for the selected time. Click a name to see that app’s graph and volume. **All apps** takes you back to the full list.

Click the sliders in an app’s row to open the limit editor. If a history entry combines several copies of an app, Flow asks you to choose the copy on your Mac. To measure one download, click **Record activity** at the top of Traffic. You can choose an app and start a separate recording there.

### Find a spike on the graph

1. Move the pointer over the graph to see the time. Click a spike or drag across a stretch of the graph. The summary and app rows show usage during that interval. Downloads appear above zero and uploads below.
2. Switch from **Volume** to **Average rate** to compare transfer speeds. Volume shows how much data moved in each interval. Average rate shows data per second of recorded time. For example, 30 MB over 10 recorded seconds averages 3 MB/s.
3. Spread two fingers on the trackpad to zoom in, or scroll horizontally to move through time. The magnifying glasses and arrow buttons do the same things. With the graph focused, ← and → select a neighbouring sample, Shift with an arrow extends the selection, and Escape clears it.
4. Click **Full graph** to clear a selection. If you move the graph beyond the selection, the button reads **Clear selection**. Click **Return to now** to resume live updates.

### Why data totals differ

Hatching marks gaps, such as time when Flow was closed. “No measurements” means the amount is unknown. “No traffic” means Flow recorded no transfers during the measured time.

If Flow reports an error loading history, click Retry. If saving fails, Flow retries automatically. The queue holds 300 samples. When it fills up, Flow skips new samples and reports how many it skipped and when.

One-second detail is available for the last 15 minutes. If the graph or the comparison interval starts earlier, Flow normally shows both intervals in one-minute steps. The archive covers the last 30 days.

If Flow records bytes without a measurement duration, those bytes count towards Volume. Average rate includes only bytes recorded over a known duration. Flow excludes gaps from the time used to calculate the rate.

The table counts app connections visible to macOS, including local transfers. Very short connections can fall between samples. Flow groups helpers with their apps when it can. When a VPN is running, one transfer can appear under both an app and the VPN. The panel’s session total starts when you launch Flow.

To check your Mac’s own counters, return to **All apps** and expand **Mac network** below the table. If you used Wi-Fi and Ethernet during the period, **All interfaces** shows the sum of their measured bytes. Pick an interface to see its contribution. These figures include local connections, network overhead and VPN traffic.

## Diagnostics

Open Diagnostics in the Flow sidebar to check whether your Mac can look up a site and establish a secure connection. You can test one domain, run checks on your whole list and compare results after a network change.

### Find out why one site will not open

1. Open a different site in the same browser. If only the first one fails, select **HTTPS · 443** in Diagnostics, enter its domain name without a path and click **Add domain**.
2. Select the site and click **Check**. Wait for an updated timestamp. During a repeat check, Flow keeps the previous result on screen.
3. Start with **DNS**, which looks up a site’s numeric addresses. Flow checks the two address types, IPv4 and IPv6, separately. A site may have addresses of only one type. If DNS returns several addresses, Flow identifies the address it tested.
4. Read the TLS result and, if you set an expectation, the separate **Path comparison**. IPv4 and IPv6 show the selected address and port. A successful TCP check means the port responded. TLS can fail even when the interface matches the expected path. Expand **Technical details** for the underlying error.

If this domain uses a system proxy, an intermediary configured in macOS, look for the separate **HTTPS with system settings** result. Flow skips direct TCP/TLS tests for the individual addresses in this case. An HTTP status code means a response arrived. For example, 503 indicates a service error. Try again later.

**Check a mail server.** Select **IMAP over TLS · 993** for incoming mail or **SMTP over TLS · 465** for outgoing mail. Enter the server name from your provider and click **Check**. Flow checks DNS, TCP and the initial TLS connection with normal certificate validation. It does not sign in or send mail. This probe does not negotiate STARTTLS on ports 143 or 587. To see the mail app’s own route, observe new connections in the active VPN.

### Flow connects but the browser still fails

The check above follows Flow’s own connection. Your browser may have a different rule. With a Flow tunnel running or a browser using the Flow local proxy, open **VPN → Record Connections…**. Click Start Recording, repeat the failing action in the browser and click Finish Recording. The report shows new connections and the exits Flow could identify.

### Check the route and compare results

1. Select a saved domain. Under **Expected route**, choose Physical interface for a direct connection, Tunnel for a VPN, or System proxy. Flow compares this expectation with the observed connection. With Any route selected, Flow omits the verdict. Setting an expectation leaves your network settings alone.
2. Click **Check**. “Route differs from expected” means Flow observed a different route. “Insufficient data” means Flow could not establish the route, for example when it cannot see how a proxy forwarded the request.
3. On a repeat test, **Previous check** shows changes to addresses, connections and the interface. To compare future tests with a time when the site worked, click **Save as baseline** after a successful check. You’ll see Saved baseline and its date. Click Update baseline → Update to replace it with the latest result.

### Check the list and keep sites for later

**Check all** tests your saved domains. Turn on **Recheck when the network changes** to repeat those checks after changes to the network path, VPN, DNS or proxy.

Choosing **Check availability** from a website rule’s context menu in VPN opens the same screen and starts the check. If the domain is new, click the **Add to list** plus button beside it to save it for future checks. A saved domain has a trash button in the same place. Click it and confirm Remove to delete the domain and its baseline.

## Limits

Use Limits to cap an app’s speed, give it a daily or monthly data allowance, or block new internet connections. Some apps can also run entirely offline.

1. Click **Limits** in the main window’s sidebar or the sliders at the bottom of the compact panel. The card at the top shows the network component’s status. Below it are the rules for individual apps and any active offline launches.
2. Click **Add app**, select the copy you use in Finder and click **Choose**. The New limit form opens. The sliders beside an app in Traffic open the same editor. If the app already has a rule, the editor opens its saved settings.
3. For a temporary speed cap, follow the steps below. For a daily allowance, a block or an offline launch, see **Quotas, blocking and offline launches**.

### Limit an app’s speed temporarily

1. To leave bandwidth for a video call, enter **500** in **Download (KB/s)**. The app’s covered connections share that download rate. Leave **Upload (KB/s)** empty if uploads can run at full speed.
2. Choose **Rule duration → 15 minutes** and click **Save rule**. The timer starts when you save. If the component is off, choose **15 minutes after activation** to start the timer when the component first connects. Restarting it keeps the original end time. Choose Date and time… for a specific end time or No expiration for a continuing rule.
3. If the component is off, click **Turn on component → Turn on**. On first use, macOS may ask you to allow the Mitmproxy Redirector network extension and its network configuration. Click Cancel startup if you want to stop while Flow is waiting. The saved rule stays in the list. To apply it later, allow the extension as directed by macOS and turn the component on in Flow.
4. Once Flow has submitted the rules, start a **new** download from a public site in the selected app. **No matching connections observed yet** changes to **The component handled a matching connection**. This confirms that the component saw traffic covered by the rule.

### Edit, pause or remove a limit

**Edit one rule.** Click Edit in the app’s row and change the speed, quota or duration. Keep existing expiration is available until the rule expires. If you see Expired, choose a new duration or No expiration. Click Save rule. Flow sends the changes to the running component.

**Remove one limit.** In the example the rule shows Expired after 15 minutes. To lift it early or remove an expired rule from the list, click the trash button in its row and confirm Delete. The row disappears.

**Pause all ordinary rules.** Click Turn off component. The rules remain in the list. Turn on component resumes the rules that are still in date. Turn the component on again after restarting Flow.

If you see “Component shutdown could not be confirmed”, start the component and turn it off again. When you save a rule, Flow sends it to the running component. Test it on a new connection because the macOS extension does not confirm each change.

### When a limit seems ineffective

Expand **Which connections are covered?** below the list. The component manages new outgoing connections from the app and its helpers to public addresses, including replies. Connections to the local network, private addresses (including those reached through a VPN) and proxies on this Mac may still carry data. Existing and incoming connections can also stay active.

Check the rule’s expiration and the app folder in its row. If the row says App moved or deleted, add the app from its current location. If you selected a helper process in Traffic, use Add app to choose the app that owns it. If a transfer began before the rule took effect, save your work, quit the app, reopen it and start a new download.

## VPN

Connect your Mac to your VPN provider and check which server is carrying your traffic.

### Connect VPN and choose a server

1. Get a subscription link, a server link or a profile file for third-party clients from your provider’s account page. A subscription is a list of servers your provider can update. Treat its link like a password.
2. Click the Flow icon in the menu bar, then **VPN** at the bottom of the panel. In the main window, click **Add a server or subscription…**. For a subscription, choose Subscription, paste the link and click Check subscription. For one server, choose Server links, paste the link and click Check link. For a file, choose Server links and click Open file….
3. Under **Review import**, check the server names and the number ready to import. Click **Save list**. Under Lists and Servers, expand the row showing your current choice. Click a server name or Automatic. With the VPN off, “Selected” shows the choice for your next connection.
4. Under **Traffic through VPN**, open the menu showing the current mode. Choose All internet traffic to use the server by default. If you only want the VPN for one app, follow “Choose which traffic uses the VPN” to add that app first.
5. Click **Connect VPN**. If you see “Waiting for permission”, respond to the macOS prompt. To stop the connection attempt, click Cancel. If a system authorization dialog is still open, cancel it there too.
6. Wait for **VPN connected** and the timestamped HTTPS check to Apple. **Primary server · …** shows the active server. Then open the site in the app you intend to use.

Flow shows a pending status while it checks the main exit. A green dot means Apple’s test page responded through that exit. Individual sites or apps can have their own rules and use different exits.

### Switch servers or disconnect

1. Find **Now · server name** and click **Change…**. Read the note about a possible interruption before choosing a server. If Flow cannot switch yet, it shows the choice under “Next connection”. You can change servers after startup, authorization or shutdown finishes.
2. Check the name next to **Primary server**. If a protected switch fails, the previous server may still be active. Click Switch to the saved server to try again.
3. To end the session, click **Disconnect VPN** and wait for “VPN off”. Disconnecting also releases kill switch protection.

## Measure the data used by one download

Record a download from start to finish to see how much data the app received and sent during that time.

1. In **Traffic**, click **Record activity**. Choose the app you want to measure. If it has yet to appear, choose **All apps**.
2. Click **Start recording**. When you see **Recording in progress**, switch to the app and start your download. For a short transfer, start recording a couple of seconds early.
3. A couple of seconds after the download finishes, return to Flow and click **Stop recording**. The recording summary shows the time range, duration and data totals. If you recorded all apps, find yours in the table.
4. Click **Back to traffic** to return to the graph. Use **Recording summary** to see the result again.

The total includes complete samples inside the recording period. It also includes background traffic from the selected app. If there are no complete samples, try recording again with a few extra seconds at each end.

## Quotas, blocking and offline launches

Choose what should stop: transfers after a daily or monthly allowance runs out, new internet connections, or all network access for one launch of an app.

### Set a daily or monthly quota

1. Open **Limits → Add app** or click **Edit** on an existing rule. Enter, for example, **200** in **Quota (MB)**. Set Period to Day or Month. Downloads and uploads on covered connections count towards the same allowance.
2. Choose what happens after 200 MB. Leave **Speed after quota (KB/s)** empty to block further transfers. Enter a value such as **100** to let them continue at a reduced rate. If you already set a lower cap for a direction, the lower cap applies.
3. Set the rule duration, click **Save rule** and turn on the component. The app’s row shows the amount remaining and the next reset time. If the app downloads 120 MB and uploads 20 MB over covered connections, 60 MB of the 200 MB remains.
4. A daily allowance resets at midnight on your Mac. A monthly allowance resets at the beginning of the next calendar month. Rule duration determines when the rule itself expires. Turning the component off and back on preserves usage for the current period. Use the trash button in the row to remove the rule.

Flow charges bytes to your allowance before sending them. If the transfer fails, your remaining allowance may still decrease.

If the component cannot read or write the quota database, it may fail to start or stop running. Other limits may also stop working. Check access to storage and free disk space, then click **Retry startup**. If Flow detects a missing or replaced database, startup may remain blocked. Keep the database files and their marker intact. Removing them to reset usage can prevent startup.

### Block new internet connections

1. In the app’s rule editor, select **Block new internet connections**, set a duration and click **Save rule**. Saving this mode clears the previous speed and quota values for this app.
2. Turn on the component and start a new connection to a public site in the app. The rule’s row confirms when it handles a matching connection. The app can still reach devices on the local network.
3. To lift the block, delete the rule. To replace the block with a limit, click Edit, clear the block option, enter a speed or quota and save.

### Launch an app fully offline

1. Open the app’s rule editor. **Fully offline…** is available for verified combinations of app version and macOS build. If you see “Full isolation is unverified for this app version”, you can use the ordinary network component rules.
2. Save your work in the app, click **Fully offline…** and confirm **Launch offline**. Flow asks the running app to quit, then launches it with incoming and outgoing network access blocked, including the local proxy. This covers that launch and its child processes until the app quits. You can start an offline launch without saving a rule or turning on the component.
3. A separate row appears in Limits marked **Fully offline · until this session closes**. To return to regular use, save your documents and choose **Restore network… → Relaunch**. Flow opens the app normally again. Any speed or quota rules you saved still depend on whether the component is on.

## Servers and subscriptions

Refresh your provider’s list, compare exit latency and change settings shared by all servers in a subscription.

1. In **VPN → Lists and Servers**, choose a list. Click **Refresh subscription** to fetch its current servers. Refresh is available for a saved subscription link. If it fails, the previously saved list remains available.
2. Expand the row showing your selected server. **Check latency** measures the time for an HTTPS request to Apple through servers in the list. “Before network change” and “Previous session” mark older results. Run the check again for current latency. The tooltip includes the date and time.
3. **Automatic** picks from servers that respond within the available time, up to 12 seconds for a normal connection. After connecting, **Primary server** shows which one Flow picked.

Flow saves a routine refresh automatically. If a newly added server disables certificate verification, Review import opens. Read the warning. Cancel keeps your previous list. Save list accepts the update.

### When Flow contacts Apple

When you check latency or connect with Automatic selected, Flow requests `www.apple.com/library/test/success.html` over HTTPS through the servers it tests. It also uses this request to find a working Happ proxy. In system tunnel mode, Flow checks the main exit after connecting and about once a minute while the tunnel is ready for checks. Switching servers can trigger another check. Server groups run separate checks.

Apple sees the exit IP address and normal HTTPS request details, including the page path and client headers. Flow does not add your subscription link or identifier, browsing history or traffic records to this request.

### Manage a list

Click the pencil beside the list name to rename it or turn on Apply shared connection settings. Options include system tunnel mode, network stack, MTU (packet size), DNS (looking up site names) and Kill switch. Shared settings apply to every server in the list. Read the reconnection notice before saving. The trash button removes the selected list after confirmation. Disconnect an active list before removing it.

### Which formats can I import?

For a single server, Flow accepts compatible SOCKS4/4a/5, HTTP/HTTPS, Shadowsocks (including static Outline keys), VMess, VLESS, Trojan, Hysteria2, TUIC and AnyTLS links. Compatible VLESS profiles can use REALITY and XHTTP/SplitHTTP.

From a file or HTTPS subscription you can import plain text or Base64 link lists, Clash/Mihomo YAML server entries, and sing-box or Xray JSON. Compatible sing-box JSON also supports OpenConnect, Snell, Hysteria and password-based SSH with a pinned host key. Use a single-peer .conf for WireGuard or a client .ovpn with inline credentials for OpenVPN. External key files, interactive sign-in, scripts and AmneziaWG extensions are unsupported. After import, configure routes and DNS in Flow.

### What your subscription provider receives

When you click Check subscription, Flow generates a random identifier (UUID) and saves it in the encrypted VPN store before the first request. If saving fails, Flow skips the request. Your provider may receive the UUID before you click Save list. It stays on your Mac even if the download fails or you cancel the import.

When checking or refreshing links with the same scheme, host and port, Flow sends the same UUID in the `x-hwid` header. This lets the provider link those requests. Flow also sends the device type (Mac), operating system (macOS) and OS version. Flow omits the UUID and device headers on redirects to a different host or port. The compatibility user agent is `Potok/2.2`.

## Choose which traffic uses the VPN

Choose whether the server handles your whole internet connection, a site, an app or a work network. A **route** is the path a connection takes, for example through your VPN server or directly to its destination.

1. Open **VPN → Traffic through VPN** and click the menu showing the current mode. The system tunnel (TUN) directs selected Mac traffic into Flow, so you can use it without entering a proxy address in each app.
2. Choose **All internet traffic** to use the main server by default for IPv4 and IPv6 connections. Explicit rules and excluded networks keep their own routes. For a home printer, you can add its subnet under IP networks and exclusions… → Networks to exclude.
3. To use the server for one site or app, choose **Selected sites and apps**. Expand VPN rules. For example, enter `notes.example.org` in the domain or link field and click Add site. For an app, click Add app… and select it in Finder. In its row, choose Main server or a named exit. Click **Save with the number of changes**. New matching connections use that exit. Other connections go directly unless another rule applies.

If you see **Saved rules haven’t been applied**, read the reason. A notice that the previous route is still active means the tunnel is using the last confirmed settings. When Flow offers to retry, click **Retry Applying** or **Reconnect VPN**. If the VPN is off, **Connect with Saved Rules** may be available. To change the destination, click **Fix Rules…**. If Flow asks you to restore the VPN first, start with **Restore VPN**. A removed rule is still listed while it remains active in the tunnel.
4. Confirm reconnection if Flow prompts you. After connecting, read **Active VPN scope**.

If you see **VPN rules unconfirmed**, the current route is unknown. Neither the saved rules nor the last confirmed settings establish which route your traffic is taking. Pause sensitive transfers and wait for confirmation. If Flow asks you to reconnect, remember that Disconnect VPN releases kill switch protection and traffic may go directly to the internet. Check the VPN status and scope again after connecting.

### Choose an IP network

In IP networks and exclusions…, choose Selected networks only. Under Networks to tunnel, enter the addresses provided by your administrator, one per line. For example, `10.20.0.0/16` describes a range of addresses on a work network. Select Through the VPN server and click Save. Other networks keep the Mac’s current routes. macOS handles DNS lookups in this mode.

To route connections to one LAN device differently, add its IPv6 address as a `/128`, for example `fd12:3456::20/128`. In Order and conditions…, choose an app or port and set its action. When a rule selects Direct, Flow checks whether the device is reachable on the local interface. For a direct connection to the captured address, Flow can use link-local addresses. This requires the neighbor to respond from its link-local address. If Flow cannot confirm the neighbor, the request fails. For the VPN server action, the device must be reachable from the VPN server.

A full tunnel uses Cloudflare (`1.1.1.1`) by default for DNS over HTTPS. You can choose a different DNS provider in the list settings. This leaves the UDP test address for server groups unchanged.

### Add several sites and test your draft

1. Under VPN rules, click **Paste a list…**. Enter one domain or link per line, then choose a server. Check how many sites will be added and how many rows are duplicates or invalid.
2. Click **Add sites**. The new rows appear in the draft. Use Search apps and domains to find a rule. Click the minus button beside a rule to remove it from the draft.
3. Click **Test a rule**. Enter a site and choose an app if needed. Expand IP, port and protocol to specify more details. Compare “Under saved rules” with “Under the draft rules” when you have unsaved changes. “Under active rules” shows the prediction for the confirmed connection settings. Rule conflicts shows which earlier rule takes priority. Record a new connection to check the actual path.
4. Return to VPN. Click Save with the change count, or Cancel to discard the draft. After saving, **Restore previous rules** brings back the previous list when available. If protection is active, confirm with Restore rules.

### When several rules could match

Open **Order and conditions…**. Flow reads rules from the top and uses the first match. For example, move an exception for one website above a general rule for the browser. Choose Through server, Direct or Block. Open Rule details to narrow the match by address, app or port. Test a rule previews the draft. Click Save to apply it.

A site rule includes its subdomains. Pasting a page link lets Flow look for related addresses starting at that page. Flow reads the public page and its scripts through the rule’s server. Expand the site row to review the hosts it found. Find addresses for all sites repeats the lookup for the list. Open Rule details to add a host or remove one, then save your changes. If an app does its own DNS lookups, an app rule may work better than a site rule.

In Rule details, Match this host exactly matches only the name you enter. For example, a rule for example.org would skip shop.example.org. To temporarily skip the entire rule, turn off Enable rule, click Done and save the draft.

### Transfer rules between Mac and Linux

In Order and conditions…, open **Transfer rules** next to Test a rule. SwiftPM builds without `FLOW_POLICY_ARCHIVE` hide this menu.

1. Choose **Export draft to JSON…** → Export…. A version 1 `flow-routes` file (1 to 256 rules, up to 256 KiB) preserves rule order, actions, the default route, domains with or without subdomains, IP networks, ports and TCP or UDP conditions. **Domains and IP addresses appear in plain text.** Flow uses placeholders for app paths, group names and servers. It leaves out subscription links and keys.
2. On the Mac, choose **Import rules from JSON…**. For each placeholder such as `app-1`, choose App (including built-in helpers) or Single process again. For a single process, enter the full path to its executable. Assign each placeholder such as `server-1` to a server or group in Flow on this Mac. Happ is unavailable here.
3. Check the order and review direct routes, which bypass the VPN. Click **Replace draft**. If you have unsaved changes, confirm that you want to replace them. The active rules stay in place. Review the draft, click **Save** in the editor and check Active VPN scope.

The file does not set tunnel scope. On a Mac, transfer requires a full tunnel with no exclusions and the main server as the default, or a local proxy with the original tunnel settings. A proxy covers only traffic that apps send through it.

On Linux, an app rule matches an executable. By default, the Linux tunnel does not support app or launch group rules. The experimental **Internet traffic control** option is for a single user with local console access and one VPN server. In this mode, Flow blocks traffic from other users and unverified apps. This can interrupt some system services and remote access.

The Mac importer requires Proxy as the default route and a domain, app or IP network in each rule. It cannot apply Linux launch groups. Flow cannot export a draft containing disabled rules or related domains in version 1.

### Choose and check a server group

Open **Server groups → Choose group → New group** and name the group. Click Add server to group, choose a list, then a server. Use the arrows beside the servers to change their order. Primary and backups uses the first available server for new connections. Fastest available compares latency. Save the group, then select it in a site or app row in place of an individual server. If the whole group goes down, matching traffic pauses by default. The group editor lets you allow a direct connection. If a server assigned to a rule disappears from its subscription, matching connections are blocked until you assign a different exit.

To find the server a group is using, open it again under Choose group. When status information is available, Flow shows the active server and why it was selected. Separate TCP and UDP lines appear if their results differ. Delete group asks for confirmation. Traffic matching rules assigned to a deleted group pauses until a different exit is assigned.

When the tunnel or local proxy starts, Flow automatically checks servers in groups assigned to enabled rules, including backup servers. The next round starts 30 seconds after the previous round ends, even when you are not visiting any sites. For TCP, Flow requests Apple’s test page over HTTPS. For UDP, it sends a DNS query for the root name servers (NS) to `1.1.1.1:53`. This query contains no names of sites you visit.

Flow tests only the protocols each server supports. After two consecutive failures on one protocol, Flow marks the server unavailable for that protocol and selects an exit for new connections again. While the kill switch is active, the group cannot fall back to a direct connection even if you allowed it in the group editor.

### Protect selected traffic during an outage

1. Select sites and apps, or choose IP networks routed through the VPN server. Under Lists and Servers, click the pencil beside the list. Enable shared settings if offered. With System tunnel (TUN) enabled, turn on **Kill switch** and save.
2. Check the protected scope beneath the VPN status. If the routing core stops, Flow keeps the route and temporarily blocks protected connections. During recovery of a shared tunnel, ordinary connections routed through it can also pause.
3. Click Restart tunnel to restart with the current protection in place. When you edit rules, Flow updates routing with protection active. If the update fails, check the message about the active configuration. Changes to MTU and disabling protection in the protected tunnel editor take effect on the next connection. If the main system helper stops, choose **Restore VPN**. The backup guard holds protected traffic until recovery. **Disconnect VPN** explicitly releases protection. If Flow closed unexpectedly, reopen it. When it finds retained protection, disconnect it, approve the macOS request, then connect again. A normal quit waits for disconnection. If Flow reports that the backup guard is unavailable, disconnect first. Protection applies to the current macOS session. Reconnect after restarting your Mac.

## Local proxy

A proxy forwards requests on behalf of an app. Use it for an app that lets you enter its own HTTP or SOCKS5 proxy settings.

1. In VPN, click the pencil next to the list name. Turn on Apply shared connection settings if that switch is available. Turn off **System tunnel (TUN)** and save. If the tunnel is running, read the notice about how saving will affect your connection.
2. Click **Start proxy**. **Local port ready** means Flow is ready to accept requests on this Mac.
3. In the app you want to connect, choose HTTP or SOCKS5, enter `127.0.0.1` and the port shown in Flow (the default is `2080`). Open the resource you need in that app. Other apps keep their normal Mac route.
4. When finished, restore the app’s usual network settings and click **Disconnect** under Local proxy. To return the list to system VPN mode, turn TUN on again in the editor.

During startup, click Cancel startup to stop the attempt. When the proxy is running, Primary server shows its current exit. If Reconnect appears, click it to apply the saved selection or settings. Check the server name and open your site again in the app using the proxy.

If the standard local proxy engine stops unexpectedly after the port is ready, Flow tries to restart it up to three times, waiting 2, 4 and 8 seconds before successive attempts. After 60 seconds of uninterrupted operation, all three attempts are available again. Click **Cancel startup** while waiting to stop retries. If the attempts run out, check the server and start the proxy manually.

These retries do not apply to the system tunnel, Happ, checks or server switches. Flow also skips retries if the first launch fails before the port is ready or the port is already in use.

If you see “Startup error”, open **Rules and port…**, choose a free port and try starting the proxy again. Set the same port in your app. Local port ready confirms that Flow is listening on the Mac. Check site availability in the app using the proxy.

## Record Connections

Find out whether a site responds from your Mac and which path your app takes to reach it.

1. If one site will not open, try another in the same browser. If only the first fails, open **Diagnostics**, enter its domain (for example, `notes.example.org`), click **Add domain**, select the domain, then click **Check**. You can also right-click a site in your VPN rules and choose Check availability.
2. Look for the first stage without a response. DNS looks up the numeric address. TCP checks whether a connection can be made, and TLS checks whether a secure connection can be established. The report shows IPv4 and IPv6 results and the interface when known. With a system proxy, a separate HTTPS check uses the Mac’s proxy settings.
3. These requests come from Flow. To observe the browser’s own connections, you need a running Flow tunnel or a running Flow proxy the browser uses. With that connection active, open **VPN → Record Connections…**. Enter the site or choose an app. You can also start a recording from the relevant rule. Click **Start Recording**, open the page or repeat the failing action in the same app, then return to Flow and click **Finish Recording**.
4. Expand the domain in the report and look at the exits for new connections. A known host with no observed request is not evidence that traffic went there. If nothing appeared, open a new browser window and record again. For a problem with a video or sign-in, repeat that specific action.
5. If a host is taking the wrong route, select it, review the app scope and desired exit, then click **Preview correction**. Review the changes and click Apply, or Save with protection active. Wait for confirmation that the rules are active, then click Record Again. Repeat the action and compare the exits. If the change made things worse, use Undo correction in the same report before making other rule changes.

To spot changes later, choose Expected route in Diagnostics and click Save as baseline. Turn on Recheck when the network changes to repeat the checks when your network, VPN, DNS or proxy changes.

## Settings and stored data

Change the language of Help, adjust the panel and find out what Flow keeps on your Mac.

1. Click the gear in the panel or Settings… at the bottom of the main window. With Flow active, ⌘, opens the same window.
2. Choose Language. The interface and built-in Help switch together. Click Open Help in the Help section. With a Flow window active, you can also choose Help → Flow User Guide from the menu bar.
3. Choose a theme under Appearance. The menu bar panel settings control transparency and animation. Flow respects the macOS Reduce Transparency and Reduce Motion settings. About shows the app version.
4. In Updates, you can turn off **Check for Updates Automatically**. By default, Flow checks GitHub at launch and every 12 hours. If a check fails, Flow retries after 30 minutes. Stopping traffic monitoring leaves update checks on. You can use **Check for Updates** even with automatic checks off.

**History.** On your Mac, `History.sqlite` stores transfer times and amounts, network interface data, app names and known app paths. Flow keeps about 5 extra minutes of one-second data beyond the usual 15 minutes for a graph you already have open. Cleanup removes one-second records older than about 20 minutes and one-minute records older than 30 days. Flow separately clears app details that no longer have archive entries. Cleanup runs at launch, about once an hour even with monitoring off, and during history writes. Data may remain longer while Flow is closed or the database is unavailable.

**Quotas.** A separate database, `budget.sqlite3`, stores the rule identifier, period type and start date, and bytes charged. The `budget.sqlite3.initialized` marker stores the database file number. These records have no automatic expiry. Starting a new period or deleting a rule leaves earlier records in place.

**Diagnostics and limits.** Flow keeps saved domains and test results in `routes.json` and app limits and paths in `rules.json`.

**VPN.** Flow encrypts subscription links and identifiers, server settings and VPN rules and saves them in `~/Library/Application Support/io.github.therealacaii.Flow/VPN/profiles.sealed`. macOS Keychain holds the key. VPN profile encryption does not cover the history and quota databases or the diagnostics and limits files.

## macOS permissions

Look up the action that triggered a prompt to see what Flow needs access to.

### A server on your home or work network

1. macOS may ask for local network access when Flow contacts a VPN server on your network, for example to test a server on another computer in the same office.
2. If you declined and the server is unreachable, open System Settings → Privacy & Security → Local Network. Allow Flow access and run the server check again.

### The key for saved profiles

1. Flow uses Keychain to open and save VPN profiles. If macOS asks for access to the key, check that the request comes from the copy of Flow you opened.
2. If access is denied, Flow may be unable to open or save profiles. Unlock Keychain, then repeat the action in VPN.

If part of a decrypted archive cannot be read, VPN can display the readable profile names. Choose **Show storage in Finder** and make a local copy of the original profiles.sealed. Restore a working encrypted copy from this Mac, then choose **Retry loading**. The original Keychain key is required. If the list of limits is partly unreadable, Flow stops the component and shows the readable entries without applying them.

### When starting the system VPN

1. If Flow opens Login Items & Extensions in System Settings, allow the Flow system helper. It creates the tunnel and changes network routes on your Mac. Return to VPN and click Connect VPN or Retry connection.
2. A build using a temporary helper may instead request administrator authorization each time the tunnel starts. Respond in the macOS dialog. Cancelling leaves the VPN off. You can still view traffic and try connecting later.
### When turning on app limits

1. Click Turn on component → Turn on. On first use, macOS asks for permission for the Mitmproxy Redirector extension and its network configuration. They let Flow apply rules to new app connections. HTTPS content stays encrypted.
2. If you decline, the rules stay in the list. To apply them later, follow the macOS prompts to allow the extension and network configuration, then click Turn on component again.

## Troubleshooting

Find the symptom you see on screen and start with its first check.

### I can’t find the Flow icon

1. Open Flow from Finder. Look for the small ↑↓ arrows in the Mac menu bar. With the VPN off there is no green dot beside the arrows.
2. If the bar is hidden in full screen, move the pointer to the top of the screen. If opening Flow brings an existing window forward, use the main window’s sidebar to switch sections.

### The server list is empty

1. Open VPN → Add a server or subscription… and check the source. Choose Subscription for a link to a provider’s list. Choose Server links for an individual server or a file.
2. Review import results and skipped entries, then click Save list. If you see “App not supported” or a message about Happ encryption, ask your provider for a subscription for third-party clients or an individual server link. If a refresh fails, previously saved servers are still available.

### The VPN won’t connect or is taking a long time

1. Read the status. With Automatic selected, Flow checks servers before connecting. If you see Waiting for permission, find the macOS dialog and approve or cancel it. If Flow opened System Settings, allow the helper and try connecting again.
2. To start over, click Cancel and dismiss any pending system prompt. If Flow reports another active system VPN, only switch when you can interrupt that connection. Then choose a specific server and click Retry connection or Connect VPN.
3. If the HTTPS check to Apple failed, look at its time and try the site you need. Use **Check latency** to test other nodes. After switching, check the primary server name.

### VPN is connected but a site won’t open

1. Open another site in the same app. For the affected site, open Diagnostics, add the domain and click Check. If the other site opens, see whether Flow could resolve the first site’s address and establish a secure connection.
2. In VPN, check Active VPN scope and the order of site and app rules. Open Record Connections…, click Start Recording, reproduce the problem in the browser and click Finish Recording. See “Record Connections” for how to read the report and correct the rule for a host.

### Data totals differ

1. In Traffic, check the interval below the graph. Click Full graph to clear a selection if you want to compare the whole period. Check how much time Flow actually recorded.
2. Compare the same source over the same interval. The app table includes local connections, Mac network shows interface counters, and your provider counts traffic at its end. With a VPN, one transfer can appear under both the app and the VPN.

### The speed limit has no effect

1. Open Limits. Check the app, the rule’s expiry and the component status. If the component is off, click Turn on component and confirm.
2. Start a new download from a public site in that app. Look for “The component handled a matching connection”. An existing connection or a connection to a local proxy can keep its original speed. For the full procedure, see “Limits”.

## Short glossary

Look up a term from a setting or a measurement.

**Speed** is the amount of data transferred per second. **Volume** is the total transferred during a period. Downloads arrive at your Mac. Uploads leave it.
A **speed limit** caps the transfer rate. A **quota** sets an allowance per day or month. For example, 500 KB/s is a speed, while 500 MB per day is a quota.
A **VPN subscription** is a provider’s link to an updatable server list. A **server** is a computer that can carry your connection. An **exit** is the server from which the connection goes on to the site.
A **proxy** receives requests on an app’s behalf. A **local proxy** accepts those requests at an address on your Mac. A **port** is the number the app uses to reach it.
A **tunnel (TUN)** is a network connection where macOS sends selected traffic. A **route** is the path a connection takes, for example directly or through the VPN. The **kill switch** protects traffic covered by VPN rules from going directly to the internet if the tunnel encounters a fault.
A **domain** is a site’s name, such as example.org. **DNS** looks up its numeric address (IP). **TCP** establishes a connection and **TLS** secures the exchange. Diagnostics checks these stages separately.
