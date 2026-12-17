# TailscaleKeen

**[Русская инструкция](README.ru.md) · English guide**

Manage Tailscale or your own Headscale network from a Keenetic or Netcraze router. The local web panel shows devices and connections, controls which LAN clients can reach remote subnets and lets you choose how exit-node traffic leaves the router. The interface is available in Russian and English.

One ARM64 Go executable serves the panel and handles the CLI, accounts, routing, installation, updates and removal. Python is not required. Run `tailscalekeen licenses` to read third-party notices. By default the official `tailscaled` service runs separately. The release contains no personal control server, account or enrollment key. [Releases](https://github.com/Zhanchuraev/TailscaleKeen/releases) · [Changelog](CHANGELOG.md) · [Licenses](THIRD_PARTY.md)

## Per-device limits

1. Open **Device access → Per device**. Choose a LAN computer with a stable IPv4 address and MAC. Select its remote subnets or automatic route sources.
2. Open **Protocol, ports and schedule**. For example, select TCP + UDP and port `3389` for Remote Desktop. Use a single destination address (`/32`) for one remote PC. The destination must already accept RDP connections.
3. Optionally select days, start and end times and a fixed UTC offset. Friday from 22:00 to 02:00 ends on Saturday at 02:00, exclusive. Adjust the offset manually for daylight saving time.
4. Click **Review and save**, review the changes and confirm. To undo, use **Remove limits** and save again.

One set of limits covers every IPv4 subnet assigned to that device, including future automatic routes. Choose all protocols, TCP, UDP, TCP + UDP or ICMP. TCP and UDP accept up to eight destination ports or ranges such as `80,443,8000-8100`. Leave the field blank for all ports of the chosen protocol. TCP and UDP permissions exclude ping.

Schedules require an accurate router clock and `xt_time`. The panel loads the running firmware's module if necessary and checks rules before saving. If the module becomes unavailable after restart, recovery withholds scheduled permits. Check the firmware components and panel log. Before reverting to a panel older than 1.14.0, block the affected devices. Older panels do not enforce these limits.

## Router menu and refresh

Use the gear for language, theme, support and sign-out. Links to the system log, RCI console and command line open the router interface at the current hostname or IP on its default web port. They may require a separate sign-in. The command line requires the web shell component. Click the gear again, click outside or press Esc to close the menu.

**Reboot** requires confirmation and restarts the entire router. Internet, VPN and panel access will be interrupted. If the connection drops, verify the router state before trying again.

Refresh data next to **System monitor**. The last refresh time and GitHub link appear at the bottom of **Client and panel**.

## Wake a computer

Open **Devices → Router clients**. The **Tailscale** tab keeps the peer list and notes. Router clients reads the local inventory from Keenetic. Search by name, IP or MAC and toggle **Show offline clients**. Use the refresh icon next to the search box for a new snapshot.

Select a row to see the addresses, segment, connection, traffic, policy and priority reported by the router. Online and unregistered clients cannot be woken from this view. Saved panel devices missing from the current inventory appear separately. The SSH command `tailscalekeen router-clients-status` reports total, registered and online counts without listing device details.

On the computer’s card click **Wake on LAN**. Verify the MAC address, LAN segment and IPv4 address if known. If a sleeping computer’s DHCP lease has expired and the router no longer remembers the segment, select it manually. The panel checks the registered device again before sending. **Send wake packet** sends a single packet to the local segment. Wait a few seconds and click **Check if online**. Successful transmission alone cannot confirm the computer has started.

Enable Wake-on-LAN in the computer's firmware and network adapter settings first. Wired Ethernet is usually required. The panel uses registered Keenetic clients and saved LAN bindings. Conflicting addresses and devices already online or without an eligible segment cannot be targeted. No public port is required.

Run `tailscalekeen wake-status` to count devices, including those online and those without an IPv4 address. This command sends no wake packets and reveals no addresses or names.

## Route map

Go to **Network rules → Route map** and refresh the view. Search by subnet or device name. Each prefix links to local interfaces, local advertisements and known remote sources. Primary status comes from `PrimaryRoutes`. Another source might be a standby router. Table 52 tells you whether a prefix is installed through the tunnel. It cannot identify which peer carried a specific packet.

### Overlapping IPv4 sites

1. On the first site, enter a local network such as `10.1.1.0/24` and a site ID such as `7`. Give the other site a different ID.
2. Enter a device address such as `10.1.1.16` to calculate its IPv6 address. Site 7 maps the subnet to `fd7a:115c:a1e0:b1a:0:7:a01:100/120` and the device to `fd7a:115c:a1e0:b1a:0:7:a01:110`. Previewing leaves the network unchanged.
3. Check [4via6 support](https://tailscale.com/docs/features/subnet-routers/4via6-subnets) on your clients and controller. If the route is already advertised by a peer, confirm redundancy only for two routers serving the same physical LAN.
4. Review the change before applying it. Existing subnet advertisements and Exit Node defaults are kept. The original IPv4 address does not switch sites.
5. Approve the new route and allow access on the controller. Check the service through its mapped IPv6 address from a separate Tailscale client. Use brackets around the address in a URL. For devices behind the router, check IPv6 routing and permissions separately. Device access rules still target IPv4.

### Site-to-site

Enter the local and remote IPv4 networks in **Connect networks · Site-to-Site**. The panel checks connected LANs, advertisements, known routes, forwarding and overlap. Incomplete data or conflicting local networks block the change.

**Review the scope.** Applying the change advertises the local subnet, accepts approved routes from all peers and disables subnet SNAT globally, including existing advertisements. Check return paths and keep an independent management connection. The remote prefix is used for diagnostics, not access control.

Repeat on the other router with the subnets reversed. Verify forwarding, approvals, access policies, return routes, LAN rules and TCP MSS at each end. The wizard configures the local Tailscale client only. Test a service in both directions. See [Tailscale site-to-site](https://tailscale.com/docs/features/site-to-site) and [Headscale routes](https://headscale.net/stable/ref/routes/).

Back up settings before starting. To undo, remove the added prefix in **Subnets and DNS** and restore the previous route acceptance and SNAT settings. Run `tailscalekeen routing-status` for a summary without names or addresses.

### Runtime

Go handles panel startup, shutdown, PID checks, log rotation, route planning and rendering the map. Entware S98 and the managed S07 delegate to the Go executable. Old S07 migration requires an active service, a recognized digest and its matching migration record. Custom scripts are preserved.

The initial shell bootstrap verifies SHA-256 before executing the binary. HTML, CSS and JavaScript are embedded. The archive retains small adapters for the 1.2.0 updater. Python is not required for native installs.

## Network health

Open **Status → Network health** to troubleshoot a peer that appears online but whose subnet is unreachable. The overview links to this page and warns 14 days before the router key expires when the client reports an expiry date.

1. **Network map** groups active connections by direct, DERP or Peer Relay path. An idle device may still be online. Byte counters are cumulative totals across all peers for each transport.
2. In **Routes**, search by subnet or device. Compare the source, Tailscale's primary route and the exact prefix via the tunnel in table 52. Multiple sources can provide redundancy. LAN and ZeroTier overlaps can explain unexpected routing. Check per-device LAN access separately. Verify approval of local advertisements on the control server.
3. **Run checks** tests IPv4 and IPv6 HTTPS and Headscale health, DNS, MagicDNS, AdGuard indicators, DERP region timings and interface MTU. Headscale checks do not apply to Tailscale Cloud. Results stay in memory for up to five minutes. Requests within 15 seconds reuse the previous check.
4. **History** shows a minute of throughput. Select an online peer and **Measure latency** to send five ICMP requests. The tab keeps up to 30 samples. Changing peers clears the series. Leaving the view stops it. A working VPN can still filter ICMP.
5. **Download report** on this page saves a local JSON summary without addresses, device names, domains, raw messages, keys or subnet lists.

Tabs share the route and counter snapshot for 20 seconds while settings are unchanged. The view shows up to 256 route entries and flags partial data. Files from XKeen, XKeen WebUI, HydraRoute Neo, NeoFit or a ZeroTier interface alone cannot establish a conflict. AdGuard filtering, path MTU and end-to-end forwarding via individual DERPs require separate tests. Diagnostics never change settings or run netfilter hooks.

## Ports and services

Under **Network rules → Ports and services**, forward incoming HTTP, HTTPS or TCP to an application on the router. For example, choose **Router → Add rule**, select HTTP, listening port `18080`, path `/` and local target `8080`. Review the address before applying. For two applications with distinct names, use **Services** if your control server supports Tailscale Services. The panel reads existing SSH rules from the client. It leaves nginx and public internet access unchanged.

[Walkthrough, nginx examples, diagnostics and client feature map](docs/client-coverage.md)

## Panel screenshots

[![Network map in TailscaleKeen 1.11.1](docs/screenshots/en/network-map.png)](docs/screenshots/README.md)

See how to choose a Keenetic device, give it access to specific subnets, configure an exit node or review an update. The screenshots use a fictional network. [Browse in English](docs/screenshots/README.md) · [Смотреть на русском](docs/screenshots/README.ru.md)

## Install

1. On the router, enable the firmware components for Entware and TUN/OpkgTun, install Entware **aarch64-k3.10** and confirm that `/opt` is mounted. In the **Entware root SSH shell**, `uname -m` should return `aarch64`. Allow about 300 MB of free storage for the first install or a client update. The installer uses the existing Entware feed, curl and CA certificates. GitHub and the official Tailscale package site must be reachable over HTTPS.
2. Run the installer in that shell:

   ```sh
   (set -e; opkg update; opkg install curl ca-bundle; mkdir -p /opt/tmp; f="$(mktemp /opt/tmp/tailscalekeen.XXXXXX)"; trap 'rm -f "$f"' EXIT; curl -fLsS --connect-timeout 15 --max-time 90 https://raw.githubusercontent.com/Zhanchuraev/TailscaleKeen/main/install.sh -o "$f"; sh "$f")
   ```

3. Open `http://<router-LAN-IP>:8092/` from your trusted LAN. Use the language list below the sign-in button. On first use, enter a username and password, confirm the password and click **Create account**. The panel signs you in. On later visits, use **Sign in**. The account is separate from the firmware administrator. Each browser remembers its language.
4. Open **Client and panel → Connect to a network**. For the official service use `https://controlplane.tailscale.com`. For Headscale enter your own HTTPS URL, for example `https://headscale.example.com`. Enter a **Device name**. For browser login leave **Auth key** blank, or paste a one-time key for the selected server. Click **Connect**, review the changes and click **Apply**. For browser login, complete the authorization on your controller.

On a fresh install the panel listens on all IPv4 interfaces on port 8092. Router routing and firewall policy determine which networks can reach it. Use a trusted LAN, VPN or your own HTTPS reverse proxy for administration. To choose a different port during installation, run the downloaded script with `--port 8093`. Upgrades preserve the configured bind address, port and account.

### Upgrading to TailscaleKeen 1.11.1

Starting with 1.11.1, update directly in **Client and panel**. Starting with 1.12.0, an incomplete GitHub response triggers a second check by exact tag. If files are still being uploaded, check again later.

The project name now uses a lowercase **s**. Version 1.11.0 and earlier may report `Incomplete release assets` after the repository name change. If that happens, update the panel once over SSH. This command assumes an existing ARM64 installation with curl and preserves your current panel port and Tailscale client.

~~~sh
(set -e; f="$(mktemp /opt/tmp/tsk-update.XXXXXX)"; trap 'rm -f "$f"' EXIT; curl -fLsS --connect-timeout 15 --max-time 90 https://raw.githubusercontent.com/Zhanchuraev/TailscaleKeen/main/install.sh -o "$f"; sh "$f" --panel-only)
~~~

## Connection profiles

Open **Internet → Connection profiles**. The Tailscale client stores the profiles. One network can be active at a time.

1. Check the network name, account and ID in the list. Profiles can have the same display name.
2. **Save settings for comparison** records the active profile’s server, hostname, DNS, route acceptance, advertised routes and exit node settings on the router. This snapshot contains no login keys and is for comparison only.
3. Select **Add profile**, enter a unique name and hostname, and choose Tailscale or your own Headscale HTTPS server. Leave the key blank for browser sign-in. Signing in to an existing account may replace that profile's settings. A new login starts with tailnet DNS, route acceptance, route advertisements, Tailscale SSH and exit nodes off. Check which settings you need after login.
4. To use a saved profile, select it, review the change and confirm. Check the connection status. If prompted, follow the sign-in link, choose **Sign in again**, or wait for admin approval. To return, select the profile marked **Previous**.

**Use LAN or an independent management path before switching.** The current tunnel will disconnect. The selected profile can have its own routes and exit node. With active LAN access rules or a custom egress policy for exit node clients, switching is blocked to prevent transferring permissions between networks. Record those rules separately before deciding whether to disable them. Viewing profiles and comparing settings do not require disabling any rules. Let Taildrop transfers finish first.

Listing and adding profiles depend on the installed client’s capabilities. Profiles do not change the panel login. See [Tailscale fast user switching](https://tailscale.com/docs/features/client/fast-user-switching).

## Client controls and access

- In **System monitor**, **Disconnect** pauses the client and retains its registration. **Connect** resumes it with its saved settings. **Restart** briefly interrupts the tunnel. To leave a network, open **Client and panel → Sign out of Tailscale**. A new sign-in is required to reconnect afterward.
- In **Client and panel → Advanced settings**, **Tailscale SSH** enables the SSH server built into the Tailscale client. Access depends on your tailnet’s SSH rules. Configure Entware SSH separately in KeeneticOS.
- **Built-in Tailscale web client** enables the device’s interface on port `5252` over Tailscale. Opening that interface requires a route to the device and permission in the tailnet policy. Available management actions depend on control-server authorization support.
- **Firewall integration** selects how Tailscale uses netfilter. With `on`, Tailscale creates its chains and hooks them into the packet path. With `nodivert`, it creates chains and leaves the hooks to the administrator. With `off`, existing router rules handle the traffic. Account for Keenetic, XKeen and other VPN rules before applying a change.
- Choose **Review settings** to see the proposed changes and commands. Apply the preview after checking it. If someone changes the settings in the meantime, refresh the page and prepare a new preview. Open **System monitor → Recent operations** to see a job’s result and its original command output.

## Routes, DNS and LAN access

### Delays during network rule refresh

In TailscaleKeen 1.19.3 open **Diagnostics → Network rule updates**. On some legacy Entware installations, a DHCP renewal triggers `95-tailscale-policy.sh`, which restarts `S07tailscale-policy`. Waiting for a missing exit route can delay subsequent callbacks such as XKeen by 20 seconds. The warning identifies a possible delay. It does not measure throughput.

1. Run the check again in the panel or run `tailscalekeen policy-hook-status` over SSH. The check reads the scripts without running them. Installing the update leaves them unchanged.
2. If a repair is available, review and confirm the change. The panel saves the original and checksums to `/opt/etc/tailscale-panel/policy-hook-v1.bak`. Only `/opt/etc/ndm/netfilter.d/95-tailscale-policy.sh` is replaced. S07 startup, XKeen settings and exit node selection are preserved. The next network event uses the fast path.
3. Restore from the saved copy to recover the original callback and permissions. This can bring back the delay. The backup is retained. Both scripts are checked before any replacement.

Repairs require a known template and trusted directory permissions. Review custom or subsequently edited scripts manually. If S07 changes, the generated stand-alone callback skips synchronization to avoid applying stale rules.

### Choosing XKeen services

Open **Network rules → XKeen**. Both directions show the saved status. Switching between them does not apply changes. **Subnets and DNS** keeps a summary and a link to this editor.

On the receiving router, choose **Use on this router**. The **Accept routes** switch applies to all approved Tailscale subnets. Select a local IP to open its rule in **Device access** and choose a source under **Accept XKeen routes**. If the device is missing, add it under **Device access**. Review the subnets before confirming.

1. On the advertising router open **Share through this router → Outbound connection for public addresses**. Service selection requires an active XKeen egress using router rules or the TCP/UDP proxy. Changing egress affects incoming public Tailscale traffic. No exit node is required.
2. Under **What to share**, select **Services and custom addresses**. Open **XKeen services**, inspect the addresses and choose individual groups. Explicit rules, local GeoSite groups and built-in templates have distinct labels. Templates cover a few exact names. They do not edit Xray or guarantee coverage of an entire application. Manual addresses work without installing XKeen.
3. Enable route sharing. Under **Advanced settings**, enter up to 64 exceptions. A domain removes that exact entry. An IPv4 or /24–/32 prefix excludes overlapping routes from any source. The panel checks the control server, current direct peer addresses and Xray servers in `04_outbounds.json`. If an endpoint check fails, the panel stops the update.
4. Review the advertised prefixes. Enter up to 32 manual destinations and select up to 32 catalog names. The combined limit after DNS and exclusions defaults to 32 public routes, adjustable from 1 to 62. The overall limit is 64 including unrelated subnets. Check capacity on receiving routers too. Other sites on a shared IP can use the same path.
5. DNS refreshes approximately once a minute. Unresolved names lose their routes. Above the limit, only previously advertised addresses that are still valid remain. New group names require a new preview and confirmation. To withdraw these routes, turn off sharing and confirm.

The catalog reads local GeoSite files in `/opt/etc/xray/dat` referenced by `geosite:` and `ext:` rules. Supported entries are exact names and domain apexes. Wildcards, keywords, regexes and GeoIP are skipped. Check skipped counts and explicitly exclude sensitive destinations such as banking services.

### Advertising XKeen routes and choosing a source

You can import destinations directly from Xray. Upgrading preserves the existing egress policy.

1. Under **XKeen → Share through this router → Outbound connection for public addresses**, apply the XKeen router rules mode on the source router. This policy affects all incoming public Tailscale traffic, including existing exit node users.
2. Enable route sharing. Under **What to share** choose **XKeen rules** or **XKeen rules and custom addresses**. Review the candidates and skipped targets under **Addresses from XKeen**. Save a snapshot or enable automatic import to include future eligible records. Confirm the prefixes and check approval on your control server. Turning off sharing and confirming withdraws both imported and custom destinations managed by this panel.
3. On the receiving router, edit a LAN device and choose its XKeen route source. Select a peer to take dynamic public IPv4 routes from that peer alone. Declining public routes retains only automatic RFC 1918 networks. Inherit the access mode to use the previous behavior. Fixed grants remain independent. Keep route acceptance enabled on the router.
4. Disable XKeen sharing in the relevant profiles before changing the egress policy. If the selected source disappears, the panel withdraws its dynamic entries at the next sync. Normal routing policy then applies.

Full-list import reads `03_inbounds.json`, `04_outbounds.json` and `05_routing.json` in `/opt/etc/xray/configs`. It considers exact `full:` names, the apex of `domain:` rules and public /24 through /32 IPv4 destinations of eligible proxy rules. It skips GeoSite, GeoIP, regexes, external lists and client or port conditions. The importer checks proxy selectors and up to eight loopback fallback hops, skipping cycles and direct fallbacks. Xray makes the final egress decision. Exclusions and shared CDN IPs can affect other sites. Receivers see approved public prefixes owned by the primary peer, including its manual advertisements. There is no XKeen label on these routes.

Review up to 512 candidates. By default, full import uses up to 32 unique records including active manual entries. If automatic import becomes unavailable or exceeds this budget, normal mode withdraws imports and retains manual entries. Both snapshot and automatic modes update DNS about once a minute. Refresh the page after a background check to see names missing a usable IPv4 answer. The panel retains the result in memory for up to 150 seconds for the current configuration only.

#### Reducing route count

Under **Advanced settings**, enable **Merge adjacent addresses** to combine exact sibling prefixes down to /24. The estimate uses the current managed addresses. For example, `8.8.8.8/32` and `8.8.8.9/32` become `8.8.8.8/31` only if both addresses are present. Only this publication participates, after destination checks and exclusions.

With merging enabled, full import accepts 64 unique records including active manual entries. The overall panel budget is 64 advertised prefixes after DNS and merging, including ordinary subnets and excluding exit defaults. Two ordinary subnets leave 62 slots. If a background refresh exceeds the budget, only previously advertised routes still fully covered by the new answers remain. Review the result before confirming. **New prefixes may require approval in Headscale or Tailscale.** To revert, reduce the list to the regular limits, disable merging and review the changes.

### Public routes without an exit node

Since 1.17.0, you can send traffic to selected public IPv4 destinations through a home router while keeping the usual path for other traffic. This uses standard subnet routes on [Headscale](https://headscale.net/stable/ref/routes/) or [Tailscale](https://tailscale.com/docs/features/subnet-routers). Neither an exit node nor App Connector is required. Upgrading the panel preserves existing settings and does not enable sharing.

1. **On the router providing access**, open **XKeen → Share through this router → Outbound connection for public addresses**. Keep the existing routing, select an available Keenetic policy or choose a compatible XKeen mode. The choice applies to all incoming public Tailscale traffic, including any clients already using this router as an exit node.
2. Enable **Advertise routes** and choose **Services and custom addresses → Custom addresses and domains**. Enter up to 32 exact hostnames, public IPv4 addresses or networks from `/24` to `/32`, one per line. A bare address becomes a `/32`. Review the resulting prefixes and confirm. Continue to manage LAN prefixes and manual routes under **Subnets behind this router**.
3. **On the controller**, approve the prefixes and check access rules. If you use automatic approval, check its scope. New addresses discovered after DNS changes may need approval too.
4. **On the receiving router**, open **XKeen → Use on this router** and enable **Accept routes**. This client setting applies to eligible subnet routes across the tailnet. For computers and phones behind the router, review **Network rules → Device access** and allow the relevant source or subnets. An active LAN access policy can prevent disabling route acceptance.
5. Check the destination IP and actual path from a client. Verify access to the intended site and the expected connection for unrelated sites. To undo, disable **Advertise routes** on the source. This withdraws only this group’s advertisements for the current profile. Manual routes, local networks, exit node settings and the shared outbound connection remain in place.

**DNS behavior.** The panel queries the router’s system resolver for A records of each exact hostname. Enter `example.com` and `www.example.com` separately. Wildcards, URLs with paths and IPv6 destinations are unsupported here. Routing applies to IP addresses, so unrelated sites sharing a CDN address can follow the same route. A different DNS answer on a client can also leave some requests on their usual path.

All names must resolve to permitted addresses when saving. While connected, the panel checks again about once a minute. If a lookup fails, it withdraws addresses associated only with that name and checks the name again on the next refresh. Duplicate addresses are merged. The limit is 64 advertised prefixes including manual subnets, excluding exit node default routes. Private and reserved addresses and overlaps with manual advertisements, local interfaces, directly connected networks or peer routes are rejected. If an operator withdraws a managed prefix outside the panel, review and save the list again.

**XKeen.** The forced proxy option uses `xkeen_force`. **XKeen — follow router rules** requires IPv4 Hybrid mode, ordinary `xkeen` chains with TCP REDIRECT and UDP TPROXY, local listeners and one supported default WAN route. The panel checks these conditions. Remote proxy availability still needs an end-to-end check. Explicit destination, port and supported IPSet exceptions use the main WAN. Other traffic has no direct fallback. IPv6 is blocked for this exit. If a check finds XKeen unavailable, the panel blocks the exit. Before that check, explicit exceptions can still go directly.

**Before stopping, restarting or upgrading XKeen**, select and confirm a different suitable outbound connection in the panel. Active references to chains and IP sets can prevent their removal. If direct internet access is unacceptable, first withdraw the routes or move clients to a verified alternative. Check availability again after XKeen starts and reselect the desired mode.

### Manual subnets and DNS settings

Settings forms save separately. **Discard changes** resets only the form marked **Unsaved changes**. If you edit a field while the preview is loading, review the new values again. Drafts last only for the current page.

**No response** means the panel could not refresh its data. Retry from the warning to keep your edits. **Offline** means the router responded and reported that its running Tailscale client was offline.

In **Device access**, a single address such as `192.0.2.7` means `192.0.2.7/32`. The manual list also accepts dotted masks such as `192.0.2.0/255.255.255.0` for `192.0.2.0/24`. Disabling the policy and confirming the change removes the panel’s own netfilter hook.

| Task | How to configure it |
| --- | --- |
| Advertise a local network | Open **Subnets and DNS → Subnets behind this router**. Enter one local CIDR per line, for example `192.168.10.0/24`. Click **Review routes**, apply the changes, then approve the advertised routes on your Tailscale or Headscale controller. |
| Reach networks advertised by other routers | In **Subnets and DNS**, enable **Accept routes** and confirm. The advertising peer must be online, its route approved and the tailnet policy must allow the traffic. |
| Give one LAN device access | Open **Network rules → Device access**. Under **Keenetic segments**, select the LAN segment. Choose **Per device** as the **Access mode**, then click **+ Add from Keenetic**. Search by name, IP or MAC, choose the device and set **Access for this device**. Click **Review and save**, then **Apply**. Reserve its IP in Keenetic for a persistent rule. |
| Give different clients different networks | Add a separate client card for each device and tick its permitted subnets. Selecting all destinations on one card applies only to that client. Open **Advanced settings → Remote subnets** to add missing IPv4 networks, or click **Add networks from Tailscale**. |
| Allow an entire segment | Under **Keenetic segments**, select the segments. Under **Advanced settings → Access mode**, choose **All devices on selected segments**. Review the destination list before applying. Removing a prefix from the managed list also removes this section's restriction for that prefix. Turning off the feature restores the previous route-acceptance setting. |
| Configure DNS and subnet forwarding | **Use DNS settings from the server** applies tailnet DNS to the router client. SNAT rewrites the source for subnet traffic and usually simplifies the return path. The stateful filtering and incoming-connection options control different aspects of forwarding and peer access. Review their effect on your topology before applying. |

LAN access rules apply on the router to devices behind the selected interfaces. Tailnet permissions and approvals are managed on the controller. Overlapping local and remote subnets need an explicit routing design.

You can revoke existing permissions while a subnet route is unavailable. The panel checks routes for newly granted access.

### Choose access for each device

Open a client card in **Device access**. The **Access for this device** menu applies only to that card.

| Choice | Effect |
|---|---|
| **All Tailscale subnets** | Automatically follows eligible current and future IPv4 networks from all online primary subnet routers in this tailnet. The card shows active prefixes after you apply the rule. New destinations unique to this mode leave other clients' existing paths alone. |
| **Selected Tailscale devices** | Follows the chosen sources, including a phone that changes Wi-Fi. Select **Also allow manual subnets** to keep fixed exceptions. |
| **Manual subnets** | Tick specific networks. **Allow all** selects today's list. Add destinations under **Advanced settings → Remote subnets**. |
| **Block access** | Blocks IPv4 forwarding from this device's MAC and LAN segment to the router's Tailscale tunnel, including exit nodes. It does not switch the device to a WAN policy or block an independent VPN running on the device. |

The upgrade preserves existing permissions. A card with both fixed and automatic grants opens with **Also allow manual subnets** selected. Clear that box to follow the source alone. A fixed grant survives a source going offline. Removing a card removes its rule, including any explicit block. The shared managed list remains editable under **Advanced settings**.

### Follow a phone's advertised networks

1. Open **Network rules → Device access** in **Per device** mode. Select the LAN segment and the computer's card, or use **+ Add from Keenetic**.
2. Choose **Selected Tailscale devices**. Under **Subnets from Tailscale devices**, choose the phone by name and address and click **Add**. Leave **Also allow manual subnets** clear to follow that phone alone.
3. Click **Review and save**, verify the client, source and active networks, then click **Apply**. A source with no active routes stays configured until a route appears.
4. To replace a source, add its replacement first, then click **Remove** next to the old source. **Remove rule** removes the client card. Review and apply your changes. Deleting the last rule restores normal router policy.

The panel checks primary routes about every 20 seconds. When a phone changes Wi-Fi, its newly advertised and approved networks follow it. Automatic grants disappear when the source goes offline or withdraws a route. Manual grants stay in place. Sources are bound to stable node IDs in the current Tailscale network. Select the device again if it registers under a new ID.

Choose trusted sources only. Future subnets are included and per-device rules restrict other clients' access to managed destinations. Use manual subnets for a fixed list. Up to 64 IPv4 prefixes in total are supported, including /32 hosts. Default routes, reserved ranges, local networks and conflicting routes are excluded. Exit node selection is independent. Configure subnet advertising, route approval and tailnet permissions separately.

For root automation, `tailscalekeen lan-access-plan` and `tailscalekeen lan-access-apply` read up to 64 KiB of JSON from stdin. Send the complete policy in `params`. To apply, include the top-level `revision` returned by the plan. If another operator has edited the rules, review a fresh plan.

In `selected` mode send `bridges`, and use each exact `"IPv4 MAC"` row from `devices` as a key in `device_modes`, `grants` and `peer_grants`. Values for `device_modes` are `all`, `peers`, `manual`, `deny` or `mixed` (manual and selected sources). Both grant arrays must be empty for `all` and `deny`. Use stable peer IDs for `peer_grants` and prefixes from `subnets` for `grants`. The router calculates `peer_routes`, including the shared `*` entry for automatic access. Do not send this derived field.

## Files with Taildrop

Open **Files** in the main menu to browse the current account’s inbox or send one file at a time.

- Select **Inbox → Refresh** to read the list from Tailscale. When the directory exists, use the copy button beside its path. The usual location is `/opt/var/lib/tailscale/files/<profile>-uid-<number>/`. Over SSH, run `tailscalekeen files-status` for a summary.
- **Download** saves a copy on your device. **Forward** sends a file directly from the router. Both actions keep the original in the inbox.
- To upload from a phone or computer, choose **Recipient → Choose file → Send**. The picker lists online devices on the same account that can receive Taildrop files. If a device is missing, check its VPN connection and refresh the list.

Sending and forwarding are limited to 2 GiB per file and 30 minutes per transfer. Keep the page open until the transfer is confirmed. Use the panel on a trusted network. HTTP leaves the browser-to-router connection unencrypted. Taildrop encrypts the transfer between Tailscale peers.

## Optional AmneziaWG 3.1

New installations use [official Tailscale Stable](https://pkgs.tailscale.com/stable/). Panel-only upgrades preserve the installed client and its settings. **Internet → AmneziaWG** offers an optional [third-party ARM64 build by LiuTangLei](https://github.com/LiuTangLei/tailscale/releases/tag/v1.106.4-r4). It replaces the Entware `tailscale` and `tailscaled` executables. The KeeneticOS kernel, control server address and panel port stay the same. Headscale requires no extra service.

**Before you start**, use the LAN or an independent management connection. Replacing the client and switching transports briefly interrupt the VPN. AWG applies to the whole node. Peers need a compatible client with a matching profile. Stock clients, including the official iPhone app, may lose access to this router and its subnets.

1. Check both versions in **AmneziaWG**. Select **Download and install Tailscale-AWG** and review the change. The panel verifies both SHA-256 digests and backs up the old files and state. Standard WireGuard remains active after installation.
2. Moving to an older base requires an additional checkbox. For example, `v1.106.4-r4` is based on 1.106.4 and may lack [fixes from 1.106.5](https://tailscale.com/changelog#2026-12-11). A downgrade is blocked when Tailnet Lock is enabled or its status is unknown. The panel rechecks this before switching. You can wait for a newer build instead.
3. You can generate and download a JSON profile before installing the fork. For a connection, select **AmneziaWG 3.1**. Generate one profile or load an existing JSON and share the same profile with compatible devices. The format is specific to Tailscale-AWG. WireGuard `.conf` files are unsupported.
4. Apply the profile, test a peer and the required subnets and confirm within 120 seconds. Without confirmation the panel attempts to restore the previous transport. The JSON contains a shared secret. Use a trusted channel and keep it out of screenshots and logs.
5. To return to stock, download the active profile first if you need it later. Select **WireGuard**, test and confirm. Choose **Restore official client**. The panel downloads the current stable release and checks the device identity, addresses and settings.

**Updates.** Stock clients use Stable. With Tailscale-AWG installed, the AmneziaWG page checks its own channel even in WireGuard mode and displays the official version for comparison. When an upstream release is not yet verified, update TailscaleKeen to a release that includes its pinned digests. Checking for updates never changes the installed client.

Use `tailscalekeen awg-status` over SSH for status. For manual recovery over a connection independent of Tailscale, `tailscalekeen restore-official-client` reinstalls the official client and restarts the daemon. Verify `tailscale status` and connectivity to the devices you need.

## Sharing an Entware router with other networking tools

The network rules take into account [XKeen](https://github.com/jameszeroX/XKeen), [XKeen WebUI](https://github.com/umarcheh001/Xkeen-UI), [ZeroTier](https://docs.zerotier.com/route-between-phys-and-virt/), [HydraRoute Neo](https://github.com/Ground-Zerro/HydraRoute/blob/main/Neo/docs/CORE.md) and [NeoFit](https://github.com/pegakmop/neofit).

The panel applies rules without flushing entire netfilter tables. Cleanup checks rule ownership and detects external jumps into managed chains. An interface name or priority alone is insufficient to remove a rule. LAN access rules for Tailscale subnets match the intended outgoing interface.

XKeen, its web UI and ZeroTier were checked on routers. For HydraRoute Neo and NeoFit, isolated tests cover preservation of neighbouring chains, marks and policy routing rules. We did not run full installations of these two packages in the test environment. If subnets overlap or you use custom policies, check the route from a specific LAN device before granting wider access. Keep an independent way to reach the router.

## Keenetic integration and internet exit

**OpkgTun.** The installer detects the supported client tunnel or selects an available OpkgTun for a fresh installation. Open **Keenetic connection → Check connection**. If the tunnel is marked **Missing**, click **Create Tailscale connection**. Review the proposed commands. A tunnel already held by a running client may require a brief interruption, so open the panel through the LAN for this operation. The panel checks that the same client comes back online. A grey firmware status indicator alone does not establish a tunnel failure. Use the peer connection diagnostic to check actual reachability.

**Use a remote exit node.** Open **Internet access → Internet through another device** and select an available peer. Enable local network access there if the router client should retain access to its nearby LAN while using that exit.

With a LAN access policy enabled, keep local network access enabled for the selected exit node. Device and segment permissions control access to the configured IPv4 subnets. If a subnet route disappears, access to that subnet pauses until the route returns.

**Exit node for LAN devices** (since 1.16.0)

1. Select an online exit node under **Internet through another device** and enable **Allow local network access**. All LAN devices on the Tailscale policy share the active profile’s exit node and switch to the backup together.
2. In Keenetic’s **Connection priorities**, find or create a policy that allows only the Tailscale `OpkgTun`. Its routing table must have an IPv4 default route through that tunnel.
3. Open **Internet access → Exit node for LAN devices**. Search registered clients by name, IP or MAC. Check whether the client inherits its segment’s policy or has an explicit assignment. **Block access** in **Device access** prevents a new Tailscale assignment.
4. Resolve any unsaved Keenetic changes first. Choose the policy for one device. Review its MAC and the policy change, then confirm. If the preview is stale, refresh and review again.

Confirmation saves the assignment in Keenetic without adding firewall rules. Upgrading leaves assignments unchanged. Check the public IPv4 address, DNS and IPv6 on that device before switching another.

**If the exit stops, the assignment stays in place and the device may lose internet access.** Even after deselecting the exit, you can choose **Use segment policy** or another available policy without Tailscale and confirm.

**Exit node failover** (since 1.15.0)

1. In **Internet access → Internet through another device**, choose a primary exit node. The panel checks connectivity after the change. Use **Check internet access** to repeat the test.
2. Choose a different online **Backup exit node**, enable failover and confirm the preview. Both nodes must be approved for exit use. The pair is bound to the current profile and stable node IDs. This feature is off by default.
3. Checks run about once a minute. After three consecutive failures the panel verifies the profile, current settings and standby availability, then tries a direct switch to the backup with the same LAN preference. It does not select direct internet access if both exits are down.
4. Check the result on the standby. To switch back, select the primary manually and enable failover again if needed. Manual selection disarms the old pair. **Disable failover** leaves the current selection unchanged. If a switch is unconfirmed, check the selected node and configure the pair again. The panel will not replay an uncertain command on restart.

HTTPS checks originate on the router, bound to its Tailscale interface, and target `www.gstatic.com/generate_204` and `cp.cloudflare.com/`. One HTTP 204 is sufficient. A failure requires two independent network failures or a confirmed offline node with no successful probe. A DNS or certificate error, an unverified route or missing external IPv6 alone will not trigger a switch. Manual checks cannot trigger failover. This verifies IPv4 via the selected exit. Test clients using a separate Keenetic LAN policy from those devices as well.

**Offer this router as an exit node.** Open **Internet access**, enable **Share internet with Tailscale devices**, click **Review and apply**, approve it on the controller and select the router on a second device. The router can either use another exit node or advertise itself as one. The preview shows any related changes. For incoming exit traffic, select system routing, an available WAN, a Keenetic policy or an existing compatible XKeen configuration. With an explicit exit selected, the panel blocks that traffic if the exit becomes unavailable. LAN and private destinations are excluded from this selection.

The supported Entware client layout uses `/opt/bin/tailscale`, `/opt/bin/tailscaled`, `S06tailscaled` and `opkgtun0` through `opkgtun15`. Existing supported policy integrations retain ownership of their routing. Fresh installations use dedicated hooks and chains. Conflicts with existing routing rules require review.

For recognized legacy KGTS installations the installer migrates policy reconciliation to Go, retains the device-specific settings, and backs up replaced files under `/opt/etc/tailscale-panel/native-legacy-backup/`. The journal is `native-legacy.json` in the panel settings directory. An `unrecognized_preserved` result means custom third-party hooks were left in place. A `needs_review` result calls for inspecting that integration over SSH. Custom applications may still need their own Entware packages.

### Site routes

Since 1.17.0, open **Internet access → Site routes**. Choose the tab based on where the request starts.

**Via exit node** routes selected sites for devices behind this router. The panel uses the router's DNS routes here, so Headscale does not need App Connector support.

1. Use KeeneticOS or NetcrazeOS 5.1 or later with dns-proxy and [DNS routes](https://support.netcraze.ru/air/nc-1613/en/51150-dns-based-routes.html). Check that the Tailscale OpkgTun interface is registered and listed in connection priorities. Select an online remote exit node and enable **Allow local network access**.
2. The device must use the default policy and the router's DNS. A browser DNS override or another policy can change the path. Enter one domain such as `example.org` without a scheme, path, port or wildcard. Use Punycode for international names.
3. Review the change and confirm. The panel creates one group per domain, up to 32. Each rule covers all subdomains and can affect other sites sharing an IP address. If the exit node is unavailable, the site may be unreachable.
4. From the device, compare the site's path with a control site on a different IP address. The counters only show addresses learned through DNS.
5. **Pause** restores normal routing and keeps the domain group. **Resume** uses the currently selected exit node after checking its availability. To remove the group too, click **Delete** and confirm.

The panel checks for overlapping domains and reads back the configuration after writing. It protects other groups and manually modified rules from deletion. If the router has unsaved settings, review them in its own web interface before refreshing the list.

**App Connector** lets other Tailscale devices reach selected sites through this router. Configure domains, tags and access rules [in Tailscale](https://tailscale.com/docs/features/app-connectors/how-to/setup). Check that the router is online, IPv4 forwarding is enabled and the tagged device has the required access. Click **Enable App Connector** and confirm. Verify route approval on the controller and site access from another client. The panel disables activation on Headscale. You can turn off an existing role if the client reports it.

Run `tailscalekeen site-routes-status` and `tailscalekeen app-connector-status` for summaries without domain names.

## Devices, diagnostics and backups

- **Dashboard and clients.** See connection status, Tailscale IPv4/IPv6 addresses, direct or DERP transport and traffic counters. Use the copy button next to an IP address. Open the device details to add a note or store a link to its web interface.
- **Connectivity.** Use netcheck to inspect UDP and DERP availability. Peer ping shows the path to a selected device. TSMP checks the Tailscale/WireGuard tunnel. An application such as RDP can still have its own firewall or authentication requirements.
- **Health and logs.** Check services, the panel's own memory use, free storage, recent jobs and diagnostic messages. The downloadable support report omits account names, addresses and registration keys. Treat ordinary logs and configuration backups as private.
- **Settings backups.** Create, download, import, restore or delete a snapshot of supported client settings. Review the restore preview. Keep a separate protected backup of Entware and device keys for full disaster recovery.
- **Find a setting.** Click the magnifying glass next to the gear, or press Ctrl+K (⌘K on Mac) outside a text field. Try “DNS”, “password” or “Wake-on-LAN”. Click a result or use the arrow keys and Enter to open and highlight a setting. Press Esc to dismiss. Queries stay in your browser.
- **Sign-in help.** Below the language selector, **Can't sign in** lets you copy the SSH command. If copying is blocked, copy the selected text manually. **Support center** links to the setup guide, GitHub project, releases, issue tracker and contact email.
- **Panel account and port.** Change credentials by confirming the current password. To change ports, open the proposed new address and confirm within 120 seconds. For a forgotten password run `tailscalekeen reset-password` over Entware SSH, then create a new account. This resets the panel login and sessions.

## Upgrade an existing panel

When updating the panel, the installer also restarts an active S07 routing service previously migrated to Go by TailscaleKeen. It checks the executable, routing table, mark, route count and exit state. A failed check triggers rollback. Custom and inactive S07 services are left alone.

When updating the **client**, the panel records working tunnel routes in table 52. It rechecks routes still advertised by the network and previously working Tailscale rules after startup. Persistent loss triggers rollback. Diagnostics check iptables chains in `nodivert` mode and also check jumps in `on` mode. The check is skipped for `off` and unknown firewall backends.

**If session validation prevents sign-in on 1.9.1**, connect to the Entware shell over SSH and run `tailscalekeen update`. Wait for the panel update to finish, check `tailscalekeen --version` (1.9.2 or later) and reopen the sign-in page. Your password and Tailscale settings are preserved.

After signing in, open **System monitor**. The panel checks the stable releases of Tailscale and TailscaleKeen in the background. When an update is available, the monitor shows the component, its installed and available versions, and an update button. Select the button, review the change and choose **Apply** to install it. Checking at sign-in does not start an installation. Updating the Tailscale client briefly interrupts the tunnel.

Open **Release notes** in the notice to see the panel release, the AWG release or the official Tailscale changelog. The panel footer links to the GitHub project.

Open **Client and panel → Update TailscaleKeen WebUI**, review the version and click **Apply**. The update checks the release, keeps the previous code, restarts the web panel and probes its HTTP API. The result appears in the update window. Sign back in after restart. The panel account, port and client registration are preserved. Allow at least 64 MB of free space for a panel-only update.

For version 1.2.0, use the SSH command with `--panel-only` above. Keep Python until the migration succeeds in case you need to roll back. The new service, CLI and updates run without Python.

The equivalent SSH commands are:

```sh
tailscalekeen check-update
tailscalekeen update
tailscalekeen status
```

On the standard channel the **Update Tailscale client** button fetches an official ARM64 build and restarts `tailscaled`. If your only path is through that client, arrange a LAN or independent management path first.

## Remove

Preview what would be removed:

```sh
tailscalekeen uninstall --dry-run
```

To **remove the panel and its managed Tailscale client**, including the local device registration, panel account and managed rules:

```sh
tailscalekeen uninstall --purge
```

Shared Entware packages and other applications stay installed. Remove the old node from your controller separately if desired.

## Files and troubleshooting

| Item | Location |
| --- | --- |
| Installed panel and Go server | `/opt/share/tailscale-panel/` |
| Settings, account, notes, backups, update results | `/opt/etc/tailscale-panel/` |
| Panel and Tailscale services | `/opt/etc/init.d/S98tailscale-panel`, `/opt/etc/init.d/S06tailscaled` |
| Panel log | `/opt/var/log/tailscale-panel.log` |
| Previous panel after an in-app update | `/opt/share/.tailscale-panel-previous` |

If the page will not open, check `tailscalekeen status`, the configured bind address and port, then network reachability from the client. For a missing remote subnet, check both route approval on the controller and the selected device's LAN access rule. When reporting a problem, include the router model, software versions and the sanitized support report. [Security policy](SECURITY.md)

## Build from source

Use Linux, the Go toolchain pinned in `scripts/go-version` and Node.js for the JavaScript syntax checks.

```sh
go test -mod=vendor ./...
node --check web/i18n.js
node --check web/app.js
sh tests/lan-netns.sh
go run -mod=vendor ./scripts/buildrelease
```

On an ARM64 Linux host with Docker, run `sh tests/no-python.sh` to exercise the installer and CLI in a Python-free container.

Use the Go version pinned by the release workflow when reproducing published files. `dist/` contains the release assets for the router. The router does not need the Go compiler. TailscaleKeen is an independent MIT-licensed project for Keenetic and Netcraze users.

## Domain-based XKeen services

1. The source needs an unauthenticated local XKeen SOCKS5 listener on 127.0.0.1 port 1080. Open **XKeen → Share through this router → Services by domain**, choose a Tailscale recipient and services, then confirm. This feature is off by default. Each router supports one rule.
2. Check that 10.253.240.0/20 is unused throughout your networks. Approve this route on the source if needed. Other nodes accepting routes may see the service prefix. Only the selected peer can use the relay. Allow TCP 18531 within the tailnet for negotiation and TCP 18532 for router receivers. No WAN port forwarding is required.
3. In ZHeadscale 0.18 enable XKeen reception, select the source, then enable selected services only. This replaces the public IP list on the phone and keeps LAN selection independent. Peer names using MagicDNS may need to be accessed by IP while the service DNS is active.
4. On another TailscaleKeen router choose **XKeen → Use on this router**, the source, and one registered online client. Reserve the client's IPv4 address and use this router's LAN IP for DNS. Queries for other names use the local resolver. Existing routing rules remain independent.
5. Reopen connections and refresh the DNS and TCP counters. Counts reset at restart. Disable reception first, then disable sharing to remove the dedicated rules and service route. Disable a rule before replacing it.

The supported suffix list for YouTube, Instagram and ChatGPT lives in site_dns.go. TCP 80/443 is forwarded by name through XKeen without TLS interception. QUIC requires TCP fallback. Application-specific DNS, cached addresses, third-party hosts and literal IPs may bypass selection. This is split routing without a kill switch. No exit node, Xray configuration changes or Keenetic profile changes are required.
