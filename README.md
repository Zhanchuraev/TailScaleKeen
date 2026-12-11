# TailScaleKeen

**[Русская инструкция](README.ru.md) · English guide**

Manage Tailscale or your own Headscale network from a Keenetic or Netcraze router. The local web panel shows devices and connections, controls which LAN clients can reach remote subnets and lets you choose how exit-node traffic leaves the router. The interface is available in Russian and English.

One ARM64 Go executable serves the panel and handles the CLI, accounts, routing, installation, updates and removal. Python is not required. Run `tailscalekeen licenses` to read third-party notices. The official `tailscaled` service runs separately. The release contains no personal control server, account or enrollment key. [Releases](https://github.com/Zhanchuraev/TailScaleKeen/releases) · [Changelog](CHANGELOG.md) · [Licenses](THIRD_PARTY.md)

## Panel screenshots

[![TailScaleKeen system monitor showing the router, connected devices and routes](docs/screenshots/en/overview.png)](docs/screenshots/README.md)

See how to choose a Keenetic device, give it access to specific subnets, configure an exit node or review an update. The screenshots use a fictional network. [Browse in English](docs/screenshots/README.md) · [Смотреть на русском](docs/screenshots/README.ru.md)

## Install

1. On the router, enable the firmware components for Entware and TUN/OpkgTun, install Entware **aarch64-k3.10** and confirm that `/opt` is mounted. In the **Entware root SSH shell**, `uname -m` should return `aarch64`. Allow about 300 MB of free storage for the first install or a client update. The installer uses the existing Entware feed, curl and CA certificates. GitHub and the official Tailscale package site must be reachable over HTTPS.
2. Run the installer in that shell:

   ```sh
   (set -e; opkg update; opkg install curl ca-bundle; mkdir -p /opt/tmp; f="$(mktemp /opt/tmp/tailscalekeen.XXXXXX)"; trap 'rm -f "$f"' EXIT; curl -fLsS --connect-timeout 15 --max-time 90 https://raw.githubusercontent.com/Zhanchuraev/TailScaleKeen/main/install.sh -o "$f"; sh "$f")
   ```

3. Open `http://<router-LAN-IP>:8092/` from your trusted LAN. Use the language list below the sign-in button. On first use, enter a username and password, confirm the password and click **Create account**. The panel signs you in. On later visits, use **Sign in**. The account is separate from the firmware administrator. Each browser remembers its language.
4. Open **Client and panel → Connect to a network**. For the official service use `https://controlplane.tailscale.com`. For Headscale enter your own HTTPS URL, for example `https://headscale.example.com`. Enter a **Device name**. For browser login leave **Auth key** blank, or paste a one-time key for the selected server. Click **Connect**, review the changes and click **Apply**. For browser login, complete the authorization on your controller.

On a fresh install the panel listens on all IPv4 interfaces on port 8092. Router routing and firewall policy determine which networks can reach it. Use a trusted LAN, VPN or your own HTTPS reverse proxy for administration. To choose a different port during installation, run the downloaded script with `--port 8093`. Upgrades preserve the configured bind address, port and account.

## Client controls and access

- In **System monitor**, **Disconnect** pauses the client and retains its registration. **Connect** resumes it with its saved settings. **Restart** briefly interrupts the tunnel. To leave a network, open **Client and panel → Sign out of Tailscale**. A new sign-in is required to reconnect afterward.
- In **Client and panel → Advanced settings**, **Tailscale SSH** enables the SSH server built into the Tailscale client. Access depends on your tailnet’s SSH rules. Configure Entware SSH separately in KeeneticOS.
- **Built-in Tailscale web client** enables the device’s interface on port `5252` over Tailscale. Opening that interface requires a route to the device and permission in the tailnet policy. Available management actions depend on control-server authorization support.
- **Firewall integration** selects how Tailscale uses netfilter. With `on`, Tailscale creates its chains and hooks them into the packet path. With `nodivert`, it creates chains and leaves the hooks to the administrator. With `off`, existing router rules handle the traffic. Account for Keenetic, XKeen and other VPN rules before applying a change.
- Choose **Review settings** to see the proposed changes and commands. Apply the preview after checking it. If someone changes the settings in the meantime, refresh the page and prepare a new preview. Open **System monitor → Recent operations** to see a job’s result and its original command output.

## AmneziaWG 3.1 inside Tailscale

Open **Client and panel → Tailscale transport**. WireGuard is the default. The optional AWG transport shares the existing daemon and UDP port. It needs no separate VPN service, tunnel or new Headscale port.

1. Keep a LAN connection or an independent management path. A client replacement or transport change restarts Tailscale. Update one router at a time.
2. If prompted, install the compatible client. This is an unofficial [LiuTangLei release for Linux ARM64](https://github.com/LiuTangLei/tailscale/releases/tag/v1.106.4-r2). The installer downloads a pinned pair of files and verifies sizes and SHA-256 hashes. It backs up the previous binaries and private state under `/opt/etc/tailscale-panel/client-update/before-awg`. Keep this directory private. The equivalent root SSH command is `tailscalekeen install-awg-client`.
3. Select AmneziaWG, generate a v3.1 profile and download the JSON before applying it. Import that same file on every communicating device. Use the transport settings in your compatible mobile app. A standalone VPN `.conf` is a different format.
4. Review and apply the change. Check an actual subnet connection or file transfer. Confirm within 120 seconds or the panel will attempt to restore the previous transport. To turn off AWG, select WireGuard on both ends.

The setting applies to the whole node. Ordinary clients and mismatched profiles may lose connectivity even if the control server shows them online. The shared profile contains a header protection key. This fork allows other compatible peers known to the router to request it through `awg sync`. Use a trusted network and secure transfer. Never enter device private keys or Headscale administrator credentials.

### Updating Tailscale-AWG

Open **Client and panel → Tailscale-AWG → Check for updates**. The button stays available even when the installed build is current. The panel checks [LiuTangLei releases](https://github.com/LiuTangLei/tailscale/releases) at sign-in and on request. **System monitor** shows an update with both revisions and a release notes link. An AWG-capable client stays on this channel even when its active transport is WireGuard.

Version 1.7.1 recognizes the Linux ARM64 builds `v1.106.4`, `v1.106.4-r1` and `v1.106.4-r2`. Only `v1.106.4-r2` is an installation target. A newer upstream release without verified hashes in this panel is shown for information only. Check for a newer panel release. A failed check does not indicate that your client is current.

Review the revisions and choose **Apply and restart** to proceed. Downloads are checked against the embedded sizes and SHA-256 hashes for both the CLI and daemon before stopping the service. Keep an independent management path available. The panel preserves the original backup in `before-awg` and puts the previous AWG pair and private state in `/opt/etc/tailscale-panel/client-update/previous-awg`. It checks the running build, node identity, addresses, preferences, transport and profile after restart. If a check fails it attempts to roll back. Keep both backup directories private.

## Routes, DNS and LAN access

| Task | How to configure it |
| --- | --- |
| Advertise a local network | Open **Subnets and DNS → Subnets behind this router**. Enter one local CIDR per line, for example `192.168.10.0/24`. Click **Review routes**, apply the changes, then approve the advertised routes on your Tailscale or Headscale controller. |
| Reach networks advertised by other routers | In **Subnets and DNS**, enable **Accept routes from other devices** and click **Save settings**. The advertising peer must be online, its route approved and the tailnet policy must allow the traffic. |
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
| **Block access** | Blocks IPv4 forwarding from this device's MAC and LAN segment to the router's Tailscale tunnel, including exit nodes. Ordinary WAN traffic stays unchanged. This does not block an independent VPN running on the device. |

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

## Keenetic integration and internet exit

**OpkgTun.** The installer detects the supported client tunnel or selects an available OpkgTun for a fresh installation. Open **Keenetic connection → Check connection**. If the tunnel is marked **Missing**, click **Create Tailscale connection**. Review the proposed commands. A tunnel already held by a running client may require a brief interruption, so open the panel through the LAN for this operation. The panel checks that the same client comes back online. A grey firmware status indicator alone does not establish a tunnel failure. Use the peer connection diagnostic to check actual reachability.

**Use a remote exit node.** Open **Internet access → Internet through another device** and select an available peer. Enable local network access there if the router client should retain access to its nearby LAN while using that exit.

With a LAN access policy enabled, keep local network access enabled for the selected exit node. Device and segment permissions control access to the configured IPv4 subnets. If a subnet route disappears, access to that subnet pauses until the route returns.

**Offer this router as an exit node.** Open **Internet access**, enable **Share internet with Tailscale devices**, click **Review and apply**, approve it on the controller and select the router on a second device. The router can either use another exit node or advertise itself as one. The preview shows any related changes. For incoming exit traffic, select system routing, an available WAN, a Keenetic policy or an existing compatible XKeen configuration. With an explicit exit selected, the panel blocks that traffic if the exit becomes unavailable. LAN and private destinations are excluded from this selection.

The supported Entware client layout uses `/opt/bin/tailscale`, `/opt/bin/tailscaled`, `S06tailscaled` and `opkgtun0` through `opkgtun15`. Existing supported policy integrations retain ownership of their routing. Fresh installations use dedicated hooks and chains. Conflicts with existing routing rules require review.

For recognized legacy KGTS installations the installer migrates policy reconciliation to Go, retains the device-specific settings, and backs up replaced files under `/opt/etc/tailscale-panel/native-legacy-backup/`. The journal is `native-legacy.json` in the panel settings directory. An `unrecognized_preserved` result means custom third-party hooks were left in place. A `needs_review` result calls for inspecting that integration over SSH. Custom applications may still need their own Entware packages.

## Devices, diagnostics and backups

- **Dashboard and clients.** See connection status, Tailscale IPv4/IPv6 addresses, direct or DERP transport and traffic counters. Use the copy button next to an IP address. Open the device details to add a note or store a link to its web interface.
- **Connectivity.** Use netcheck to inspect UDP and DERP availability. Peer ping shows the path to a selected device. TSMP checks the Tailscale/WireGuard tunnel. An application such as RDP can still have its own firewall or authentication requirements.
- **Health and logs.** Check services, the panel's own memory use, free storage, recent jobs and diagnostic messages. The downloadable support report omits account names, addresses and registration keys. Treat ordinary logs and configuration backups as private.
- **Settings backups.** Create, download, import, restore or delete a snapshot of supported client settings. Review the restore preview. Keep a separate protected backup of Entware and device keys for full disaster recovery.
- **Panel account and port.** Change credentials by confirming the current password. To change ports, open the proposed new address and confirm within 120 seconds. For a forgotten password run `tailscalekeen reset-password` over Entware SSH, then create a new account. This resets the panel login and sessions.

## Upgrade an existing panel

After signing in, open **System monitor**. The panel checks the stable releases of Tailscale and TailScaleKeen in the background. When an update is available, the monitor shows the component, its installed and available versions, and an update button. Select the button, review the change and choose **Apply** to install it. Checking at sign-in does not start an installation. Updating the Tailscale client briefly interrupts the tunnel.

Open **Release notes** in the notice to see the panel release, official Tailscale changelog or the corresponding Tailscale-AWG release on GitHub. The panel footer links to the GitHub project.

Open **Client and panel → Update TailScaleKeen WebUI**, review the version and click **Apply**. The update checks the release, keeps the previous code, restarts the web panel and probes its HTTP API. The result appears in the update window. Sign back in after restart. The panel account, port and client registration are preserved. Allow at least 64 MB of free space for a panel-only update.

When upgrading with the built-in updater from 1.2.0, keep the old installation and its Python in place until the update succeeds. The old updater starts the transition once. The new service, CLI and all subsequent updates run without Python. To migrate from SSH, run the installer above with `--panel-only` when Tailscale is already installed. The previous code is retained for rollback.

The equivalent SSH commands are:

```sh
tailscalekeen check-update
tailscalekeen update
tailscalekeen status
```

The separate **Update Tailscale client** button fetches an official ARM64 build and restarts `tailscaled`. If your only path is through that client, arrange a LAN or independent management path first.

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

Use the Go version pinned by the release workflow when reproducing published files. `dist/` contains the release assets for the router. The router does not need the Go compiler. TailScaleKeen is an independent MIT-licensed project for Keenetic and Netcraze users.
