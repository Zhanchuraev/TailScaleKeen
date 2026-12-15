# TailscaleKeen screenshots

[User guide](../../README.md) · [Скриншоты на русском](README.ru.md)

The network map shows TailscaleKeen 1.11.1. Ports and services shows TailscaleKeen 1.10.0 in Chrome. The other screens show 1.3.1. Device names, domains, addresses and log entries are fictional. Client versions and check results are illustrative. Select an image to open it at full size.

- [Monitor and devices](#monitor)
- [Subnet routes, DNS and device access](#routing)
- [Exit nodes and the Keenetic connection](#internet)
- [Client, updates and maintenance](#client)
- [Sign-in, panel port and appearance](#account)
- [Diagnostics, logs and backups](#diagnostics)

## Ports and services

[Guide with examples](../client-coverage.md)

| Router port forwarding | Named service |
| --- | --- |
| [![Serve rule](en/ports.png)](en/ports.png) | [![Tailscale Services](en/services.png)](en/services.png) |

<a name="monitor"></a>

## Monitor and devices

The monitor shows tunnel status and recent operations. Open a device card to set its web interface address or leave a note.

**System monitor**

[![System monitor](en/overview.png)](en/overview.png)

**Network map in TailscaleKeen 1.11.1**

[![Network map in TailscaleKeen 1.11.1](en/network-map.png)](en/network-map.png)

<details>
<summary>Tailscale clients</summary>

[![Tailscale clients](en/peers.png)](en/peers.png)

</details>

<details>
<summary>Device card, web address and notes</summary>

[![Device card, web address and notes](en/device-card.png)](en/device-card.png)

</details>

<a name="routing"></a>

## Subnet routes, DNS and device access

The router can advertise local subnets and accept routes from other nodes. Grant access to remote subnets per device or to every device in selected Keenetic segments.

**Per-device access to subnets**

[![Per-device access to subnets](en/lan-access.png)](en/lan-access.png)

<details>
<summary>Choosing a device from the Keenetic list</summary>

[![Choosing a device from the Keenetic list](en/lan-picker.png)](en/lan-picker.png)

</details>

<details>
<summary>Adding a LAN device by IPv4 and MAC address</summary>

[![Adding a LAN device by IPv4 and MAC address](en/lan-manual-device.png)](en/lan-manual-device.png)

</details>

<details>
<summary>Shared access for devices in selected LAN segments</summary>

[![Shared access for devices in selected LAN segments](en/lan-segment-access.png)](en/lan-segment-access.png)

</details>

<details>
<summary>Subnet routes and DNS</summary>

[![Subnet routes and DNS](en/routes.png)](en/routes.png)

</details>

<a name="internet"></a>

## Exit nodes and the Keenetic connection

Choose an exit node and an outbound policy. The KeeneticOS connection screen shows whether the OpkgTun interface is registered.

**Exit nodes and outbound policies**

[![Exit nodes and outbound policies](en/exit.png)](en/exit.png)

<details>
<summary>Tailscale connection in KeeneticOS</summary>

[![Tailscale connection in KeeneticOS](en/native.png)](en/native.png)

</details>

<details>
<summary>OpkgTun registration settings</summary>

[![OpkgTun registration settings](en/native-setup.png)](en/native-setup.png)

</details>

<a name="client"></a>

## Client, updates and maintenance

Use these screens to configure the client, choose a control server, check client and panel versions, and see when an update has finished.

**Client settings and network sign-in**

[![Client settings and network sign-in](en/system-connection.png)](en/system-connection.png)

<details>
<summary>Client and panel updates</summary>

[![Client and panel updates](en/system-updates.png)](en/system-updates.png)

</details>

<details>
<summary>Panel update confirmation</summary>

[![Panel update confirmation](en/panel-update-result.png)](en/panel-update-result.png)

</details>

<details>
<summary>Panel management and removal</summary>

[![Panel management and removal](en/system-maintenance.png)](en/system-maintenance.png)

</details>

<a name="account"></a>

## Sign-in, panel port and appearance

Create a panel account on first launch. After signing in, you can change the password, test a new port and choose a theme.

**First launch and account setup**

[![First launch and account setup](en/first-sign-in.png)](en/first-sign-in.png)

<details>
<summary>Signing in to the panel</summary>

[![Signing in to the panel](en/sign-in.png)](en/sign-in.png)

</details>

<details>
<summary>Panel account and port</summary>

[![Panel account and port](en/system-access.png)](en/system-access.png)

</details>

<details>
<summary>Testing a new panel port</summary>

[![Testing a new panel port](en/port-trial.png)](en/port-trial.png)

</details>

<details>
<summary>Appearance settings and dark theme</summary>

[![Appearance settings and dark theme](en/appearance-dark.png)](en/appearance-dark.png)

</details>

<a name="diagnostics"></a>

## Diagnostics, logs and backups

Test connectivity to a node, read panel and client logs, and preview the settings a backup would restore.

**Network and device diagnostics**

[![Network and device diagnostics](en/diagnostics.png)](en/diagnostics.png)

<details>
<summary>Panel and client health checks</summary>

[![Panel and client health checks](en/health.png)](en/health.png)

</details>

<details>
<summary>Panel event log</summary>

[![Panel event log](en/logs.png)](en/logs.png)

</details>

<details>
<summary>Tailscale client log</summary>

[![Tailscale client log](en/logs-client.png)](en/logs-client.png)

</details>

<details>
<summary>Settings backups</summary>

[![Settings backups](en/backups.png)](en/backups.png)

</details>

<details>
<summary>Previewing changes before restoring a backup</summary>

[![Previewing changes before restoring a backup](en/restore-preview.png)](en/restore-preview.png)

</details>
