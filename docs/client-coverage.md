# What you can configure in TailscaleKeen

[Installation and setup](../README.md) · [Русский](client-coverage.ru.md)

To share an application on the router with people in your Tailscale network, open **Network rules → Ports and services**. You can leave the WAN port forwarding settings in KeeneticOS untouched.

| Goal | Where to configure it | Example address for a client |
| --- | --- | --- |
| Reach an app by router name and port | **Router** · Tailscale Serve | `http://router:18080/` |
| Reach several apps on one port | **Router** · different paths | `http://router:18080/photos/`, `http://router:18080/music/` |
| Give each app its own name and virtual IP | **Services** · Tailscale Services | `http://photos.<tailnet>.ts.net/`, `http://music.<tailnet>.ts.net/` |
| Allow access over the public internet without Tailscale | Configure [Tailscale Funnel](https://tailscale.com/docs/features/tailscale-funnel) separately | The panel does not enable public access |

Replace `router` and `<tailnet>` with names from your network. Use the address shown in the rule and test it from a **second** device connected to the same tailnet. The network policy must allow the recipient to connect. If an app trusts all requests from the router, check its own authentication settings before sharing it.

Run `tailscalekeen serve-status` over SSH for a read-only JSON view of the same rules and client capabilities.

## Share your first port with Serve

Suppose a web app on the router already responds at `http://127.0.0.1:8080`. The address `127.0.0.1` here refers to the router itself.

1. Open **Router → Add rule**.
2. Select `HTTP` as the **Protocol**, enter `18080` for **Listening port** and `/` for **Path**.
3. Enter `http://127.0.0.1:8080` under **Local target**. The shorthand `8080` works for this example.
4. Select **Review**. Check both port numbers, then select **Apply**.
5. Open `http://router:18080/` from an authorized device. The short name requires working MagicDNS. If it does not resolve, try the router's full tailnet DNS name.

This sets the [Serve `--http` flag](https://tailscale.com/docs/reference/tailscale-cli/serve). Tailscale listens on the first port. The app already listens on the local port. For a second app, use another listening port or path. When using paths, test images, redirects and sign-in. Apps that redirect to the site root often work better on distinct names or ports.

| Protocol | How traffic reaches the application |
| --- | --- |
| HTTP | The browser uses HTTP inside the tailnet. Tailscale proxies requests to the local web app. |
| HTTPS | Tailscale accepts HTTPS and forwards requests to a local web app such as `http://127.0.0.1:8080`. |
| TCP | Forwards the stream directly to a target such as `tcp://127.0.0.1:9000`. The app handles TLS if needed. |
| TLS → TCP | Tailscale terminates TLS and forwards a plain TCP stream to the application. |

For HTTPS and TLS termination, check MagicDNS and [certificate provisioning](https://tailscale.com/docs/how-to/set-up-https-certificates). Use the fully qualified DNS name. It may appear in public certificate transparency logs. The network policy still controls access to the application.

The panel accepts a port number or a target on `127.0.0.1`, `localhost` or `[::1]` with an explicit port. For an app running on another LAN device, configure a dedicated local proxy on the router first. Leave the path out for TCP. This editor does not forward UDP.

## Two names, two applications and nginx

[Tailscale Services](https://tailscale.com/docs/features/tailscale-services) gives each Service its own virtual IP. Two Services can therefore use the same listening port. Check that the controller supports Services and that the router runs Tailscale 1.86 or later with the `--service` flag.

**Before tagging the router**, check how it will retain access to your networks. Official Tailscale requires a [tagged Service host](https://tailscale.com/docs/features/tags). Tagging replaces the user identity and changes which permissions apply. Tagged nodes cannot use [Taildrop](https://tailscale.com/docs/features/taildrop). If you need file transfers to this router, consider Serve on the device name.

1. In the Tailscale admin console open **Services → Advertise → Define a Service**. Create `photos` and `music`, specifying `tcp:80` for each one. Grant the intended users access to these Services.
2. In TailscaleKeen open **Network rules → Ports and services → Services → Add rule**. Create, review and apply each of the following rules separately.

   | Service name | Protocol | Listening port | Path | Local target |
   | --- | --- | --- | --- | --- |
   | `svc:photos` | HTTP | 80 | `/` | `http://127.0.0.1:8081` |
   | `svc:music` | HTTP | 80 | `/` | `http://127.0.0.1:8082` |

3. In the admin console open **Services**, select each Service and choose **Service hosts → Approve** for the router unless automatic approval is already configured. Check all ports in the Service definition. Saving the router rule alone does not confirm approval.
4. Open both full names from a second device. Linux clients before Tailscale 1.94 may need route acceptance enabled to discover Services. Clients on 1.94 and later can use Services independently of that setting.

**If nginx already serves both names on one port**, both rules can point to the same address, such as `http://127.0.0.1:8080`. Set each site's `server_name` in nginx to the corresponding full Tailscale DNS name. [nginx selects a site using the Host header](https://nginx.org/en/docs/http/request_processing.html). Reject unexpected names in the default virtual server. The panel leaves nginx configuration and external domain registration to you. If the applications already listen on separate ports, the example in the table works without nginx.

**For Headscale**, check the [features of your installed version](https://headscale.net/stable/about/features/). The presence of a client command alone does not establish support for Service virtual IPs or certificate issuance by the controller. Start with a router HTTP rule if supported by your client. For custom names you can also use [Headscale DNS records](https://headscale.net/stable/ref/dns/) pointing to the router's Tailscale address and forward TCP to local nginx. Configure DNS, virtual hosts and certificates separately for that setup.

## Editing and troubleshooting

- **If you configured rules over SSH**, refresh the list first. You can change the local target of a supported rule or remove that individual rule. To change the listening port or path, add and verify the replacement before removing the old one. If the configuration changes during review, refresh the list and review the changes again.
- **If the port is in use**, check the protocol and path. All paths on one hostname and port share one protocol. Paths such as `/photos` and `/photos/` conflict. Use distinct paths or ports for different applications.
- **Before removing the last rule of a named Service**, select **Pause** (`drain`). This router stops accepting new connections on all ports of that Service. Wait for active connections to finish. To use the saved rules again, select **Advertise** (`advertise`).
- **Read-only entries** protect configurations the editor cannot fully represent, including Funnel, temporary foreground rules or shared files. Manage them with the original tool. To check over SSH, use `tailscale serve status --json`. Review the output before sharing it.
- **If the site won't load**, check the local app, rule address and protocol, host approval and recipient permissions. Check whether **Subnets and DNS** blocks incoming connections. A successful ping to the router alone does not verify HTTP access.

## Find a subnet source

[Network health](../README.md#network-health) lets you search devices and prefixes, compare overlaps and check table 52. Both IPv4 and IPv6 host and subnet routes are shown. Default routes are excluded from overlap detection. A prefix on the tunnel interface cannot identify which redundant peer carries traffic.

## Check connectivity

Open **Management → Diagnostics → Test a device**. Choose a device, select **Full device check** and click **Test device**. You can also repeat each test individually.

- **Path** shows how this particular probe reached the device. It can go directly, through a DERP server or through a peer relay.
- **TSMP** checks packet delivery inside the tunnel. If TSMP succeeds but **ICMP** times out, the device may block regular ping. **PeerAPI** checks the built-in Tailscale service on that device.
- **MagicDNS** compares A (IPv4) and AAAA (IPv6) records from Tailscale's internal resolver with the selected device's addresses. Test a separate Service name from the receiving device.
- **Show DNS settings** displays DNS acceptance, the network domain, resolvers, search domains, split DNS rules and certificate domains where available. Details depend on the client.

## Other client features

| Task | Where to find it |
| --- | --- |
| Connect the router to Tailscale or Headscale | **Client and panel → Connect to a network**. Select a server and use browser sign-in or an auth key. One network is active at a time. |
| View status, devices, addresses and traffic | **System monitor** and **Devices**. The router stores notes and links locally. |
| Advertise or accept subnets, configure SNAT, filtering and DNS acceptance | **Subnets and DNS**. The controller approves announced routes. **Device access** controls which LAN devices behind the router can reach remote subnets. |
| Share selected public destinations and set a source per LAN device | **XKeen** under **Network rules**. Manage manual destinations, service groups, exclusions, limits and egress. Click a device to edit its source under **Device access**. [Setup](../README.md#choosing-xkeen-services). |
| Choose an exit node or offer this router as one | In **Internet access**, click **Suggest an exit node** when nodes are online. Recommendations depend on the network and client. Confirm your selection before switching. |
| Configure SSH, the web client, device name and netfilter | **Client and panel → Advanced settings**. Tailscale SSH also uses its own access rules. |
| Send or receive a file | **Files**. Both devices must support Taildrop and belong to the same account. |
| Test connectivity or save a report | **Diagnostics** offers connectivity tests and **Download report**. Review the report before sharing. |
| Maintain the router installation | **Keenetic connection** for OpkgTun, **Logs**, **Backups** and **Client and panel** for updates. The [main guide](../README.md) also covers the optional AmneziaWG client. |

[Getting started with Tailscale](https://tailscale.com/docs/install/start) also covers network creation, identity providers, network names and contact preferences. The network administrator manages these tasks, membership, tags, access rules, global DNS and approvals. Other platforms, MDM deployments and the Kubernetes Operator have their own installation procedures. See the [CLI reference](https://tailscale.com/docs/reference/tailscale-cli) for other version-specific client functions.
