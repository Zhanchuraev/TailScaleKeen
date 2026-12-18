package main

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"tailscalekeen/internal/peerfeed"
)

const lanInvalidPeers = "Проверьте выбор источников подсетей"
const lanChangedRealm = "Сменился сервер Tailscale. Выберите источники заново"

var lanPeerID = regexp.MustCompile("^[A-Za-z0-9_-]{1,128}$")

// Only operator edits invalidate an open editor. A phone roaming between
// networks can change the resolved routes while the user reviews a rule.
func lanRevision(c M) string {
	settings := maps.Clone(c)
	delete(settings, "peer_routes")
	return policyRevision(settings)
}

// Only peer IDs are editable. Resolved routes are derived from the local
// Tailscale client and never accepted from a browser or from CLI input.
func lanPeerGrants(raw any, devices []string) (M, error) {
	rows, ok := raw.(M)
	if !ok || len(rows) > len(devices) {
		return nil, E(lanInvalidPeers)
	}
	out := M{}
	for row, value := range rows {
		ids, ok := netStrings(value)
		if !ok || !slices.Contains(devices, row) || len(ids) > 64 {
			return nil, E(lanInvalidPeers)
		}
		for _, id := range ids {
			if !lanPeerID.MatchString(id) {
				return nil, E(lanInvalidPeers)
			}
		}
		if len(ids) > 0 {
			out[row] = netUnique(ids)
		}
	}
	return out, nil
}

func lanWithAdvertised(local []netip.Prefix, prefs M) []netip.Prefix {
	for _, route := range strList(prefs["AdvertiseRoutes"]) {
		if p, e := netPrefix(route); e == nil && p.Addr().Is4() && p.Bits() > 0 {
			local = append(local, p.Masked())
		}
	}
	return local
}

func lanPeerRealm(snap M) string {
	return policyRevision(M{"control": gs(gm(snap, "prefs"), "ControlURL"), "self": idOf(gm(snap, "self"))})
}

func lanBindPeers(c, snap, prior M, local []netip.Prefix, tun string) error {
	if lanHasAll(c) && idOf(gm(snap, "self")) == "" {
		return E("Не удалось определить текущую сеть Tailscale", 409)
	}
	realm := lanPeerRealm(snap)
	if lanDynamic(prior) && gs(prior, "peer_realm") != realm {
		return E(lanChangedRealm, 409)
	}
	known := map[string]bool{}
	for _, p := range nativeMaps(snap["peers"]) {
		known[idOf(p)] = true
	}
	for row, raw := range gm(c, "peer_grants") {
		for _, id := range strList(raw) {
			if !known[id] && !slices.Contains(strList(gm(prior, "peer_grants")[row]), id) {
				return E("Источник подсетей отсутствует в этой сети Tailscale", 409)
			}
		}
	}
	for row, raw := range gm(c, "public_sources") {
		self := idOf(gm(snap, "self"))
		for _, id := range strList(raw) {
			if self == "" || gs(gm(snap, "prefs"), "ControlURL") == "" || id == self || (!known[id] && !slices.Contains(strList(gm(prior, "public_sources")[row]), id)) {
				return E(lanInvalidExternal, 409)
			}
		}
	}
	c["peer_realm"] = realm
	c["peer_routes"] = lanResolvePeers(c, snap, local, tun)
	return nil
}

var lanReserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

// PrimaryRoutes identifies the actual owner. AllowedIPs may contain fallback
// peers, exit routes and the node's own address, none of which is a grant.
func lanResolvePeers(c, snap M, local []netip.Prefix, tun ...string) M {
	out := M{}
	for _, raw := range gm(c, "peer_grants") {
		for _, id := range strList(raw) {
			out[id] = []string{}
		}
	}
	ids := netSorted(out)
	sources := map[string]bool{}
	for _, raw := range gm(c, "public_sources") {
		for _, id := range strList(raw) {
			sources[id] = true
			out["@"+id] = []string{}
		}
	}
	all := lanHasAll(c)
	if all {
		out["*"] = []string{}
	}
	if gs(snap, "backend_state") != "Running" || !gb(snap, "online") || lanPeerRealm(snap) != gs(c, "peer_realm") || (all && idOf(gm(snap, "self")) == "") {
		return out
	}
	manual := strList(c["subnets"])
	excluded := append(slices.Clone(local), lanReserved...)
	owners := map[netip.Prefix]string{}
	for _, peer := range nativeMaps(snap["peers"]) {
		if !gb(peer, "Online") || gb(peer, "Expired") || idOf(peer) == idOf(gm(snap, "self")) {
			continue
		}
		id := idOf(peer)
		if !lanPeerID.MatchString(id) {
			continue
		}
		for _, raw := range strList(peer["PrimaryRoutes"]) {
			p, e := netPrefix(raw)
			if e != nil || !p.Addr().Is4() || p.Bits() <= 1 || p != p.Masked() {
				continue
			}
			if prev, ok := owners[p]; ok && prev != id {
				owners[p] = ""
			} else {
				owners[p] = id
			}
		}
	}
	// Never broaden a fixed grant or claim another source's more-specific route.
	// Recompute in a deterministic order so unchanged policies need no writes.
	available := 64 - len(manual)
	// An automatic subscription must not displace explicit subscriptions
	// at the route limit. Never accept "*" as an editable node ID.
	for _, id := range netSorted(sources) {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	unfiltered := map[string]bool{}
	for row, raw := range gm(c, "peer_grants") {
		if _, chosen := gm(c, "public_sources")[row]; !chosen {
			for _, id := range strList(raw) {
				unfiltered[id] = true
			}
		}
	}
	if all {
		for row, mode := range gm(c, "device_modes") {
			if _, chosen := gm(c, "public_sources")[row]; mode == "all" && !chosen {
				unfiltered["*"] = true
			}
		}
		more := map[string]bool{}
		for _, owner := range owners {
			if owner != "" && out[owner] == nil && !sources[owner] {
				more[owner] = true
			}
		}
		ids = append(ids, netSorted(more)...)
	}
	var allRoutes []string
	for _, id := range ids {
		routes := []string{}
		for p, owner := range owners {
			if owner != id || (!all && out[id] == nil && !publicPrefix(p)) || slices.ContainsFunc(excluded, p.Overlaps) {
				continue
			}
			if !unfiltered["*"] && !unfiltered[id] && !lanPrivateRoute(p.String()) && !(sources[id] && publicPrefix(p)) {
				continue
			}
			blocked := false
			for _, s := range manual {
				q, _ := netPrefix(s)
				if q != p && q.Overlaps(p) {
					blocked = true
					break
				}
			}
			for q, other := range owners {
				if other != owner && (q.Bits() > p.Bits() || (sources[id] && publicPrefix(p))) && p.Overlaps(q) {
					blocked = true
					break
				}
			}
			if !blocked {
				routes = append(routes, p.String())
			}
		}
		chosen := []string{}
		for _, route := range netPrefixSort(routes) {
			if !slices.Contains(manual, route) {
				if available <= 0 {
					continue
				}
				available--
			}
			chosen = append(chosen, route)
		}
		if sources[id] {
			out["@"+id] = slices.DeleteFunc(slices.Clone(chosen), func(r string) bool { return !lanPublicRoute(r) })
		}
		if _, explicit := out[id]; explicit {
			out[id] = chosen
		}
		if all {
			allRoutes = append(allRoutes, chosen...)
		}
	}
	if all {
		out["*"] = netPrefixSort(allRoutes)
	}
	if len(tun) == 1 {
		lanListRoutes(c, out, owners, excluded, manual, func(ctx context.Context, id string) ([]peerfeed.List, error) {
			return remoteLists(ctx, tun[0], snap, id)
		})
	}
	return out
}

func lanBaseDestinations(c M, row string) []string {
	if lanDeviceMode(c, row) == "all" {
		return strList(gm(c, "peer_routes")["*"])
	}
	var routes []string
	for _, id := range strList(gm(c, "peer_grants")[row]) {
		routes = append(routes, strList(gm(c, "peer_routes")[id])...)
	}
	return netPrefixSort(routes)
}

func lanManagedSubnets(c M) []string {
	nets := slices.Clone(strList(c["subnets"]))
	for row := range gm(c, "peer_grants") {
		nets = append(nets, lanOrdinaryDestinations(c, row)...)
	}
	return netPrefixSort(nets)
}

func lanActiveSubnets(c M) []string {
	nets := lanManagedSubnets(c)
	if len(gm(c, "public_sources")) == 0 {
		return netPrefixSort(append(nets, strList(gm(c, "peer_routes")["*"])...))
	}
	for _, row := range strList(c["devices"]) {
		nets = append(nets, lanPeerDestinations(c, row)...)
	}
	return netPrefixSort(nets)
}

func lanPeerLabels(c M, row string, snap M) []string {
	names := []string{}
	for _, id := range strList(gm(c, "peer_grants")[row]) {
		label := "#" + id
		for _, peer := range nativeMaps(snap["peers"]) {
			if idOf(peer) == id && gs(peer, "HostName") != "" && gs(c, "peer_realm") == lanPeerRealm(snap) {
				label = lanLabel(gs(peer, "HostName")) + " (" + label + ")"
				break
			}
		}
		names = append(names, label)
	}
	return names
}

// Refresh only the derived part. A sleeping LAN client need not answer ARP
// for a remote route withdrawal to take effect. The saved MAC remains enforced.
func (n *networkRuntime) refreshLANPeers(old M, blockTimed bool) (M, error) {
	snap, err := n.ts.snapshot(true)
	var local []netip.Prefix
	if err == nil {
		var addresses []lanAddress
		addresses, err = n.addresses()
		for _, row := range addresses {
			local = append(local, row.addr.Masked())
		}
		local = lanWithAdvertised(local, gm(snap, "prefs"))
		if gs(snap, "backend_state") == "Running" && gb(snap, "online") && lanPeerRealm(snap) != gs(old, "peer_realm") {
			err = E(lanChangedRealm, 409)
		}
	}
	if err != nil {
		snap = nil
	}
	routes := lanResolvePeers(old, snap, local, n.tun)
	if netEqual(routes, old["peer_routes"]) {
		return old, err
	}
	c := maps.Clone(old)
	c["peer_routes"] = routes
	// Reuse the exact journal and rollback path used by the editor. Changes
	// to route ownership must never toggle accept-routes or replace hooks.
	render := c
	if blockTimed {
		render = lanWithoutTimedPermits(c)
	}
	if e := n.syncLAN(render, old, true); e != nil {
		return nil, e
	}
	journal := n.path("lan-access-pending.json")
	if e := writeJSON(journal, M{"prior": old, "wanted": c, "accepted": true, "new_accept": true, "had_hook": true}); e != nil {
		return nil, e
	}
	if e := n.syncLAN(render, old, false); e != nil {
		return nil, errors.Join(e, n.pendingLAN())
	}
	if e := writeJSON(n.path("lan-access.json"), c); e != nil {
		return nil, errors.Join(e, n.pendingLAN())
	}
	if e := netUnlink(journal); e != nil {
		return nil, e
	}
	return c, err
}
