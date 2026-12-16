package main

import (
	"net/netip"
	"slices"
)

const lanInvalidXkeen = "Проверьте источник маршрутов XKeen для каждого устройства."

func lanXkeenSources(c M, raw any) error {
	sources, ok := raw.(M)
	if !ok {
		return E(lanInvalidXkeen)
	}
	if len(sources) == 0 {
		return nil
	}
	if gs(c, "mode") != "selected" || c["grants"] == nil || c["bridges"] == nil || c["device_modes"] == nil {
		return E(lanInvalidXkeen)
	}
	rows := strList(c["devices"])
	out := M{}
	for row, v := range sources {
		id, ok := v.(string)
		if !ok || (id != "" && !lanPeerID.MatchString(id)) || !slices.Contains(rows, row) || lanDeviceMode(c, row) == "deny" {
			return E(lanInvalidXkeen)
		}
		out[row] = id
	}
	c["xkeen_sources"] = out
	return nil
}

func lanXkeenLabel(c M, row string, snap M) string {
	id, ok := gm(c, "xkeen_sources")[row].(string)
	if !ok {
		return "Как в режиме доступа"
	}
	if id == "" {
		return "Не принимать"
	}
	return lanPeerLabels(M{"peer_realm": c["peer_realm"], "peer_grants": M{row: []string{id}}}, row, snap)[0]
}

// Public prefixes carry no Xray metadata on the wire. Match the primary
// owner and narrow public addresses. Never infer ownership from AllowedIPs.
func lanPublicRoute(raw string) bool {
	p, e := netip.ParsePrefix(raw)
	return e == nil && publicPrefix(p)
}
func lanPrivateRoute(raw string) bool {
	p, e := netip.ParsePrefix(raw)
	if e != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p != p.Masked() {
		return false
	}
	switch p.Addr().As4()[0] {
	case 10:
		return p.Bits() >= 8
	case 172:
		return p.Bits() >= 12
	case 192:
		return p.Bits() >= 16
	}
	return false
}

func lanOrdinaryDestinations(c M, row string) []string {
	raw := lanBaseDestinations(c, row)
	if _, explicit := gm(c, "xkeen_sources")[row]; !explicit {
		return raw
	}
	return slices.DeleteFunc(slices.Clone(raw), func(r string) bool { return !lanPrivateRoute(r) })
}

func lanPeerDestinations(c M, row string) []string {
	routes := lanOrdinaryDestinations(c, row)
	id := gs(gm(c, "xkeen_sources"), row)
	if id == "" {
		return routes
	}
	combined := slices.Clone(routes)
	for _, r := range strList(gm(c, "peer_routes")["@"+id]) {
		if lanPublicRoute(r) {
			combined = append(combined, r)
		}
	}
	return netPrefixSort(combined)
}

// Count the same distinct destinations as the LAN rule generator. A device
// can inherit public routes without an explicit XKeen source. This describes
// saved grants, not connectivity or the software installed on a peer.
func lanPublicGrants(c M) M {
	out := M{}
	if gs(c, "mode") != "selected" {
		return out
	}
	for _, src := range lanSources(c) {
		count := 0
		for _, route := range src.routes {
			if lanPublicRoute(route) {
				count++
			}
		}
		out[src.address+" "+src.mac] = count
	}
	return out
}
