package main

import (
	"net/netip"
	"slices"
	"strings"
)

const lanInvalidExternal = "Проверьте источники внешних маршрутов для каждого устройства."

func lanExternalSources(c M, raw any) error {
	sources, ok := raw.(M)
	if !ok {
		return E(lanInvalidExternal)
	}
	if len(sources) == 0 {
		return nil
	}
	if gs(c, "mode") != "selected" || c["grants"] == nil || c["bridges"] == nil || c["device_modes"] == nil {
		return E(lanInvalidExternal)
	}
	rows := strList(c["devices"])
	out := M{}
	for row, v := range sources {
		ids, ok := netStrings(v)
		if !ok || len(ids) > 64 || !slices.Contains(rows, row) || lanDeviceMode(c, row) == "deny" {
			return E(lanInvalidExternal)
		}
		for _, id := range ids {
			if !lanPeerID.MatchString(id) {
				return E(lanInvalidExternal)
			}
		}
		out[row] = append([]string{}, netUnique(ids)...)
	}
	c["public_sources"] = out
	return nil
}

func lanExternalLabel(c M, row string, snap M) string {
	raw, ok := gm(c, "public_sources")[row]
	if !ok {
		return "Как в режиме доступа"
	}
	ids := strList(raw)
	if len(ids) == 0 {
		return "Не принимать"
	}
	return strings.Join(lanPeerLabels(M{"peer_realm": c["peer_realm"], "peer_grants": M{row: ids}}, row, snap), ", ")
}

// Public prefixes carry no service metadata on the wire. Match the primary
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
	if _, explicit := gm(c, "public_sources")[row]; !explicit {
		return raw
	}
	return slices.DeleteFunc(slices.Clone(raw), func(r string) bool { return !lanPrivateRoute(r) })
}

func lanPeerDestinations(c M, row string) []string {
	routes := lanOrdinaryDestinations(c, row)
	ids := strList(gm(c, "public_sources")[row])
	if len(ids) == 0 {
		return routes
	}
	combined := slices.Clone(routes)
	for _, id := range ids {
		if selection, ok := gm(gm(c, "public_lists"), row)[id]; ok {
			for _, k := range strList(selection) {
				for _, v := range strList(gm(c, "peer_routes")[listRouteKey(id, k)]) {
					if namedPublicRoute(v) {
						combined = append(combined, v)
					}
				}
			}
			continue
		}
		for _, r := range strList(gm(c, "peer_routes")["@"+id]) {
			if lanPublicRoute(r) {
				combined = append(combined, r)
			}
		}
	}
	return netPrefixSort(combined)
}

// Count the same distinct destinations as the LAN rule generator. A device
// can inherit public routes without explicit sources. This describes
// saved grants, not connectivity or the software installed on a peer.
func lanPublicGrants(c M) M {
	out := M{}
	if gs(c, "mode") != "selected" {
		return out
	}
	for _, src := range lanSources(c) {
		count := 0
		for _, route := range src.routes {
			if lanPublicRoute(route) || namedPublicRoute(route) {
				count++
			}
		}
		out[src.address+" "+src.mac] = count
	}
	return out
}
