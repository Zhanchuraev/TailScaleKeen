package main

import (
	"cmp"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// Bound the comparison pass independently of the size of the tailnet.
const (
	monitorRouteLimit     = 256
	monitorRoutePeerLimit = 1024
)

type monitorRouteKey struct {
	prefix      netip.Prefix
	source, via string
}

type monitorRoute struct {
	monitorRouteKey
	online, primary bool
	issues          uint8
}

const (
	routeLocalOverlap uint8 = 1 << iota
	routeOverlayOverlap
	routeDuplicate
	routeNested
)

type monitorRouteMap struct {
	rows                map[monitorRouteKey]*monitorRoute
	complete, truncated bool
}

type monitorRouteReader func(family, table string) (text string, ok, truncated bool)

func (s *Service) monitorRoutes(snap M) M {
	ctx, cancel := context.WithTimeout(context.Background(), 2800*time.Millisecond)
	defer cancel()
	return routerAt(s, "/").collectMonitorRoutes(snap, func(family, table string) (string, bool, bool) {
		cmd := exec.CommandContext(ctx, "ip", family, "route", "show", "table", table)
		cmd.WaitDelay = 200 * time.Millisecond
		var out monitorCommandBuffer
		cmd.Stdout = &out
		if err := cmd.Run(); err != nil || ctx.Err() != nil {
			return "", false, out.overflow
		}
		return out.text.String(), true, false
	})
}

func (m *monitorRouteMap) add(p netip.Prefix, source, via string, online, primary bool) {
	key := monitorRouteKey{p, source, via}
	if row := m.rows[key]; row != nil {
		row.primary = row.primary || primary
		row.online = row.online || online
		return
	}
	if len(m.rows) >= monitorRouteLimit {
		m.truncated = true
		return
	}
	m.rows[key] = &monitorRoute{monitorRouteKey: key, online: online, primary: primary}
}

// Only directly connected LANs and routes actually using a ZeroTier device
// belong here. In particular, never count a WAN, a TUN or a default as LAN.
func (m *monitorRouteMap) local(text string) {
	for line := range strings.Lines(text) {
		for _, rt := range keenRoutes(line) {
			dev := rt.device
			if rt.kind != "unicast" || rt.prefix.Bits() == 0 || !rt.prefix.Addr().IsGlobalUnicast() {
				continue
			}
			if !((lanBridgeRE.MatchString(dev) && rt.gateway == "") || (len(dev) <= 15 && lanZT.MatchString(dev))) {
				continue
			}
			m.add(rt.prefix, "local", dev, !slices.Contains(strings.Fields(line), "linkdown"), false)
		}
	}
}

// Limit conversions of generic JSON arrays too. A snapshot can outlive
// the request and its slices must not be changed by this diagnostic.
func monitorRouteList[T any](m *monitorRouteMap, v any, limit int) []T {
	switch a := v.(type) {
	case []T:
		if len(a) > limit {
			m.truncated = true
			return a[:limit]
		}
		return a
	case []any:
		if len(a) > limit {
			m.truncated = true
			a = a[:limit]
		}
		values := make([]T, 0, len(a))
		for _, raw := range a {
			if value, ok := raw.(T); ok {
				values = append(values, value)
			} else {
				m.complete = false
			}
		}
		return values
	case nil:
	default:
		m.complete = false
	}
	return nil
}

func (m *monitorRouteMap) snapshot(snap M) {
	prefs := gm(snap, "prefs")
	if prefs == nil || snap["peers"] == nil {
		m.complete = false
	}
	for _, raw := range monitorRouteList[string](m, prefs["AdvertiseRoutes"], monitorRouteLimit) {
		if p, ok := nativePrefix(raw); ok {
			m.add(p, "advertised", "", gb(snap, "online"), false)
		} else {
			m.complete = false
		}
	}
	for _, peer := range monitorRouteList[M](m, snap["peers"], monitorRoutePeerLimit) {
		if m.truncated && len(m.rows) == monitorRouteLimit {
			break
		}
		id := idOf(peer)
		if !lanPeerID.MatchString(id) {
			m.complete = false
			continue
		}
		own := monitorRouteList[string](m, peer["TailscaleIPs"], monitorRouteLimit)
		for _, field := range []string{"PrimaryRoutes", "AllowedIPs"} {
			for _, raw := range monitorRouteList[string](m, peer[field], monitorRouteLimit) {
				p, ok := nativePrefix(raw)
				if !ok {
					m.complete = false
					continue
				}
				// AllowedIPs also contains the node's own /32 and /128.
				// Preserve legitimate one-host routes to other addresses.
				if p.IsSingleIP() && slices.Contains(own, p.Addr().String()) {
					continue
				}
				m.add(p, "peer", id, gb(peer, "Online"), field == "PrimaryRoutes")
			}
		}
	}
}

// Shared advertisements can be intentional (HA). These flags only describe
// address relationships and do not claim a route is effective for any client.
func monitorRouteIssues(a, b monitorRouteKey) uint8 {
	if a.prefix.Bits() == 0 || b.prefix.Bits() == 0 || !a.prefix.Overlaps(b.prefix) {
		return 0
	}
	if a.source == b.source && a.via == b.via {
		return 0
	}
	if a.source == "local" || b.source == "local" {
		if a.source == "advertised" || b.source == "advertised" {
			return 0 // Advertising a connected network is normal.
		}
		if (a.source == "local" && lanZT.MatchString(a.via)) || (b.source == "local" && lanZT.MatchString(b.via)) {
			return routeOverlayOverlap
		}
		return routeLocalOverlap
	}
	if a.prefix == b.prefix {
		return routeDuplicate
	}
	return routeNested
}

func (m *monitorRouteMap) table(read monitorRouteReader, family, table string) (string, bool) {
	text, ok, truncated := read(family, table)
	m.truncated = m.truncated || truncated
	if !ok || truncated {
		m.complete = false
		return "", false
	}
	return text, true
}

// Table 52 confirms a prefix through the local TUN, not a particular peer.
// Only report absence after a successful read of the corresponding family.
func (m *monitorRouteMap) installed(read monitorRouteReader, tun string) map[netip.Prefix]bool {
	result := make(map[netip.Prefix]bool)
	for _, family := range []string{"-4", "-6"} {
		want := make(map[netip.Prefix]bool)
		for key := range m.rows {
			if key.source == "peer" && key.prefix.Addr().Is4() == (family == "-4") {
				want[key.prefix] = false
			}
		}
		if len(want) == 0 {
			continue
		}
		if !ifaceRE.MatchString(tun) {
			m.complete = false
			break
		}
		text, ok := m.table(read, family, "52")
		if !ok {
			continue
		}
		def := "0.0.0.0/0"
		if family == "-6" {
			def = "::/0"
		}
		for line := range strings.Lines(text) {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if strings.Contains(line, "default") {
				fields := strings.Fields(line)
				if fields[0] == "default" || (len(fields) > 1 && fields[1] == "default") {
					line = strings.Replace(line, "default", def, 1)
				}
			}
			parsed := keenRoutes(line)
			if len(parsed) != 1 || (parsed[0].kind == "unicast" && parsed[0].device == "") {
				// Unknown output or a fragmented multipath route cannot prove absence.
				m.complete = false
				ok = false
				break
			}
			rt := parsed[0]
			if _, needed := want[rt.prefix]; needed && rt.kind == "unicast" && rt.device == tun {
				want[rt.prefix] = true
			}
		}
		if !ok {
			continue
		}
		for p, present := range want {
			result[p] = present
		}
	}
	return result
}

func (r *keenRouter) collectMonitorRoutes(snap M, read monitorRouteReader) M {
	m := monitorRouteMap{rows: make(map[monitorRouteKey]*monitorRoute), complete: true}
	for _, family := range []string{"-4", "-6"} {
		if text, ok := m.table(read, family, "main"); ok {
			m.local(text)
		}
	}
	m.snapshot(snap)
	installed := m.installed(read, r.s.tun)
	rows := make([]*monitorRoute, 0, len(m.rows))
	for _, row := range m.rows {
		for _, other := range rows {
			issues := monitorRouteIssues(row.monitorRouteKey, other.monitorRouteKey)
			row.issues |= issues
			other.issues |= issues
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b *monitorRoute) int {
		return cmp.Or(a.prefix.Compare(b.prefix), strings.Compare(a.source, b.source), strings.Compare(a.via, b.via))
	})
	routes := make([]M, 0, len(rows))
	zt, overlap := false, false
	for _, row := range rows {
		if row.source == "local" && lanZT.MatchString(row.via) {
			zt = true
			overlap = overlap || row.issues&routeOverlayOverlap != 0
		}
		issues := []string{}
		for bit, issue := range []string{"local-overlap", "overlay-overlap", "duplicate", "nested"} {
			if row.issues&(1<<bit) != 0 {
				issues = append(issues, issue)
			}
		}
		record := M{"prefix": row.prefix.String(), "source": row.source, "via": row.via, "online": row.online, "primary": row.primary, "issues": issues}
		if row.source == "peer" {
			record["installed"] = nil
			if present, known := installed[row.prefix]; known {
				record["installed"] = present
			}
		}
		routes = append(routes, record)
	}
	return M{"routes": routes, "integrations": r.monitorIntegrations(zt, overlap), "complete": m.complete && !m.truncated, "truncated": m.truncated}
}

// File markers identify installations only. Never read or execute a hook,
// expose its contents, or infer a packet-filter conflict from its name.
func (r *keenRouter) monitorIntegrations(zt, overlap bool) []M {
	evidence := map[string][]string{}
	for _, marker := range []struct{ id, kind, path string }{
		{"xkeen", "binary", "/opt/sbin/xkeen"},
		{"xkeenwebui", "binary", "/opt/sbin/xkeen-ui"},
		{"xkeenwebui", "service", "/opt/etc/init.d/S99xkeen-ui"},
		{"xkeenwebui", "service", "/opt/etc/init.d/S99xkeen-ui-umarcheh001"},
		{"xkeenwebui", "service", "/opt/etc/init.d/xkeen-ui"},
		{"hydraroute", "service", "/opt/etc/init.d/S99hrneo"},
		{"hydraroute", "hook", "/opt/etc/ndm/netfilter.d/015-hrneo.sh"},
		{"hydraroute", "hook", "/opt/etc/ndm/ifstatechanged.d/015-hrneo.sh"},
		{"neofit", "service", "/opt/etc/init.d/S69neofit"},
	} {
		if f, err := os.Stat(r.path(marker.path)); err == nil && f.Mode().IsRegular() && !slices.Contains(evidence[marker.id], marker.kind) {
			evidence[marker.id] = append(evidence[marker.id], marker.kind)
		}
	}
	if zt {
		evidence["zerotier"] = []string{"interface", "route"}
	} else if dir, err := os.Open(r.path("/sys/class/net")); err == nil {
		// An unaddressed interface is evidence of presence only.
		names, _ := dir.Readdirnames(128)
		_ = dir.Close()
		if slices.ContainsFunc(names, func(name string) bool { return len(name) <= 15 && lanZT.MatchString(name) }) {
			evidence["zerotier"] = []string{"interface"}
		}
	}
	out := []M{}
	for _, id := range []string{"xkeen", "xkeenwebui", "zerotier", "hydraroute", "neofit"} {
		state := "unknown"
		signs := evidence[id]
		if len(signs) == 0 {
			signs = []string{}
		} else if id == "zerotier" && overlap {
			state = "overlap"
		} else {
			state = "detected"
		}
		out = append(out, M{"id": id, "state": state, "evidence": signs})
	}
	return out
}
