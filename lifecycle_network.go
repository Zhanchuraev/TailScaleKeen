package main

import (
	"net/netip"
	"strings"
	"time"
)

// Only guard paths that were working before the swap. Offline installs,
// userspace clients and custom firewalls must remain repairable.
type clientNetworkGuard struct {
	routes   map[string][]netip.Prefix
	firewall bool
}

func updateDestinations(snap M) map[netip.Prefix]bool {
	prefs := gm(snap, "prefs")
	want := map[netip.Prefix]bool{}
	for _, peer := range peersOf(snap) {
		addresses := append([]string(nil), strList(peer["TailscaleIPs"])...)
		if gb(prefs, "RouteAll") {
			addresses = append(addresses, strList(peer["PrimaryRoutes"])...)
		}
		for _, a := range addresses {
			if p, ok := nativePrefix(a); ok && p.Bits() > 1 {
				want[p] = true
			}
		}
	}
	if gs(prefs, "ExitNodeID") != "" || gs(prefs, "ExitNodeIP") != "" {
		want[netip.MustParsePrefix("0.0.0.0/0")] = true
		want[netip.MustParsePrefix("::/0")] = true
	}
	return want
}

// Table 52 may use an aggregate instead of per-peer routes. An exit
// default alone must not count as a replacement for a peer route.
func updatePaths(table, tun, family string, want map[netip.Prefix]bool) []netip.Prefix {
	dflt := "0.0.0.0/0"
	if family == "-6" {
		dflt = "::/0"
	}
	rows := keenRoutes(strings.ReplaceAll(table, "default ", dflt+" "))
	installed := map[netip.Prefix]bool{}
	for _, row := range rows {
		if row.kind == "unicast" && row.device == tun {
			installed[row.prefix] = true
		}
	}
	var found []netip.Prefix
	for p := range want {
		if p.Addr().Is4() != (family == "-4") {
			continue
		}
		for bits := p.Bits(); bits > 1 || bits == 0; bits-- {
			if installed[netip.PrefixFrom(p.Addr(), bits).Masked()] {
				found = append(found, p)
				break
			}
		}
	}
	return found
}

func captureClientNetwork(s *Service, snap M) clientNetworkGuard {
	var g clientNetworkGuard
	if gs(snap, "backend_state") != "Running" || !gb(snap, "online") || !tunRE.MatchString(s.tun) {
		return g
	}
	g.routes = map[string][]netip.Prefix{}
	want := updateDestinations(snap)
	r := routerAt(s, "/")
	for _, family := range []string{"-4", "-6"} {
		table, err := r.routeTable("ip", family, "route", "show", "table", "52")
		if err == nil {
			if paths := updatePaths(table.Stdout, s.tun, family, want); len(paths) > 0 {
				g.routes[family] = paths
			}
		}
	}
	missing, checked := inspectNetfilter(snap, s.tun)
	g.firewall = checked && len(missing) == 0
	return g
}

func (g clientNetworkGuard) check(r *keenRouter, snap M) error {
	want := updateDestinations(snap)
	for family, paths := range g.routes {
		required := map[netip.Prefix]bool{}
		for _, p := range paths {
			if want[p] {
				required[p] = true
			}
		}
		if len(required) == 0 {
			continue
		}
		table, err := r.routeTable("ip", family, "route", "show", "table", "52")
		if err != nil {
			return err
		}
		if len(updatePaths(table.Stdout, r.s.tun, family, required)) != len(required) {
			return E("После обновления не восстановились маршруты Tailscale")
		}
	}
	if g.firewall {
		if missing, checked := inspectNetfilter(snap, r.s.tun); checked && len(missing) > 0 {
			return E("После обновления не восстановились правила Tailscale")
		}
	}
	return nil
}

func (g clientNetworkGuard) verify(s *Service, snap M) error {
	if len(g.routes) == 0 && !g.firewall {
		return nil
	}
	r := routerAt(s, "/")
	// Running may precede the kernel route updates. Re-read the peer list
	// before failing: withdrawn subnet advertisements no longer need a route.
	for i := 0; i < 3; i++ {
		if g.check(r, snap) == nil {
			return nil
		}
		time.Sleep(time.Second)
	}
	latest, err := s.ts.snapshot(true)
	if err != nil {
		return err
	}
	if gs(latest, "backend_state") != "Running" || !gb(latest, "online") {
		return E("После обновления не восстановились маршруты Tailscale")
	}
	return g.check(r, latest)
}
