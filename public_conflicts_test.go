package main

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPublicRoutesWithoutExitNode(t *testing.T) {
	n := testNet(t)
	n.tun = "opkgtun0"
	const base = `default via 203.0.113.1 dev eth4
198.51.100.0/24 via 203.0.113.1 dev eth4
local 203.0.113.30 dev eth4 table local proto kernel scope host
203.0.113.32/27 dev ppp0 proto kernel scope link
203.0.113.64/26 dev opkgtun0 table 52
192.168.10.0/24 dev br0 scope link
`
	routes := base
	addrs := "1: br0 inet 192.168.10.1/24 scope global\n2: eth4 inet 203.0.113.29/32 scope global"
	n.exec = func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		switch strings.Join(args, " ") {
		case "ip -4 route show table all":
			return &RunResult{Stdout: routes}, nil
		case "ip -4 -o addr show":
			return &RunResult{Stdout: addrs}, nil
		default:
			t.Fatal("unexpected operation", args)
		}
		return nil, nil
	}
	snap := M{"exit_advertised": false, "prefs": M{"AdvertiseRoutes": []string{"192.168.10.0/24"}}, "peers": []M{
		{"PrimaryRoutes": []string{"203.0.113.128/27"}, "AllowedIPs": []string{"0.0.0.0/0", "::/0", "100.64.0.3/32", "203.0.113.192/26"}},
	}}
	prefix := netip.MustParsePrefix("198.51.100.0/24")
	if err := n.checkPublicDestinations(snap, []netip.Prefix{prefix, netip.MustParsePrefix("203.0.113.16/32")}); err != nil {
		t.Fatal(err)
	}
	exclusions := n.exitNetworks(exitFamilies[0], base)
	if !slices.Contains(exclusions, "192.168.10.0/24") || slices.Contains(exclusions, prefix.String()) {
		t.Fatal("LAN exclusion or public gateway route", exclusions)
	}
	for _, bad := range []string{"203.0.113.29/32", "203.0.113.30/32", "203.0.113.33/32", "203.0.113.65/32", "203.0.113.129/32", "203.0.113.193/32", "203.0.113.0/24", "100.64.1.1/32", "10.55.1.0/24", "0.0.0.0/0", "2001:db8::/32"} {
		if err := n.checkPublicDestinations(snap, []netip.Prefix{prefix, netip.MustParsePrefix(bad)}); err == nil || err.Error() != publicRouteConflict {
			t.Fatalf("missed conflict %s: %v", bad, err)
		}
	}
	routes = ""
	if err := n.checkPublicDestinations(snap, []netip.Prefix{prefix}); err == nil {
		t.Fatal("unknown routing state")
	}
	routes = base
	addrs = ""
	if err := n.checkPublicDestinations(snap, []netip.Prefix{prefix}); err == nil {
		t.Fatal("unknown interface state")
	}
}
