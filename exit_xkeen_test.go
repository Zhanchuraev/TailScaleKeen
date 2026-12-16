package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const xkeenTCPFixture = `-N xkeen
-A xkeen -d 203.0.113.8/32 -p tcp -m tcp --dport 443 -m comment --comment sample -j RETURN
-A xkeen -d 203.0.113.9/32 -p tcp -m tcp --dport 12210:12219 -m comment --comment sample -j RETURN
-A xkeen -p tcp -m dscp --dscp 0x3d -m comment --comment xkeen_rule -j RETURN
-A xkeen -m dscp --dscp 0x3e -m comment --comment xkeen_rule -j RETURN
-A xkeen -m set --match-set geo_exclude dst -m set ! --match-set geo_override dst -m comment --comment xkeen_rule -j RETURN
-A xkeen -m set --match-set user_exclude dst -m comment --comment xkeen_rule -j RETURN
-A xkeen -m set --match-set ext_exclude dst -m comment --comment xkeen_rule -j RETURN
-A xkeen -m conntrack --ctstate DNAT -m comment --comment xkeen_rule -j RETURN
-A xkeen -d 203.0.113.10/32 -m comment --comment xkeen_rule -j RETURN
-A xkeen -d 192.168.0.0/16 -m comment --comment xkeen_rule -j RETURN
-A xkeen -p tcp -m comment --comment xkeen_rule -j REDIRECT --to-ports 12000`

const xkeenUDPFixture = `-N xkeen
-A xkeen -d 203.0.113.8/32 -p tcp -m tcp --dport 443 -m comment --comment sample -j RETURN
-A xkeen -d 203.0.113.9/32 -p udp -m udp --dport 12216 -m comment --comment sample -j RETURN
-A xkeen -m set --match-set user_exclude dst -m comment --comment xkeen_rule -j RETURN
-A xkeen -m conntrack --ctstate INVALID -m comment --comment xkeen_rule -j RETURN
-A xkeen -p udp -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment xkeen_rule -j CONNMARK --restore-mark --nfmask 0xffffffff --ctmask 0xffffffff
-A xkeen -p udp -m socket --transparent -m comment --comment xkeen_rule -j MARK --set-xmark 0x111/0xffffffff
-A xkeen -m conntrack --ctdir REPLY -m mark ! --mark 0x111 -m comment --comment xkeen_rule -j RETURN
-A xkeen -p udp -m mark ! --mark 0x0 -m comment --comment xkeen_rule -j CONNMARK --save-mark --nfmask 0xffffffff --ctmask 0xffffffff
-A xkeen -p udp -m comment --comment xkeen_rule -j TPROXY --on-port 12001 --on-ip 127.0.0.1 --tproxy-mark 0x111/0xffffffff`

func testXkeen(t *testing.T, tcp, udp, route string, tcpOn, udpOn bool) *xkeenRules {
	t.Helper()
	n := testNet(t)
	n.exec = func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		var out string
		switch strings.Join(args, " ") {
		case "iptables -w -t nat -S xkeen":
			out = tcp
		case "iptables -w -t mangle -S xkeen":
			out = udp
		case "ip -4 route show table main default":
			out = route
		default:
			t.Fatal("unexpected operation", args)
		}
		return &RunResult{Stdout: out}, nil
	}
	return n.xkeenRules(func(proto string, port uint16) bool {
		return proto == "tcp" && tcpOn && port == 12000 || proto == "udp" && udpOn && port == 12001
	})
}

func TestXkeenReadiness(t *testing.T) {
	const route = "default via 203.0.113.1 dev eth4 metric 1000\n"
	for _, bad := range []string{"", "default dev opkgtun0", "default dev br0", "default dev ppp0 linkdown", route + "default dev eth1", "default nexthop dev eth0"} {
		if xkeenDefault(bad) != "" {
			t.Fatal(bad)
		}
	}
	for _, bad := range []string{"", "-N xkeen", xkeenTCPFixture + "\n-A xkeen -j ACCEPT", strings.ReplaceAll(xkeenTCPFixture, "REDIRECT", "TPROXY"), strings.ReplaceAll(xkeenTCPFixture, "xkeen", "xkeen_force")} {
		if testXkeen(t, bad, xkeenUDPFixture, route, true, true) != nil {
			t.Fatal("accepted unsupported TCP chain")
		}
	}
	for _, bad := range []string{"", strings.ReplaceAll(xkeenUDPFixture, "127.0.0.1", "203.0.113.2"), strings.ReplaceAll(xkeenUDPFixture, "0x111", "0x5a000000")} {
		if testXkeen(t, xkeenTCPFixture, bad, route, true, true) != nil {
			t.Fatal("accepted unsupported UDP chain")
		}
	}
	if testXkeen(t, xkeenTCPFixture, xkeenUDPFixture, route, true, false) != nil || testXkeen(t, xkeenTCPFixture, xkeenUDPFixture, route, false, true) != nil {
		t.Fatal("accepted inactive listener")
	}
	for _, tc := range []struct {
		proto, local, state string
		want                bool
	}{
		{"tcp", "00000000:2EE0", "0A", true},
		{"tcp", "00000000000000000000000000000000:2EE0", "0A", true},
		{"tcp", "00000000:2EE0", "01", false},
		{"udp", "0100007F:2EE0", "07", true},
		{"udp", "00000000:2EE1", "07", false},
	} {
		line := fmt.Sprintf("  0: %s 00000000:0000 %s\n", tc.local, tc.state)
		if xkeenPortOpen(strings.NewReader(line), tc.proto, 12000) != tc.want {
			t.Fatal(tc)
		}
	}
}

func TestXkeenHybridRules(t *testing.T) {
	const route = "default via 203.0.113.1 dev eth4 metric 1000\n"
	x := testXkeen(t, xkeenTCPFixture, xkeenUDPFixture, route, true, true)
	if x == nil || x.WAN != "eth4" || len(x.Bypass) != 8 {
		t.Fatalf("bad hybrid policy %#v", x)
	}
	f := exitSpec{Family: "4", Tool: "iptables", Source: "100.64.0.0/10", NAT: true, Excluded: []string{"192.168.0.0/16"}}
	f.bindXkeen(x)
	if f.Table != 254 || !f.Enabled || !slices.Equal(f.Devices, []string{x.WAN}) {
		t.Fatal(f)
	}
	var rules []string
	for _, r := range exitInstallRules(f, "opkgtun0") {
		if r.chain == "xkeen" || slices.Contains(r.args, "xkeen_force") {
			t.Fatal(r)
		}
		if r.chain == exitFilter && netArg(r.args, "-j") == "ACCEPT" {
			if netArg(r.args, "-o") != "eth4" || netArg(r.args, "--mark") != exitMark ||
				netArg(r.args, "-p") == "" || netArg(r.args, "-d") == "" && netArg(r.args, "--match-set") == "" {
				t.Fatal("unconditional direct egress", r)
			}
		}
		rules = append(rules, r.table+" "+r.chain+" "+strings.Join(r.args, " "))
	}
	got := strings.Join(rules, "\n")
	for _, s := range []string{
		"mangle TSP_EXIT_MARK -p udp -j xkeen", "nat TSP_EXIT_TCP -p tcp -j xkeen",
		"nat TSP_EXIT_NAT -o eth4 -j MASQUERADE", "filter TSP_EXIT_FWD -j REJECT",
		"filter FORWARD -i opkgtun0 -s 100.64.0.0/10 -j TSP_EXIT_FWD",
		"-p tcp -d 203.0.113.9/32 -m tcp --dport 12210:12219 -j ACCEPT",
		"-p udp -d 203.0.113.9/32 -m udp --dport 12216 -j ACCEPT",
		"--match-set geo_exclude dst -m set ! --match-set geo_override dst -j ACCEPT",
	} {
		if !strings.Contains(got, s) {
			t.Fatal(s)
		}
	}
	if strings.Index(got, "-p udp -j xkeen") > strings.Index(got, "--set-xmark") {
		t.Fatal("overrode TPROXY routing")
	}
	changed := testXkeen(t, strings.ReplaceAll(xkeenTCPFixture, "--match-set ext_exclude dst", "--match-set ext_exclude src"), xkeenUDPFixture, route, true, true)
	if changed == nil || len(changed.Bypass) != 7 || policyRevision(M{"rules": changed}) == policyRevision(M{"rules": x}) {
		t.Fatal("stale exceptions")
	}
	f.bindXkeen(changed)
	for _, r := range exitInstallRules(f, "opkgtun0") {
		if slices.Contains(r.args, "ext_exclude") {
			t.Fatal("retained revoked exception", r)
		}
	}
	f.bindXkeen(nil)
	if f.Enabled || len(f.Devices) != 0 || f.Table != 0 || f.XKeen != nil {
		t.Fatal("retained stale WAN after proxy loss")
	}
	for _, unavailable := range []exitSpec{{Family: "6", NAT: true}, {Family: "4"}} {
		unavailable.bindXkeen(x)
		if unavailable.Enabled || unavailable.Table != 0 || len(unavailable.Devices) != 0 || unavailable.XKeen != nil {
			t.Fatal("unsupported family or missing NAT was not blocked")
		}
	}
}

func TestXkeenUnreadyBlocksWithoutWAN(t *testing.T) {
	n := testNet(t)
	n.exec = func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) { return &RunResult{}, nil }
	specs, err := n.exitSpecs(M{"id": exitXkeenRules, "available": true})
	if err != nil || len(specs) != 2 {
		t.Fatal(specs, err)
	}
	for _, f := range specs {
		if f.Enabled || f.Table != 0 || len(f.Devices) > 0 || f.XKeen != nil {
			t.Fatal(f)
		}
		block := false
		for _, r := range exitInstallRules(f, "opkgtun0") {
			target := netArg(r.args, "-j")
			if target == "xkeen" || target == "MASQUERADE" || r.chain == exitFilter && target == "ACCEPT" {
				t.Fatal("direct fallback", r)
			}
			if r.chain == exitFilter && target == "REJECT" {
				block = true
			}
		}
		if !block {
			t.Fatal("missing guard")
		}
	}
}

func TestXkeenPublicRoutesWithoutExitNode(t *testing.T) {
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
		if err := n.checkPublicDestinations(snap, []netip.Prefix{prefix, netip.MustParsePrefix(bad)}); err == nil || err.Error() != xkeenRouteConflict {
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

func TestXkeenLegacyPolicyUnaffected(t *testing.T) {
	n := testNet(t)
	n.exec = func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		switch strings.Join(args, " ") {
		case "iptables -w -t nat -S xkeen_force":
			return &RunResult{Stdout: "-A xkeen_force -j REDIRECT"}, nil
		case "iptables -w -t mangle -S xkeen_force":
			return &RunResult{Stdout: "-A xkeen_force -j TPROXY"}, nil
		case "ip6tables -w -t nat -S xkeen_force":
			return &RunResult{Code: 1}, nil
		default:
			t.Fatal("legacy policy called unrelated operation", args)
		}
		return nil, nil
	}
	choice, err := n.resolveExit("xkeen", true)
	if err != nil || gs(choice, "id") != "xkeen" || gs(choice, "kind") != "proxy" || !gb(choice, "available") || gb(choice, "ipv6") {
		t.Fatal("legacy choice changed", choice, err)
	}
	f := exitSpec{Family: "4", Tool: "iptables", Source: "100.64.0.0/10", NAT: true, Enabled: true, Proxy: true}
	if strings.Contains(string(jsonBytes(f)), "XKeen") {
		t.Fatal("unexpected legacy fingerprint change")
	}
	var forced []string
	for _, r := range exitInstallRules(f, "opkgtun0") {
		target := netArg(r.args, "-j")
		if target == "xkeen" || target == "MASQUERADE" || target == exitXkeenTCP || r.chain == exitFilter && target == "ACCEPT" {
			t.Fatal("normal rules or direct WAN on forced path", r)
		}
		if target == "xkeen_force" || target == "DSCP" {
			forced = append(forced, r.table+" "+r.chain+" "+strings.Join(r.args, " "))
		}
	}
	if !slices.Equal(forced, []string{
		"mangle TSP_EXIT_MARK -j DSCP --set-dscp 61",
		"mangle TSP_EXIT_MARK -p udp -j xkeen_force",
		"nat TSP_EXIT_NAT -p tcp -j xkeen_force",
	}) {
		t.Fatal(forced)
	}
}
