package main

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func sampleList(name, policy string, values ...string) M {
	return M{"kind": "list", "name": name, "entries": values, "policy": policy, "enabled": policy != ""}
}

func TestNamedListsInactiveAndLegacyPlan(t *testing.T) {
	s, snap, _ := publicFixture(t)
	rows := []any{sampleList("Video", "", "64.15.112.0/20", "video.example.org", "2001:4860:4805::/48")}
	for i := range 8 {
		inputs := []string{}
		for j := range 150 {
			inputs = append(inputs, fmt.Sprintf("s%d-%d.example.org", i, j))
		}
		rows = append(rows, sampleList(fmt.Sprintf("list%d", i), "", inputs...))
	}
	v, err := s.publicView(snap)
	if err != nil {
		t.Fatal(err)
	}
	p := M{"catalog": rows, "entries": []string{}, "enabled": false, "revision": v["revision"]}
	r, preview := M{}, M{}
	if e := s.planPublic(p, snap, r, preview); e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(strList(r["route_desired"]), []string{"192.168.10.0/24"}) || !netEqual(preview["catalog"], rows) || len(gm(gm(r, "route_after"), "policies")) > 0 {
		t.Fatal("saving disabled lists changed other settings")
	}
	if x, e := catalogProjection([]any{sampleList("Saved", "", "2001:4860::1/128")}); e != nil || len(x) != 0 {
		t.Fatal(x, e)
	}
	for _, item := range []string{"0.0.0.0/0", "100.64.0.0/14", "192.168.0.0/14", "10.0.0.0/16", "127.0.0.1/32", "2001:db8::/32", "fd00::/8", "::/0", "172.16.0.0/12", "1.1.1.1/16", "user@example.org", "*.example.org", "https://example.org", "example.org\naccept"} {
		if validListEntry(item) {
			t.Error("allowed", item)
		}
	}
	for _, row := range []M{sampleList("Test", "policy:unknown;", "example.org"), sampleList("Test", "system", "2001:4860::/48"), sampleList("Test", "policy:Policy0", "home.lan")} {
		if _, e := catalogProjection([]any{row}); e == nil {
			t.Fatal(row)
		}
	}
}

func TestNamedListPoliciesAndResolution(t *testing.T) {
	rows := []any{sampleList("Media", "policy:Policy0", "64.15.112.0/20", "example.org", "2001:4860:4805::/48", "absent.example.org"), sampleList("Other", "policy:Policy1", "1.1.1.1/32"), sampleList("Off", "", "unused.example.org")}
	var count atomic.Int32
	lookup := func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		count.Add(1)
		if network != "ip4" || name == "unused.example.org." {
			t.Error(network, name)
		}
		if name == "absent.example.org." {
			return nil, fmt.Errorf("no A record")
		}
		return []netip.Addr{netip.MustParseAddr("64.15.114.1"), netip.MustParseAddr("8.8.8.8")}, nil
	}
	r, e := resolveLists(t.Context(), rows, lookup, false)
	if e != nil || len(r.routes) != 3 || count.Load() != 2 || !slices.Equal(r.missing, []string{"absent.example.org"}) ||
		!slices.Equal(strList(r.byPolicy["policy:Policy0"]), []string{"64.15.112.0/20", "8.8.8.8/32"}) || !slices.Equal(strList(r.byPolicy["policy:Policy1"]), []string{"1.1.1.1/32"}) {
		t.Fatal(r, e)
	}
	for _, clash := range []string{"8.8.8.8/32", "64.15.114.0/24", "example.org"} {
		if _, err := resolveLists(t.Context(), append(rows, sampleList("Clash", "system", clash)), lookup, false); err == nil || err.Error() != listOverlap {
			t.Fatal("overlap", clash, err)
		}
	}
	if _, err := resolveLists(t.Context(), rows, func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}, false); err == nil {
		t.Fatal("private DNS answer")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := resolveLists(ctx, rows, lookup, true); err == nil {
		t.Fatal("cancelled lookup must not withdraw routes")
	}
	var ips []string
	for i := range publicationLimit + 1 {
		ips = append(ips, fmt.Sprintf("8.8.%d.%d/32", i/256, i%256))
	}
	if _, err := resolveLists(t.Context(), []any{sampleList("Limit", "system", ips...)}, lookup, false); err == nil || err.Error() != listRoutes {
		t.Fatal("unexpected route limit", err)
	}
}

func TestNamedListFirewallOwnership(t *testing.T) {
	opt := M{"mark": "ffffaaa", "available": true, "table4": 4096}
	rules := "1150: from all fwmark 0xffffaaa lookup 4096\n1151: from all fwmark 0xffffaaa blackhole"
	if mark, e := listMark(opt, rules); mark != "0xffffaaa" || e != nil {
		t.Fatal(mark, e)
	}
	for _, bad := range []string{"", strings.Replace(rules, "4096", "4097", 1), strings.Replace(rules, "blackhole", "lookup main", 1)} {
		if _, e := listMark(opt, bad); e == nil {
			t.Fatal(bad)
		}
	}
	const tun = "opkgtun0"
	const base = "-P PREROUTING ACCEPT\n-A PREROUTING -j SOME_OTHER_CHAIN\n"
	body := []string{"-A TSK_PUB4 -d 8.8.8.8/32 -m comment --comment tsk-public-v1 -j MARK --set-xmark 0xffffaaa/0xffffffff"}
	script, _, e := listRestore(tun, base, body, false)
	if e != nil || strings.Contains(script, "SOME_OTHER_CHAIN") || !strings.Contains(script, "-I PREROUTING 1 -s 100.64.0.0/10 -i opkgtun0") || !strings.HasSuffix(script, "COMMIT\n") {
		t.Fatal(script, e)
	}
	applied := base + "-N " + listChain + "\n-A PREROUTING " + listJump(tun) + "\n" + body[0] + "\n"
	if next, _, e := listRestore(tun, applied, body, true); e != nil || next != "" {
		t.Fatal(next, e)
	}
	if _, _, e := listRestore(tun, applied, nil, false); e == nil {
		t.Fatal("unowned chain")
	}
	if _, _, e := listRestore(tun, applied+"-A FORWARD -j "+listChain, nil, true); e == nil {
		t.Fatal("foreign reference")
	}
	if del, _, e := listRestore(tun, applied, nil, true); e != nil || !strings.Contains(del, "-X "+listChain) || strings.Contains(del, "-F PREROUTING") {
		t.Fatal(del, e)
	}
}
