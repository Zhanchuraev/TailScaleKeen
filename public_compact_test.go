package main

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestCompactExactIPv4Set(t *testing.T) {
	for mask := 0; mask < 256; mask++ {
		var raw []string
		for bit := 0; bit < 8; bit++ {
			if mask&(1<<bit) != 0 {
				raw = append(raw, fmt.Sprintf("8.8.8.%d/32", bit))
			}
		}
		got, err := compactPublic(raw)
		if err != nil {
			t.Fatal(err)
		}
		for bit := 0; bit < 256; bit++ {
			count := 0
			for _, p := range got {
				if p.Contains(netip.AddrFrom4([4]byte{8, 8, 8, byte(bit)})) {
					count++
				}
			}
			if count != ((mask >> bit) & 1) {
				t.Fatalf("mask=%08b bit=%d got=%v", mask, bit, got)
			}
		}
	}
	raw := []string{"8.8.8.0/25", "8.8.8.128/26", "8.8.8.192/26", "8.8.8.253/32", "8.8.8.253/32", "8.8.9.0/24"}
	got, err := compactPublic(raw)
	if err != nil || len(got) != 2 || got[0].String() != "8.8.8.0/24" || got[1].String() != "8.8.9.0/24" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "8.8.8.0/23", "100.64.1.1/32", "192.168.1.0/24", "8.8.8.5/30", "bad"} {
		if _, e := compactPublic([]string{bad}); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestCompactQuotaAndEndpointProtection(t *testing.T) {
	lookup := func(_ context.Context, network, name string) ([]netip.Addr, error) {
		if network != "ip4" || name != "video.test." {
			t.Fatal(network, name)
		}
		out := []netip.Addr{}
		for i := 0; i < 128; i++ {
			out = append(out, netip.AddrFrom4([4]byte{8, 8, 8, byte(i)}))
		}
		return out, nil
	}
	cfg := M{"limit": 1, "compact": true}
	got, partial, e := resolveSelected(nil, []string{"video.test"}, cfg, nil, lookup, false)
	if e != nil || partial || len(got) != 1 || got[0].String() != "8.8.8.0/25" {
		t.Fatal(got, partial, e)
	}
	guard := []netip.Prefix{netip.MustParsePrefix("8.8.8.66/32")}
	cfg["exclusions"] = []string{"8.8.8.15/32"}
	if _, _, e = resolveSelected(nil, []string{"video.test"}, cfg, guard, lookup, false); e == nil || e.Error() != serviceLimit {
		t.Fatal(e)
	}
	cfg["limit"] = 32
	got, partial, e = resolveSelected(nil, []string{"video.test"}, cfg, guard, lookup, false)
	if e != nil || !partial {
		t.Fatal(got, e)
	}
	for i := 0; i < 256; i++ {
		present := slices.ContainsFunc(got, func(p netip.Prefix) bool { return p.Contains(netip.AddrFrom4([4]byte{8, 8, 8, byte(i)})) })
		if present != (i < 128 && i != 15 && i != 66) {
			t.Fatal(i, got)
		}
	}
	raw := []string{"8.8.8.0/30", "1.1.1.1/32", "9.9.9.9/32"}
	old := []string{"8.8.8.0/31", "1.1.1.0/31"}
	kept, bad, e := compactTargets(raw, old, 2, true)
	if e != nil || !bad || len(kept) != 1 || kept[0].String() != old[0] {
		t.Fatal(kept, bad, e)
	}
}

func TestCompactSettingsAndStaleBrowser(t *testing.T) {
	s, snap, cfg := publicFixture(t)
	view, p := serviceFixture()
	p["enabled"] = false
	p["services"] = []string{}
	p["compact"] = true
	p["exclusions"] = []string{}
	p["entries"] = []string{"one.test"}
	cfg["owned"] = []string{"8.8.8.8/32", "8.8.8.9/32"}
	gm(snap, "prefs")["AdvertiseRoutes"] = []string{"8.8.8.8/32", "8.8.8.9/32", "192.168.10.0/24"}
	snap["exit_advertised"] = false
	writeTestJSON(t, s.publicPath(snap), cfg)
	view, e := s.publicView(snap)
	if e != nil || view["candidate_count"] != 1 || view["available_slots"] != 63 || gb(view, "compact") {
		t.Fatal(view, e)
	}
	record, preview := M{}, M{}
	p["revision"] = view["revision"]
	if e := s.planPublic(p, snap, record, preview); e != nil {
		t.Fatal(e)
	}
	changes := nativeMaps(preview["changes"])
	after := gm(record, "route_after")
	if len(changes) != 11 || gs(changes[10], "name") != "Объединять соседние адреса" || !gb(changes[10], "after") || !gb(after, "compact") {
		t.Fatal(preview)
	}
	writeTestJSON(t, s.publicPath(snap), after)
	if _, e = s.publicConfig(snap); e != nil {
		t.Fatal(e)
	}
	delete(p, "compact")
	if _, e = compactParams(p, after); e == nil {
		t.Fatal("old client dropped compact")
	}
	p["compact"] = "true"
	if _, e = compactParams(p, view); e == nil {
		t.Fatal("string flag")
	}
	p["compact"] = true
	delete(p, "xkeen_auto")
	p["unexpected"] = true
	if _, e = compactParams(p, view); e == nil {
		t.Fatal("unknown parameter")
	}
	after["compact"] = "on"
	writeTestJSON(t, s.publicPath(snap), after)
	if _, e = s.publicConfig(snap); e == nil {
		t.Fatal("invalid flag read from disk")
	}
}

func TestCompactXkeenEndToEndWithoutDefault(t *testing.T) {
	var rows []string
	for i := 0; i < 64; i++ {
		rows = append(rows, fmt.Sprintf("8.8.8.%d/32", i))
	}
	source := M{"available": true, "ready": true, "entries": rows}
	cfg := M{"xkeen": true, "xkeen_auto": true, "compact": true, "xkeen_saved": []string{"1.1.1.1/32"}}
	inputs, _, bad := refreshPublication(cfg, source)
	if bad || !slices.Equal(inputs, rows) {
		t.Fatal(inputs)
	}
	if _, e := xkeenCandidates(source, 32); e == nil {
		t.Fatal("expanded legacy import")
	}
	cfg["xkeen_saved"] = rows
	source["entries"] = append(slices.Clone(rows[1:]), "8.8.8.100/32", "8.8.8.101/32")
	kept, settings, partialImport := refreshPublication(cfg, source)
	if !partialImport || !slices.Equal(kept, rows[1:]) || !slices.Equal(strList(settings["xkeen_saved"]), kept) {
		t.Fatal("oversized import failed to retain only reviewed entries", kept)
	}
	cfg["enabled"] = true
	cfg["entries"] = []string{"manual.test"}
	kept, _, partialImport = refreshPublication(cfg, source)
	if !partialImport || len(kept) != 64 || kept[0] != "manual.test" || !slices.Equal(kept[1:], rows[1:]) {
		t.Fatal(kept)
	}
	cfg["enabled"] = false
	ps, partial, err := resolveSelected(nil, inputs, cfg, nil, nil, false)
	if err != nil || partial || len(ps) != 1 || ps[0].String() != "8.8.8.0/26" {
		t.Fatal(ps, partial, err)
	}
	s, snap, _ := publicFixture(t)
	snap["exit_advertised"] = false
	gm(snap, "prefs")["AdvertiseRoutes"] = publicLive(snap)
	record := M{}
	if err = s.publicChange(snap, nil, ps, false, false, record, nil); err != nil {
		t.Fatal(err)
	}
	routes := strList(record["route_desired"])
	if !slices.Equal(routes, []string{"192.168.10.0/24", "8.8.8.0/26"}) {
		t.Fatal(routes)
	}
	args, _, err := setArgs(M{"routes": publicList(routes)}, snap)
	if err != nil || len(args) != 1 || strings.Contains(args[0], "/0") || strings.Contains(args[0], "exit-node") || !strings.Contains(args[0], "8.8.8.0/26") {
		t.Fatal(args, err)
	}
	receiver := peerLANSnapshot("sites", routes...)
	n := testNet(t)
	policy, err := n.lanWanted(xkeenLANParams("manual", "sites"), receiver, lanOff())
	if err != nil || !slices.Equal(lanPeerDestinations(policy, testHostA), []string{"8.8.8.0/26"}) {
		t.Fatal(policy, err)
	}
	rules := lanDesiredRules(policy, "67")
	if len(rules) != 1 || !rules["from 192.0.2.2 to 8.8.8.0/26 iif br0 lookup 52 suppress_prefixlength 0"] {
		t.Fatal(rules)
	}
	peersOf(receiver)[0]["Online"] = false
	if len(strList(lanResolvePeers(policy, receiver, nil)["@sites"])) != 0 {
		t.Fatal("offline source left a route")
	}
}

func TestPublicGrantCountMatchesLANPolicy(t *testing.T) {
	if len(lanPublicGrants(lanOff())) != 0 {
		t.Fatal("disabled policy")
	}
	row := testHostA
	c := M{"mode": "selected", "devices": []string{row}, "device_modes": M{row: "all"},
		"grants": M{row: []string{"8.8.8.8/32", "10.0.0.0/8"}},
		"peer_routes": M{"*": []string{"8.8.8.8/32", "1.1.1.0/31", "192.168.10.0/24", "0.0.0.0/0", "::/0"},
			"@sites": []string{"1.1.1.0/31", "8.8.8.8/32"}}}
	if n := lanPublicGrants(c)[row]; n != 2 {
		t.Fatal("automatic", n)
	}
	c["xkeen_sources"] = M{row: "sites"}
	if n := lanPublicGrants(c)[row]; n != 2 {
		t.Fatal("selected", n)
	}
	c["xkeen_sources"] = M{row: ""}
	if n := lanPublicGrants(c)[row]; n != 1 {
		t.Fatal("manual only", n)
	}
}

func TestStopRetainsFormPreferenceOnly(t *testing.T) {
	for _, manual := range []bool{false, true} {
		before := M{"xkeen": true, "xkeen_auto": true, "enabled": manual, "xkeen_saved": []string{"one.test"}}
		after := M{"entries": []string{"custom.test"}}
		pausedXkeen(after, before)
		want := "all"
		if manual {
			want = "combined"
		}
		if gs(after, "paused_source") != want || !gb(after, "paused_auto") || gb(after, "enabled") || gb(after, "xkeen") || gb(after, "xkeen_auto") || after["xkeen_saved"] != nil {
			t.Fatal(after)
		}
		if got, _, _ := refreshPublication(after, before); len(got) != 0 {
			t.Fatal(got)
		}
		view := M{"entries": after["entries"]}
		pausedXkeen(view, after)
		if !netEqual(view, after) {
			t.Fatal(view)
		}
		for _, next := range []M{{"enabled": true}, {"xkeen": true}, {"services": []string{"youtube"}}, {"exclusions": []string{"1.1.1.1/32"}}} {
			pausedXkeen(next, after)
			if next["paused_source"] != nil {
				t.Fatal(next)
			}
		}
	}
}
