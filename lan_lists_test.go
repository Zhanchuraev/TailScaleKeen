package main

import (
	"context"
	"net/netip"
	"slices"
	"tailscalekeen/internal/peerfeed"
	"testing"
)

func TestListReadersScopeAndDrift(t *testing.T) {
	snap := peerLANSnapshot("phone", "8.8.8.8/32")
	a := M{"revision": accessRev(snap, nil), "readers": []string{"phone", "phone"}}
	ids, e := readAccessIDs(snap, a, nil)
	if e != nil || !slices.Equal(ids, []string{"phone"}) {
		t.Fatal(ids, e)
	}
	if _, e := readAccessIDs(snap, a, ids); e == nil {
		t.Fatal("stale revision accepted")
	}
	for _, bad := range []string{"self", "*", "unknown"} {
		a["readers"] = []string{bad}
		if _, e := readAccessIDs(snap, a, nil); e == nil {
			t.Fatal(bad)
		}
	}
	a["readers"] = []string{"phone"}
	gm(snap, "prefs")["ControlURL"] = "https://other.example"
	if _, e := readAccessIDs(snap, a, nil); e == nil {
		t.Fatal("different network")
	}
}

func TestListPublicationLearningDoesNotExposeHistory(t *testing.T) {
	s, snap, _ := publicFixture(t)
	gm(snap, "prefs")["AdvertiseRoutes"] = []string{"8.8.8.8/32", "9.9.9.9/32", "192.168.10.0/24"}
	cfg := M{"catalog": []any{sampleList("Test", "system", "video.example", "1.1.1.1/32"), sampleList("Draft", "", "other.example")}, "owned": []string{"8.8.8.8/32", "9.9.9.9/32", "1.1.1.1/32"}}
	scope := listScope(cfg, []string{"phone"})
	s.sharing.discovered.Learn(scope, peerfeed.Key("Test"), "live.video.example")
	s.sharing.discovered.Learn(scope, peerfeed.Key("Test"), "wrong.example")
	s.publicDNS.update(cfg, publicAnswers{"video.example": {"8.8.8.8"}, "live.video.example": {"9.9.9.9"}})
	lists := s.listCatalog(snap, cfg, scope)
	if len(lists) != 1 || !slices.Equal(lists[0].Domains, []string{"video.example"}) || !slices.Equal(lists[0].Routes, []string{"8.8.8.8/32", "9.9.9.9/32"}) {
		t.Fatal(lists)
	}
	cfg["changed"] = true
	if stale := s.publicDNS.forPublication(cfg); stale != nil {
		t.Fatal("stale resolver answers")
	}
	if _, changed := s.learnedCatalog(cfg, listScope(cfg, nil)); changed {
		t.Fatal("revoked readers retained discoveries")
	}
	if len(strList(cfg["catalog"].([]any)[0].(M)["entries"])) != 2 {
		t.Fatal("stored input changed")
	}
}

func TestLANListFilterIsNarrowAndFailsClosed(t *testing.T) {
	key := peerfeed.Key("Video")
	input := externalLANParams("manual", "home")
	input["public_lists"] = M{testHostA: M{"home": []string{key}}}
	input["public_dns"] = []string{testHostA}
	c, e := lanNormalize(input)
	if e != nil {
		t.Fatal(e)
	}
	owners := map[netip.Prefix]string{netip.MustParsePrefix("8.8.0.0/16"): "home", netip.MustParsePrefix("1.1.1.0/24"): "office"}
	out := M{"@home": []string{"9.9.9.9/32"}}
	c["peer_routes"] = out
	lookup := func(ctx context.Context, id string) ([]peerfeed.List, error) {
		return []peerfeed.List{{Name: "Video", Key: key, Routes: []string{"8.8.8.8/32", "1.1.1.1/32"}}}, nil
	}
	lanListRoutes(c, out, owners, nil, nil, lookup)
	if got := lanPeerDestinations(c, testHostA); !slices.Equal(got, []string{"8.8.8.8/32"}) {
		t.Fatal(got)
	}
	if !coveringListRoute("8.8.8.8/32", map[string]bool{"8.8.0.0/16": true}) || coveringListRoute("8.8.8.8/32", map[string]bool{"0.0.0.0/0": true}) {
		t.Fatal("coverage")
	}
	lanListRoutes(c, out, owners, nil, nil, func(context.Context, string) ([]peerfeed.List, error) { return nil, peerfeed.Err })
	if got := lanPeerDestinations(c, testHostA); len(got) != 0 {
		t.Fatal("silently accepted all", got)
	}
	owners[netip.MustParsePrefix("8.8.8.0/24")] = "office"
	lanListRoutes(c, out, owners, nil, nil, lookup)
	if len(lanPeerDestinations(c, testHostA)) > 0 {
		t.Fatal("competing primary")
	}
	for _, m := range []M{{"home": []string{}}, {"home": []string{"bad"}}, {"office": []string{key}}} {
		input["public_lists"] = M{testHostA: m}
		if _, e := lanNormalize(input); e == nil {
			t.Fatal(m)
		}
	}
	input["public_lists"] = M{}
	if _, e := lanNormalize(input); e == nil {
		t.Fatal("DNS with no selected list")
	}
}

func TestLANListDNSHasNoWildcardListener(t *testing.T) {
	c := &Service{state: t.TempDir()}
	if len(c.dnsTargets(t.Context())) != 0 {
		t.Fatal("default listener")
	}
	const arp = "192.168.0.10 0x1 0x2 00:11:22:33:44:55 * br0"
	if !arpMatches(arp, "192.168.0.10", "br0", "00:11:22:33:44:55") || arpMatches(arp, "192.168.0.10", "br1", "00:11:22:33:44:55") || arpMatches(arp, "192.168.0.10", "br0", "00:11:22:33:44:66") {
		t.Fatal("ARP check")
	}
}
