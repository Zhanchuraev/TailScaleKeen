package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLANPeerConflictsAndRevisions(t *testing.T) {
	n := testNet(t)
	snap := peerLANSnapshot("source", "10.80.0.0/16", "10.1.0.0/24", "100.64.0.10/32", "224.0.0.1/32")
	snap["peers"] = append(peersOf(snap), peersOf(peerLANSnapshot("other", "10.80.1.0/24"))...)
	p := peerLANParams("source")
	c, err := n.lanWanted(p, snap, lanOff())
	if err != nil || !slices.Equal(lanActiveSubnets(c), []string{"10.1.0.0/24"}) {
		t.Fatal(c, err)
	}
	moved, err := n.lanWanted(p, peerLANSnapshot("source", "10.2.0.0/24"), c)
	if err != nil || lanRevision(c) != lanRevision(moved) || netEqual(c, moved) {
		t.Fatal("roaming should not invalidate an editor", err)
	}
	gm(snap, "prefs")["ControlURL"] = "https://different.example"
	if _, err = n.lanWanted(p, snap, c); err == nil {
		t.Fatal("silently followed a reused node ID on a different control server")
	}
	if len(strList(lanResolvePeers(c, snap, nil)["source"])) > 0 {
		t.Fatal("active routes on wrong control server")
	}
	oldEditor := nativeLANFixture()
	if _, err = n.lanWanted(oldEditor, snap, c); err == nil {
		t.Fatal("old editor removed an automatic grant")
	}
}

// Reuse the disposable Linux network from tests/lan-netns.sh. Exercise real
// packet rules and the journal without touching a router or a control server.
func TestLANPeerPacketNamespace(t *testing.T) {
	if os.Getenv("TSK_PACKET_NAMESPACE") != "1" {
		t.Skip("requires disposable packet namespace")
	}
	const state = "/run/tailscalekeen-test"
	if _, err := os.Stat(state + "/.packet-namespace"); err != nil {
		t.Fatal(err)
	}
	n := networkRuntime{Service: NewService(state), exec: run, hookRoot: state}
	fakeReadClient(t, n.Service)
	dir := filepath.Dir(n.ts.bin)
	set := func(routes ...string) {
		snap := peerLANSnapshot("phone", routes...)
		writeTestJSON(t, filepath.Join(dir, "prefs"), gm(snap, "prefs"))
		writeTestJSON(t, filepath.Join(dir, "status"), M{"BackendState": "Running", "Self": snap["self"], "Peer": M{"phone": peersOf(snap)[0]}})
	}
	const host = "198.51.100.38/32"
	if mode := os.Getenv("TSK_PACKET_MODE"); mode != "" {
		limited := mode == "limited"
		if limited {
			mode = "all"
		}
		if mode != "all" && mode != "deny" {
			t.Fatal("unexpected device mode")
		}
		set(host)
		settings := deviceLANParams(mode)
		settings["limits"] = M{}
		if limited {
			settings["limits"] = M{testHostA: M{"protocol": "tcp", "ports": "18080"}}
		}
		if _, err := n.changeLAN(settings); err != nil {
			t.Fatal(err)
		}
		if err := n.reconcileLAN(true); err != nil {
			t.Fatal(err)
		}
		if lanDeviceMode(n.lanCurrent(), testHostA) != mode {
			t.Fatal("mode was not preserved")
		}
		return
	}
	set()
	if _, err := n.changeLAN(peerLANParams("phone")); err != nil {
		t.Fatal(err)
	}
	check := func(count int) {
		t.Helper()
		if err := n.reconcileLAN(true); err != nil {
			t.Fatal(err)
		}
		c := n.lanCurrent()
		if len(lanActiveSubnets(c)) != count {
			t.Fatal(c)
		}
		changes, err := n.ruleChanges(c, c)
		if err != nil {
			t.Fatal(err)
		}
		for _, ch := range changes {
			if len(ch.add)+len(ch.del) != 0 || (ch.priority != "66" && len(ch.live) != count) {
				t.Fatal(ch)
			}
		}
		if _, err := os.Stat(n.path("lan-access-pending.json")); !os.IsNotExist(err) {
			t.Fatal("unfinished LAN transaction")
		}
	}
	check(0)
	set(host)
	check(1)
	set()
	check(0)
	set(host)
	check(1)
	check(1)
}

func peerLANParams(id string) M {
	return M{
		"mode": "selected", "bridges": []string{"br0"}, "devices": []string{testHostA},
		"subnets": []string{}, "grants": M{testHostA: []string{}},
		"peer_grants": M{testHostA: []string{id}},
	}
}

func peerLANSnapshot(id string, prefixes ...string) M {
	return M{
		"backend_state": "Running", "online": true,
		"prefs": M{"RouteAll": true, "ControlURL": "https://control.example", "AdvertiseRoutes": []string{"10.9.0.0/24"}},
		"self":  M{"ID": "self", "Online": true},
		"peers": []M{{
			"ID": id, "HostName": "phone", "Online": true, "TailscaleIPs": []string{"100.64.0.8"},
			"PrimaryRoutes": prefixes, "AllowedIPs": append([]string{"100.64.0.8/32"}, prefixes...),
		}},
	}
}

func TestLANPeerOnlyUsesPrimarySubnets(t *testing.T) {
	n := testNet(t)
	const subnet = "192.168.50.0/24"
	snap := peerLANSnapshot("peer1", subnet, "10.7.8.9/32", "0.0.0.0/0", "::/0", "fd00:1::/64",
		"192.0.2.0/26", "198.51.100.0/24", "10.9.0.0/24")
	peer := peersOf(snap)[0]
	peer["AllowedIPs"] = append(strList(peer["AllowedIPs"]), "10.8.0.0/24")
	before, err := n.lanWanted(peerLANParams("peer1"), snap, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	if len(strList(before["subnets"])) != 0 || len(strList(gm(before, "grants")[testHostA])) != 0 {
		t.Fatalf("automatic routes leaked into manual settings: %v", before)
	}
	want := []string{"10.7.8.9/32", subnet}
	if got := strList(gm(before, "peer_routes")["peer1"]); !slices.Equal(netPrefixSort(got), want) {
		t.Fatalf("only primary non-local IPv4 subnets should be active: %v", got)
	}
	writeTestJSON(t, n.path("lan-access.json"), before)
	saved := n.lanCurrent()
	if !slices.Equal(strList(gm(saved, "peer_grants")[testHostA]), []string{"peer1"}) ||
		!slices.Equal(lanNewRoutes(saved, lanOff()), want) {
		t.Fatalf("lost automatic permissions after reloading the policy: %v", saved)
	}
	for _, priority := range []string{"67", "69"} {
		rules := lanDesiredRules(saved, priority)
		if len(rules) != len(want) {
			t.Fatalf("priority %s has unexpected routes: %v", priority, rules)
		}
		for _, dst := range want {
			suffix := " lookup 52 suppress_prefixlength 0"
			if priority == "69" {
				suffix = " unreachable"
			}
			if !rules["from 192.0.2.2 to "+dst+" iif br0"+suffix] {
				t.Fatalf("priority %s has no scoped rule for %s: %v", priority, dst, rules)
			}
		}
	}
}

func TestLANPeerMixedPermissionsStayIsolated(t *testing.T) {
	n := testNet(t)
	const shared, auto, fixed = "10.3.0.0/24", "10.4.0.0/24", "10.5.0.0/24"
	p := nativeLANFixture()
	p["subnets"] = []string{shared, fixed}
	p["grants"] = M{testHostA: []string{shared}, testHostB: []string{fixed}}
	p["peer_grants"] = M{testHostA: []string{"peer1"}, testHostB: []string{}}
	snap := peerLANSnapshot("peer1", shared, auto)
	c, err := n.lanWanted(p, snap, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	sources := lanSources(c)
	if len(sources) != 2 {
		t.Fatal(sources)
	}
	for _, s := range sources {
		want := map[string][]string{"br0": {shared, auto}, "br1": {fixed}}
		if !slices.Equal(s.routes, want[s.bridge]) {
			t.Fatalf("wrong or duplicate routes for %s: %v", s.bridge, s.routes)
		}
	}
	body, err := n.lanPayload(c, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"-A TSKL_FWD_ACCESS -i br0 -s 192.0.2.2 -m mac --mac-source 02:00:00:00:00:01 -d " + auto + " -o opkgtun0 -j ACCEPT",
		"-A TSKL_FWD -i br+ -o opkgtun0 -d " + auto + " -j DROP",
		"-A TSKL_NAT -o opkgtun0 -s 192.0.2.2 -d " + shared + " -j MASQUERADE",
	} {
		if strings.Count(body, line+"\n") != 1 {
			t.Fatalf("expected exactly one %q in %s", line, body)
		}
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, "-s 192.0.2.66 ") && !strings.Contains(line, "-d "+fixed+" ") {
			t.Fatalf("unexpected access for second device: %s", line)
		}
	}
	p["peer_grants"] = M{}
	after, err := n.lanWanted(p, snap, c)
	if err != nil {
		t.Fatal(err)
	}
	if len(lanNewRoutes(after, c)) != 0 || !slices.Equal(lanNewRoutes(c, after), []string{auto}) {
		t.Fatalf("removing a peer must leave the fixed routes intact: %v", after)
	}
}

func TestLANPeerWithdrawalDoesNotFollowReusedNameOrAddress(t *testing.T) {
	n := testNet(t)
	const oldRoute, newRoute = "10.3.0.0/24", "10.4.0.0/24"
	params := peerLANParams("peer1")
	initial, err := n.lanWanted(params, peerLANSnapshot("peer1", oldRoute), lanOff())
	if err != nil {
		t.Fatal(err)
	}
	offline := peerLANSnapshot("peer1", oldRoute)
	peersOf(offline)[0]["Online"] = false
	replacement := peerLANSnapshot("peer2", newRoute)
	for name, snap := range map[string]M{
		"offline": offline, "withdrawn": peerLANSnapshot("peer1"), "replacement": replacement,
	} {
		t.Run(name, func(t *testing.T) {
			c, err := n.lanWanted(params, snap, initial)
			if err != nil {
				t.Fatal(err)
			}
			if len(lanDesiredRules(c, "67")) != 0 || !slices.Equal(strList(gm(c, "peer_grants")[testHostA]), []string{"peer1"}) {
				t.Fatalf("inactive source must be retained without forwarding: %v", c)
			}
		})
	}
	edited, err := n.lanWanted(peerLANParams("peer2"), replacement, initial)
	if err != nil || !slices.Equal(lanNewRoutes(edited, lanOff()), []string{newRoute}) {
		t.Fatalf("explicitly replacing the source failed: %v %v", edited, err)
	}
	off, err := n.lanWanted(lanOff(), replacement, edited)
	if err != nil || len(lanDesiredRules(off, "67")) != 0 || len(gm(off, "peer_grants")) != 0 {
		t.Fatalf("deleting the last rule failed: %v %v", off, err)
	}
}

func TestLANPeerInputAndLegacyGrants(t *testing.T) {
	n := testNet(t)
	snap := peerLANSnapshot("peer1", "10.4.0.0/24")
	if _, err := n.lanWanted(peerLANParams("unknown"), snap, lanOff()); err == nil {
		t.Fatal("accepted a new rule for an unknown source")
	}
	for field, value := range map[string]any{
		"peer_routes": M{"peer1": []string{"10.1.0.0/24"}},
		"peer_grants": M{testHostB: []string{"peer1"}},
	} {
		p := peerLANParams("peer1")
		p[field] = value
		if _, err := lanNormalize(p); err == nil {
			t.Fatalf("trusted invalid %s supplied by the client", field)
		}
	}
	p := nativeLANFixture()
	before, err := n.lanWanted(p, snap, lanOff())
	if err != nil || !slices.Equal(lanNewRoutes(before, lanOff()), []string{"203.0.113.16/28"}) {
		t.Fatalf("legacy settings changed: %v %v", before, err)
	}
}

func TestLANPeerPreviewShowsSourceOnlyChange(t *testing.T) {
	n := testNet(t)
	fakeReadClient(t, n.Service)
	snap := peerLANSnapshot("peer1")
	snap["peers"] = append(peersOf(snap), peersOf(peerLANSnapshot("peer2"))...)
	dir := filepath.Dir(n.ts.bin)
	writeTestJSON(t, filepath.Join(dir, "prefs"), gm(snap, "prefs"))
	writeTestJSON(t, filepath.Join(dir, "status"), M{
		"BackendState": "Running", "Self": snap["self"],
		"Peer": M{"one": peersOf(snap)[0], "two": peersOf(snap)[1]},
	})
	initial, err := n.lanWanted(peerLANParams("peer1"), snap, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	writeTestJSON(t, n.path("lan-access.json"), initial)
	plan, err := n.lanPreview(peerLANParams("peer2"))
	if err != nil {
		t.Fatal(err)
	}
	if changes, _ := plan["changes"].([]M); len(changes) == 0 {
		t.Fatal("switching the source with no currently advertised subnets needs a visible preview")
	}
	if !netEqual(n.lanCurrent(), initial) {
		t.Fatal("preview modified the saved rules")
	}
}
