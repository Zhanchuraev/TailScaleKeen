package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func deviceLANParams(mode string) M {
	p := peerLANParams("phone")
	p["peer_grants"] = M{testHostA: []string{}}
	p["device_modes"] = M{testHostA: mode}
	return p
}

func TestLANModesUpgradeAndEdit(t *testing.T) {
	n := testNet(t)
	const shared = "203.0.113.16/28"
	snap := peerLANSnapshot("phone", shared)
	for _, mode := range []string{"manual", "peers", "mixed"} {
		t.Run(mode, func(t *testing.T) {
			p := nativeLANFixture()
			if mode != "manual" {
				p["peer_grants"] = M{testHostA: []string{"phone"}}
			}
			if mode == "peers" {
				gm(p, "grants")[testHostA] = []string{}
			}
			old, e := n.lanWanted(p, snap, lanOff())
			if e != nil || lanDeviceMode(old, testHostA) != mode || lanDeviceMode(old, testHostB) != "manual" {
				t.Fatal(old, e)
			}
			p["device_modes"] = M{testHostA: mode, testHostB: "manual"}
			saved, e := n.lanWanted(p, snap, old)
			if e != nil || len(lanNewRoutes(saved, old)) != 0 || len(lanNewRoutes(old, saved)) != 0 {
				t.Fatal(saved, e)
			}
			for _, table := range lanTables {
				if !slices.Equal(table.body(old, n.tun), table.body(saved, n.tun)) {
					t.Fatal("upgrading changed " + table.name)
				}
			}
			// Changing just one card leaves the other device's fixed grants intact.
			gm(p, "device_modes")[testHostB] = "all"
			upgraded, e := n.lanWanted(p, snap, saved)
			if e != nil || !slices.Equal(lanSources(upgraded)[0].routes, lanSources(saved)[0].routes) {
				t.Fatal(upgraded, e)
			}
			if mode == "mixed" {
				gm(p, "grants")[testHostA] = []string{}
				gm(p, "device_modes")[testHostA] = "peers"
				changed, e := n.lanWanted(p, peerLANSnapshot("phone"), saved)
				if e != nil || len(lanSources(changed)[0].routes) != 0 {
					t.Fatal("fixed duplicate survived withdrawal", changed, e)
				}
			}
		})
	}
}

func TestLANModesAllCurrentFutureAndRealm(t *testing.T) {
	n := testNet(t)
	p := deviceLANParams("all")
	const a, b = "10.8.0.0/24", "10.7.0.1/32"
	snap := peerLANSnapshot("phone", a, "::/0", "0.0.0.0/0", "128.0.0.0/1", "100.64.0.19/32", "169.254.0.0/16", "192.0.2.0/24", "198.51.100.0/24", "10.9.0.0/24")
	initial, e := n.lanWanted(p, snap, lanOff())
	if e != nil || !slices.Equal(lanPeerDestinations(initial, testHostA), []string{a}) || len(lanManagedSubnets(initial)) != 0 {
		t.Fatal(initial, e)
	}
	snap["peers"] = append(peersOf(snap), peersOf(peerLANSnapshot("new", b))...)
	moved, e := n.lanWanted(p, snap, initial)
	if e != nil || !slices.Equal(lanActiveSubnets(moved), []string{b, a}) || lanRevision(initial) != lanRevision(moved) {
		t.Fatal(moved, e)
	}
	peersOf(snap)[0]["Online"] = false
	if !slices.Equal(strList(lanResolvePeers(moved, snap, nil)["*"]), []string{b}) {
		t.Fatal("offline route retained")
	}
	body := strings.Join(lanTables[1].body(moved, "opkgtun0"), "\n")
	if !strings.Contains(body, "-i br0 -o opkgtun0 -s 192.0.2.2 -d "+a+" -j TSKL_FWD_ACCESS") || strings.Contains(body, "-i br+ -o opkgtun0 -d ") || strings.Contains(body, "-i br0 -d "+a+" ") || strings.Contains(body, "-i br0 -s 192.0.2.2 -d "+a+" -j TSKL_FWD_ACCESS") {
		t.Fatal("took over another client's path", body)
	}
	gm(snap, "self")["ID"] = "different"
	if _, e = n.lanWanted(p, snap, moved); e == nil || len(strList(lanResolvePeers(moved, snap, nil)["*"])) != 0 {
		t.Fatal("followed a different network")
	}
	delete(gm(snap, "self"), "ID")
	if _, e = n.lanWanted(p, snap, lanOff()); e == nil {
		t.Fatal("created an unbound wildcard")
	}
}

func TestLANModesRouteBudgetPrioritizesSources(t *testing.T) {
	n := testNet(t)
	routes := []string{}
	for i := 0; i < 75; i++ {
		routes = append(routes, fmt.Sprintf("10.40.%d.0/24", i))
	}
	snap := peerLANSnapshot("a", routes...)
	snap["peers"] = append(peersOf(snap), peersOf(peerLANSnapshot("z", "10.20.0.0/24"))...)
	p := nativeLANFixture()
	gm(p, "grants")[testHostA] = []string{}
	p["peer_grants"] = M{testHostB: []string{"z"}}
	p["device_modes"] = M{testHostA: "all", testHostB: "peers"}
	c, e := n.lanWanted(p, snap, lanOff())
	if e != nil || len(lanActiveSubnets(c)) != 64 || len(lanPeerDestinations(c, testHostA)) != 62 || !slices.Equal(lanPeerDestinations(c, testHostB), []string{"10.20.0.0/24"}) {
		t.Fatal(c, e)
	}
}

func TestLANModesDenyBlocksOnlyTunnelForOneMAC(t *testing.T) {
	n := testNet(t)
	p := deviceLANParams("deny")
	snap := peerLANSnapshot("phone", "10.8.0.0/24")
	gm(snap, "prefs")["ExitNodeID"] = "another"
	gm(snap, "prefs")["RouteAll"] = false
	c, e := n.lanWanted(p, snap, lanOff())
	if e != nil || !lanDenyOnly(c) || len(lanActiveSubnets(c)) != 0 || len(lanDesiredRules(c, "66"))+len(lanDesiredRules(c, "67"))+len(lanDesiredRules(c, "69")) != 0 {
		t.Fatal(c, e)
	}
	for _, table := range lanTables {
		rules := table.body(c, "opkgtun0")
		if table.name == "filter" {
			if !slices.Equal(rules, []string{"-A TSKL_FWD -i br0 -o opkgtun0 -m mac --mac-source 02:00:00:00:00:01 -j DROP"}) {
				t.Fatal(rules)
			}
		} else if len(rules) != 0 {
			t.Fatal(rules)
		}
	}
	if _, e = n.lanWanted(nativeLANFixture(), snap, c); e == nil || !strings.Contains(e.Error(), "режимы доступа") {
		t.Fatal("stale editor could clear a block", e)
	}
}

func TestLANModesRejectContradictions(t *testing.T) {
	for _, mode := range []string{"deny", "all", "manual", "mixed", "none"} {
		p := peerLANParams("phone")
		p["device_modes"] = M{testHostA: mode}
		if _, e := lanNormalize(p); e == nil {
			t.Fatal("unexpected source allowed for " + mode)
		}
	}
	for _, mode := range []string{"deny", "all", "peers", "mixed"} {
		p := nativeLANFixture()
		p["device_modes"] = M{testHostA: mode, testHostB: "manual"}
		if _, e := lanNormalize(p); e == nil {
			t.Fatal("unexpected manual access allowed for " + mode)
		}
	}
	p := deviceLANParams("all")
	p["peer_routes"] = M{"*": []string{"10.20.0.0/24"}}
	if _, e := lanNormalize(p); e == nil {
		t.Fatal("accepted user-supplied resolved routes")
	}
	if _, e := lanNormalize(peerLANParams("*")); e == nil {
		t.Fatal("accepted wildcard as peer ID")
	}
}
