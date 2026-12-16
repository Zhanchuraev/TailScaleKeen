package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func xkeenLANParams(mode, source string) M {
	p := deviceLANParams(mode)
	p["xkeen_sources"] = M{testHostA: source}
	return p
}

func TestLANXkeenOnlyScopedForwarding(t *testing.T) {
	n := testNet(t)
	p := xkeenLANParams("manual", "sites")
	p["limits"] = M{testHostA: M{"protocol": "tcp", "ports": "443"}}
	snap := peerLANSnapshot("sites", "8.8.8.8/32", "1.1.1.0/24", "8.8.8.8/32",
		"9.9.9.9/32", "10.40.0.0/16", "172.20.1.0/24", "192.168.3.4/32", "0.0.0.0/0", "::/0",
		"198.18.1.0/24", "192.0.2.0/24", "100.64.0.8/32", "169.254.1.1/32", "224.1.1.1/32",
		"127.0.0.1/32", "23.1.0.0/16", "8.8.4.4/24", "fd00::/64")
	gm(snap, "prefs")["AdvertiseRoutes"] = []string{"9.9.9.0/24"}
	peersOf(snap)[0]["AllowedIPs"] = []string{"1.0.0.1/32"}
	snap["peers"] = append(peersOf(snap), peersOf(peerLANSnapshot("another", "4.4.4.4/32"))...)
	c, err := n.lanWanted(p, snap, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.1.1.0/24", "8.8.8.8/32"}
	if !lanDynamic(c) || !slices.Equal(lanActiveSubnets(c), want) || len(lanManagedSubnets(c)) != 0 ||
		len(strList(gm(c, "grants")[testHostA])) != 0 || len(gm(c, "peer_grants")) != 0 {
		t.Fatalf("public source leaked into fixed or private grants: %v", c)
	}
	writeTestJSON(t, n.path("lan-access.json"), c)
	loaded := n.lanCurrent()
	if !slices.Equal(lanPeerDestinations(loaded, testHostA), want) || lanRevision(loaded) != lanRevision(c) {
		t.Fatalf("public routes not preserved after saving: %v", loaded)
	}
	if len(lanDesiredRules(loaded, "66")) != 0 {
		t.Fatal("subscription modified ZeroTier routing")
	}
	for priority, action := range map[string]string{"67": " lookup 52 suppress_prefixlength 0", "69": " unreachable"} {
		rules := lanDesiredRules(loaded, priority)
		if len(rules) != len(want) {
			t.Fatal(priority, rules)
		}
		for _, dst := range want {
			if !rules["from 192.0.2.2 to "+dst+" iif br0"+action] {
				t.Fatalf("unscoped route at %s: %v", priority, rules)
			}
		}
	}
	body, err := n.lanPayload(loaded, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	for _, dst := range want {
		for _, line := range []string{
			"-A TSKL_PRE -i br0 -s 192.0.2.2 -d " + dst + " -j TSKL_PRE_ACCESS",
			"-A TSKL_FWD -i br0 -o opkgtun0 -s 192.0.2.2 -d " + dst + " -j TSKL_FWD_ACCESS",
			"-A TSKL_NAT -o opkgtun0 -s 192.0.2.2 -d " + dst + " -j MASQUERADE",
		} {
			if strings.Count(body, line+"\n") != 1 {
				t.Fatalf("expected one scoped rule %q in %s", line, body)
			}
		}
	}
	if strings.Contains(body, "-i br+ -o opkgtun0 -d ") || strings.Contains(body, "-i br0 -d ") ||
		!strings.Contains(body, "-A TSKL_FWD_ACCESS -i br0 -s 192.0.2.2 -m mac --mac-source 02:00:00:00:00:01 -p tcp --dport 443 -o opkgtun0 -j ACCEPT") ||
		!strings.Contains(body, "-A TSKL_FWD_ACCESS -j DROP") {
		t.Fatal("lost the client limit or intercepted another client's traffic", body)
	}
}

func TestLANXkeenIndependentModes(t *testing.T) {
	n := testNet(t)
	const site = "8.8.8.8/32"
	const other = "1.1.1.1/32"
	const lan = "10.23.0.0/24"
	snap := peerLANSnapshot("sites", site)
	snap["peers"] = append(peersOf(snap), peersOf(peerLANSnapshot("other", other, lan))...)
	for _, mode := range []string{"all", "peers"} {
		t.Run(mode, func(t *testing.T) {
			p := nativeLANFixture()
			p["device_modes"] = M{testHostA: mode, testHostB: "manual"}
			p["subnets"] = []string{"10.44.0.0/24"}
			p["grants"] = M{testHostA: []string{}, testHostB: []string{"10.44.0.0/24"}}
			if mode == "peers" {
				p["peer_grants"] = M{testHostA: []string{"other"}}
			}
			old, err := n.lanWanted(p, snap, lanOff())
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(lanPeerDestinations(old, testHostA), other) {
				t.Fatal("legacy route disappeared", old)
			}
			p["xkeen_sources"] = M{testHostA: "sites"}
			chosen, err := n.lanWanted(p, snap, old)
			if err != nil || !slices.Equal(lanPeerDestinations(chosen, testHostA), []string{site, lan}) ||
				!slices.Equal(lanSources(chosen)[1].routes, []string{"10.44.0.0/24"}) || slices.Contains(lanActiveSubnets(chosen), other) {
				t.Fatal("selected source mixed public prefixes or modified fixed access", chosen, err)
			}
			gm(p, "xkeen_sources")[testHostA] = ""
			disabled, err := n.lanWanted(p, snap, chosen)
			if err != nil || !slices.Equal(lanPeerDestinations(disabled, testHostA), []string{lan}) ||
				!slices.Equal(lanNewRoutes(chosen, disabled), []string{site}) || len(lanNewRoutes(disabled, chosen)) > 0 {
				t.Fatal("opting out should remove only the public route", disabled, err)
			}
			delete(p, "xkeen_sources")
			if _, err := n.lanWanted(p, snap, disabled); err == nil {
				t.Fatal("stale editor could undo explicit opt-out")
			}
			p["xkeen_sources"] = M{}
			reset, err := n.lanWanted(p, snap, disabled)
			if err != nil || !netEqual(reset, old) {
				t.Fatal("explicit reset should restore prior behavior", reset, err)
			}
		})
	}
}

func TestLANXkeenOriginAndWithdrawal(t *testing.T) {
	n := testNet(t)
	const site = "8.8.8.0/24"
	p := xkeenLANParams("manual", "sites")
	empty, err := n.lanWanted(p, peerLANSnapshot("sites"), lanOff())
	if err != nil || len(lanActiveSubnets(empty)) > 0 {
		t.Fatal("must allow choosing a known source before publication", err)
	}
	before, err := n.lanWanted(p, peerLANSnapshot("sites", site), empty)
	if err != nil || lanRevision(before) != lanRevision(empty) || !slices.Equal(lanNewRoutes(before, empty), []string{site}) {
		t.Fatal(before, err)
	}
	live := "67: from 192.0.2.2 to " + site + " iif br0 lookup 52 suppress_prefixlength 0\n" +
		"69: from 192.0.2.2 to " + site + " iif br0 unreachable\n69: from all fwmark 0x80000/0xff0000 lookup main\n"
	read := n.exec
	n.exec = func(args []string, timeout time.Duration, check bool, input string) (*RunResult, error) {
		if strings.Join(args, " ") == "ip -4 rule show" {
			return &RunResult{Stdout: live}, nil
		}
		return read(args, timeout, check, input)
	}
	for name, change := range map[string]func(M){
		"offline":             func(s M) { peersOf(s)[0]["Online"] = false },
		"expired":             func(s M) { peersOf(s)[0]["Expired"] = true },
		"withdrawn":           func(s M) { delete(peersOf(s)[0], "PrimaryRoutes") },
		"same name and IP":    func(s M) { peersOf(s)[0]["ID"] = "replacement" },
		"duplicate owner":     func(s M) { s["peers"] = append(peersOf(s), peersOf(peerLANSnapshot("second", site))...) },
		"more specific owner": func(s M) { s["peers"] = append(peersOf(s), peersOf(peerLANSnapshot("second", "8.8.8.8/32"))...) },
	} {
		t.Run(name, func(t *testing.T) {
			s := peerLANSnapshot("sites", site)
			change(s)
			after, err := n.lanWanted(p, s, before)
			if err != nil || lanRevision(before) != lanRevision(after) || len(lanActiveSubnets(after)) != 0 || gs(gm(after, "xkeen_sources"), testHostA) != "sites" {
				t.Fatal(after, err)
			}
			changes, err := n.ruleChanges(after, before)
			if err != nil {
				t.Fatal(err)
			}
			for _, change := range changes {
				if len(change.add) != 0 || change.priority == "66" && len(change.del) != 0 || change.priority != "66" && (len(change.del) != 1 || !strings.Contains(change.del[0], " to "+site+" iif br0 ")) {
					t.Fatalf("unexpected rules after withdrawal: %+v", change)
				}
			}
		})
	}
	for _, key := range []string{"self", "server"} {
		snap := peerLANSnapshot("sites", site)
		if key == "self" {
			gm(snap, "self")["ID"] = "other"
		} else {
			gm(snap, "prefs")["ControlURL"] = "https://next.example"
		}
		if _, err := n.lanWanted(p, snap, before); err == nil || len(strList(lanResolvePeers(before, snap, nil)["@sites"])) != 0 {
			t.Fatal("followed a changed network", key)
		}
	}
}

func TestLANXkeenRejectInvalidSource(t *testing.T) {
	n := testNet(t)
	snap := peerLANSnapshot("sites")
	for name, value := range map[string]any{
		"invalid shape": []string{"sites"}, "null": nil, "not string": M{testHostA: true},
		"other device": M{testHostB: "sites"}, "wildcard": M{testHostA: "*"}, "derived key": M{testHostA: "@sites"},
		"local": M{testHostA: "self"}, "unknown": M{testHostA: "other"}, "too long": M{testHostA: strings.Repeat("x", 129)},
	} {
		p := deviceLANParams("all")
		p["xkeen_sources"] = value
		if _, err := n.lanWanted(p, snap, lanOff()); err == nil {
			t.Fatal("accepted", name)
		}
	}
	for _, key := range []string{"device_modes", "grants"} {
		p := xkeenLANParams("all", "sites")
		delete(p, key)
		if _, err := lanNormalize(p); err == nil {
			t.Fatal("accepted source without", key)
		}
	}
	if _, err := lanNormalize(xkeenLANParams("deny", "sites")); err == nil {
		t.Fatal("source attached to a blocked device")
	}
	p := xkeenLANParams("manual", "sites")
	p["peer_routes"] = M{"@sites": []string{"8.8.8.8/32"}}
	if _, err := lanNormalize(p); err == nil {
		t.Fatal("trusted derived routes supplied by editor")
	}
}

func TestLANXkeenExplicitSourceBeforeWildcard(t *testing.T) {
	n := testNet(t)
	var routes []string
	for i := range 75 {
		routes = append(routes, fmt.Sprintf("10.55.%d.0/24", i))
	}
	snap := peerLANSnapshot("a-wildcard", routes...)
	snap["peers"] = append(peersOf(snap), peersOf(peerLANSnapshot("z-sites", "8.8.8.8/32"))...)
	c, err := n.lanWanted(xkeenLANParams("all", "z-sites"), snap, lanOff())
	if err != nil || len(lanActiveSubnets(c)) != 64 || !slices.Contains(lanPeerDestinations(c, testHostA), "8.8.8.8/32") {
		t.Fatal("wildcard consumed the explicitly selected source's route budget", c, err)
	}
	// Hidden public routes from an unrelated node must not crowd out LANs.
	for i := range routes {
		routes[i] = fmt.Sprintf("4.1.%d.0/24", i)
	}
	peersOf(snap)[0]["PrimaryRoutes"] = append(routes, "10.65.0.0/16")
	next, err := n.lanWanted(xkeenLANParams("all", "z-sites"), snap, c)
	if err != nil || !slices.Equal(lanActiveSubnets(next), []string{"8.8.8.8/32", "10.65.0.0/16"}) {
		t.Fatal("unused public prefixes displaced an active private route", next, err)
	}
}

func TestLANXkeenReserveLimitExpansion(t *testing.T) {
	p := nativeLANFixture()
	rows := []string{testHostA, testHostB, "192.0.2.3 02:00:00:00:00:03"}
	p["devices"] = rows
	p["device_modes"] = M{}
	p["limits"] = M{}
	p["xkeen_sources"] = M{}
	for _, row := range rows {
		gm(p, "device_modes")[row] = "manual"
		gm(p, "grants")[row] = []string{}
		gm(p, "limits")[row] = M{"protocol": "tcpudp", "ports": "1,3,5,7,9,11,13,15"}
		gm(p, "xkeen_sources")[row] = "sites"
	}
	if _, err := lanNormalize(p); err == nil {
		t.Fatal("manual cards with a dynamic source did not reserve space for future routes")
	}
	delete(gm(p, "xkeen_sources"), rows[2])
	if _, err := lanNormalize(p); err != nil {
		t.Fatal("static client was charged for an unselected source", err)
	}
}

func TestLANXkeenPreviewSelectionWithoutRoutes(t *testing.T) {
	n := testNet(t)
	fakeReadClient(t, n.Service)
	snap := peerLANSnapshot("before")
	snap["peers"] = append(peersOf(snap), peersOf(peerLANSnapshot("after"))...)
	dir := filepath.Dir(n.ts.bin)
	writeTestJSON(t, filepath.Join(dir, "prefs"), gm(snap, "prefs"))
	writeTestJSON(t, filepath.Join(dir, "status"), M{"BackendState": "Running", "Self": snap["self"], "Peer": M{"a": peersOf(snap)[0], "b": peersOf(snap)[1]}})
	prior, err := n.lanWanted(xkeenLANParams("manual", "before"), snap, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	writeTestJSON(t, n.path("lan-access.json"), prior)
	plan, err := n.lanPreview(xkeenLANParams("manual", "after"))
	if err != nil {
		t.Fatal(err)
	}
	changes, _ := plan["changes"].([]M)
	if len(changes) != 1 || !strings.Contains(gs(changes[0], "name"), "XKeen") ||
		!strings.Contains(gs(changes[0], "before"), "#before") || !strings.Contains(gs(changes[0], "after"), "#after") ||
		gs(plan, "revision") != lanRevision(prior) || !netEqual(n.lanCurrent(), prior) {
		t.Fatal("preview hid a source-only edit or mutated the policy", plan)
	}
}
