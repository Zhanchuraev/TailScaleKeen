package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func limitFixture() M {
	p := nativeLANFixture()
	p["device_modes"] = M{testHostA: "manual", testHostB: "manual"}
	p["limits"] = M{testHostA: M{"protocol": "tcpudp", "ports": "443, 80,443", "schedule": M{"days": "51", "start": "22:00", "end": "02:00", "offset": "+03:00"}}}
	return p
}

func TestLANLimitPreviewRoundTrip(t *testing.T) {
	n := testNet(t)
	fakeReadClient(t, n.Service)
	writeTestJSON(t, filepath.Join(filepath.Dir(n.ts.bin), "prefs"), M{"RouteAll": true})
	snap, err := n.ts.snapshot(true)
	if err != nil {
		t.Fatal(err)
	}
	p := limitFixture()
	old := limitFixture()
	delete(old, "limits")
	prior, err := n.lanWanted(old, snap, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	writeTestJSON(t, n.path("lan-access.json"), prior)
	preview, err := n.lanPreview(p)
	if err != nil {
		t.Fatal(err)
	}
	diff := preview["changes"].([]M)
	if len(diff) != 1 || gs(diff[0], "before") != "Без ограничений" || gs(diff[0], "after") != "TCP + UDP 80,443 · Пн Пт 22:00–02:00 UTC+03:00" {
		t.Fatal(diff)
	}
	c, err := n.lanWanted(p, snap, prior)
	if err != nil || lanRevision(c) == lanRevision(prior) {
		t.Fatal(c, err)
	}
	if err = n.syncLAN(c, prior, true); err == nil || !strings.Contains(err.Error(), lanNoTime) {
		t.Fatal("missing xt_time must reject a new schedule before writes", err)
	}
	if !netEqual(prior, n.lanCurrent()) {
		t.Fatal("preview edited active state")
	}
	writeTestJSON(t, n.path("lan-access.json"), c)
	loaded := n.lanCurrent()
	if lanRevision(loaded) != lanRevision(c) {
		t.Fatal("limit was lost during save")
	}
	if _, err = n.lanWanted(old, snap, loaded); err == nil {
		t.Fatal("stale editor could remove limits")
	}
	old["limits"] = M{}
	reverted, err := n.lanWanted(old, snap, loaded)
	if err != nil || lanRevision(reverted) != lanRevision(prior) {
		t.Fatal("explicit reset changed legacy policy", err)
	}
}

func TestLANLimitValidation(t *testing.T) {
	for name, change := range map[string]func(M){
		"no modes":       func(p M) { delete(p, "device_modes") },
		"nil":            func(p M) { p["limits"] = nil },
		"shape":          func(p M) { p["limits"] = []any{} },
		"unknown device": func(p M) { gm(p, "limits")["192.0.2.3"] = gm(p, "limits")[testHostA] },
		"deny": func(p M) {
			gm(p, "device_modes")[testHostB] = "deny"
			gm(p, "limits")[testHostB] = gm(p, "limits")[testHostA]
		},
		"wrong type":  func(p M) { gm(gm(p, "limits"), testHostA)["ports"] = 1 },
		"all clients": func(p M) { p["mode"] = "all"; delete(p, "device_modes") },
	} {
		t.Run(name, func(t *testing.T) {
			p := limitFixture()
			change(p)
			if _, err := lanNormalize(p); err == nil {
				t.Fatal("invalid limit accepted")
			}
		})
	}
	p := limitFixture()
	gm(p, "limits")[testHostA] = M{"protocol": "all", "ports": ""}
	if c, err := lanNormalize(p); err != nil || c["limits"] != nil {
		t.Fatal(c, err)
	}
}

func TestLANLimitAppliesOnlyToForwardedTraffic(t *testing.T) {
	n := testNet(t)
	p := limitFixture()
	gm(p, "grants")[testHostB] = []string{"203.0.113.40/32"}
	snap := peerLANSnapshot("phone")
	c, e := n.lanWanted(p, snap, lanOff())
	if e != nil {
		t.Fatal(e)
	}
	delete(p, "limits")
	plain, e := n.lanWanted(p, snap, lanOff())
	if e != nil {
		t.Fatal(e)
	}
	for _, table := range lanTables {
		body := strings.Join(table.body(c, "opkgtun0"), "\n")
		if table.name != "filter" {
			if body != strings.Join(table.body(plain, "opkgtun0"), "\n") {
				t.Fatal("other routing policy or NAT changed", body)
			}
			continue
		}
		if strings.Count(body, "-m time ") != 4 || !strings.Contains(body, "--timestart 19:00:00 --timestop 22:59:59") || !strings.Contains(body, "-p udp --dport 443") || !strings.HasSuffix(body, "-A TSKL_FWD_ACCESS -j DROP") {
			t.Fatal(body)
		}
		for _, line := range strings.Split(body, "\n") {
			if strings.Contains(line, "-s 192.0.2.2 ") && (!strings.Contains(line, "-m time ") || !strings.Contains(line, "-d 203.0.113.16/28")) {
				t.Fatal(line)
			}
		}
		safe := strings.Join(table.body(lanWithoutTimedPermits(c), "opkgtun0"), "\n")
		if !lanPermitsMatch(c, "opkgtun0", body) || lanPermitsMatch(c, "opkgtun0", safe) {
			t.Fatal("missed timed permits")
		}
		if strings.Contains(safe, "-s 192.0.2.2 ") || !strings.Contains(safe, "-s 192.0.2.66 ") || !lanTimed(c) {
			t.Fatal(safe)
		}
	}
}

func TestLANLimitFutureRoutes(t *testing.T) {
	n := testNet(t)
	p := deviceLANParams("all")
	p["limits"] = M{testHostA: M{"protocol": "tcp", "ports": "8000-8100"}}
	c, e := n.lanWanted(p, peerLANSnapshot("phone"), lanOff())
	if e != nil {
		t.Fatal(e)
	}
	c["peer_routes"] = lanResolvePeers(c, peerLANSnapshot("phone", "203.0.113.17/32"), nil)
	body := strings.Join(lanTables[1].body(c, "opkgtun0"), "\n")
	if !strings.Contains(body, "-d 203.0.113.17/32 -j TSKL_FWD_ACCESS") || !strings.Contains(body, "-p tcp --dport 8000:8100 -o opkgtun0 -j ACCEPT") {
		t.Fatal(body)
	}
}

func TestLANTimeLoadOnDemand(t *testing.T) {
	n := testNet(t)
	write := func(name, content string) string {
		p := filepath.Join(n.hookRoot, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("proc/net/ip_tables_matches", "conntrack\n")
	write("proc/sys/kernel/osrelease", "4.9-test\n")
	mod := write("lib/modules/4.9-test/xt_time.ko", "")
	calls := 0
	n.exec = func(a []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		calls++
		if len(a) != 2 || a[0] != "insmod" || a[1] != mod {
			t.Fatal(a)
		}
		write("proc/net/ip_tables_matches", "time\n")
		return &RunResult{}, nil
	}
	if n.ensureLANTime() != nil || n.ensureLANTime() != nil || calls != 1 {
		t.Fatal(calls)
	}
}

// Run only in two temporary network namespaces created by lan-netns.sh.
func TestLANPortNamespace(t *testing.T) {
	role := os.Getenv("TSK_PORT_ROLE")
	if role == "" {
		t.Skip("requires disposable namespaces")
	}
	const ready = "/run/tailscalekeen-test/ports.ready"
	if _, err := os.Stat("/run/tailscalekeen-test/.packet-namespace"); err != nil {
		t.Fatal(err)
	}
	for _, port := range []int{18080, 18081} {
		addr := fmt.Sprintf("198.51.100.38:%d", port)
		if role == "listen" {
			l, e := net.Listen("tcp4", addr)
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			continue
		}
		conn, e := net.DialTimeout("tcp4", addr, 1200*time.Millisecond)
		if conn != nil {
			conn.Close()
		}
		if (e == nil) != (port == 18080 || role == "both") {
			t.Fatal(port, e)
		}
	}
	if role == "listen" {
		if err := os.WriteFile(ready, nil, 0600); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 60; i++ {
			if _, err := os.Stat(ready); os.IsNotExist(err) {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatal("listener timed out")
	}
}

func TestLANMissingTimeDoesNotStrandRollback(t *testing.T) {
	n := testNet(t)
	p := limitFixture()
	c, err := n.lanWanted(p, peerLANSnapshot("phone"), lanOff())
	if err != nil {
		t.Fatal(err)
	}
	writeTestJSON(t, n.path("lan-access.json"), c)
	journal := n.path("lan-access-pending.json")
	writeTestJSON(t, journal, M{"prior": c, "wanted": lanOff(), "accepted": true, "new_accept": true, "had_hook": true})
	original := n.exec
	restored := false
	n.exec = func(a []string, timeout time.Duration, check bool, input string) (*RunResult, error) {
		if a[0] == "iptables-restore" {
			if strings.Contains(input, "-m time ") || strings.Contains(input, "-A TSKL_FWD_ACCESS -i br0") || !strings.Contains(input, "-A TSKL_FWD_ACCESS -j DROP") {
				t.Fatal(input)
			}
			if len(a) == 2 {
				restored = true
			}
			return &RunResult{}, nil
		}
		if strings.HasPrefix(strings.Join(a, " "), "ip -4 rule add ") {
			return &RunResult{}, nil
		}
		return original(a, timeout, check, input)
	}
	if err := n.pendingLAN(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) || !restored || !lanTimed(n.lanCurrent()) {
		t.Fatal("failed to restore a restricted policy", err)
	}
	if _, err := os.Stat(filepath.Join(n.hookRoot, lanHook)); err != nil {
		t.Fatal(err)
	}
}
