package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStaleExecutableSameVersion(t *testing.T) {
	dir := t.TempDir()
	path, next := filepath.Join(dir, "current"), filepath.Join(dir, "next")
	for _, file := range []string{path, next} {
		if err := os.WriteFile(file, []byte("same version"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if staleExecutable(path, path) || !staleExecutable(path, next) || staleExecutable(next, dir) || staleExecutable(path, path+".missing") {
		t.Fatal("expected only a different, readable binary to trigger a warning")
	}
}

func TestNetworkGuardBeforeAfter(t *testing.T) {
	snap := M{"prefs": M{"RouteAll": true, "ExitNodeID": "example"}, "peers": []M{{
		"TailscaleIPs":  []string{"100.90.10.2", "fd7a:115c:a1e0::2"},
		"PrimaryRoutes": []string{"192.0.2.0/24"},
	}}}
	const v4 = "100.64.0.0/10 dev opkgtun1\n192.0.2.0/24 dev opkgtun1\ndefault dev opkgtun1\n"
	const v6 = "fd7a:115c:a1e0::/48 dev opkgtun1\n"
	tables := map[string]string{"-4": v4, "-6": v6}
	r := routerAt(&Service{tun: "opkgtun1"}, "/")
	r.exec = func(a []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		if len(a) != 6 || strings.Join(a[2:], " ") != "route show table 52" {
			t.Fatal(a)
		}
		return &RunResult{Stdout: tables[a[1]]}, nil
	}
	g := clientNetworkGuard{routes: map[string][]netip.Prefix{}}
	for family, table := range tables {
		g.routes[family] = updatePaths(table, r.s.tun, family, updateDestinations(snap))
	}
	if len(g.routes["-4"]) != 3 || len(g.routes["-6"]) != 1 {
		t.Fatal(g)
	}
	if err := g.check(r, snap); err != nil {
		t.Fatal(err)
	}
	for _, broken := range []string{"", "default dev opkgtun1\n", strings.ReplaceAll(v4, "opkgtun1", "eth0"), strings.Replace(v4, "default", "unreachable default", 1), strings.Replace(v4, "192.0.2", "198.51.100", 1)} {
		tables["-4"] = broken
		if g.check(r, snap) == nil {
			t.Fatalf("missed loss with %q", broken)
		}
	}
	delete(peersOf(snap)[0], "PrimaryRoutes")
	if err := g.check(r, snap); err != nil {
		t.Fatal("withdrawn route should be ignored", err)
	}
	tables["-6"] = ""
	if g.check(r, snap) == nil {
		t.Fatal("missed lost IPv6 path")
	}
}
func TestNetworkGuardSkipsUnmanaged(t *testing.T) {
	s := &Service{tun: "opkgtun1"}
	if err := captureClientNetwork(s, nil).verify(s, nil); err != nil {
		t.Fatal(err)
	}
	if len(updateDestinations(M{"peers": []M{{"PrimaryRoutes": []string{"192.0.2.0/24"}}}})) > 0 {
		t.Fatal("routes not accepted")
	}
}
