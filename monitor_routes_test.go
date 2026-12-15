package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func monitorRouteFixture(v4, v6 string) monitorRouteReader {
	return func(family, table string) (string, bool, bool) {
		if table == "52" {
			return "", true, false
		}
		if table != "main" {
			panic("unexpected route table")
		}
		switch family {
		case "-4":
			return v4, true, false
		case "-6":
			return v6, true, false
		default:
			panic("unexpected route query")
		}
	}
}

func TestMonitorRoutesMap(t *testing.T) {
	r := routerAt(&Service{tun: "opkgtun0"}, t.TempDir())
	snap := M{"online": true, "prefs": M{"AdvertiseRoutes": []any{"192.168.10.0/24", "::/0"}}, "peers": []M{
		{"ID": "p2", "Online": false, "AllowedIPs": []string{"10.4.10.0/24", "10.4.20.8/32", "0.0.0.0/0"}},
		{"ID": "p1", "Online": true, "TailscaleIPs": []any{"100.64.10.2", "fd7a::2"},
			"PrimaryRoutes": []any{"10.4.10.1/24", "10.4.16.0/20", "192.168.10.0/24", "fd12::/64"},
			"AllowedIPs":    []any{"100.64.10.2/32", "fd7a::2/128", "10.4.10.0/24", "10.4.10.0/24"}},
	}}
	read := monitorRouteFixture(`default via 10.1.1.1 dev eth0
10.0.0.0/8 dev opkgtun0
10.1.1.0/24 dev eth0
192.168.10.0/24 dev br0 proto kernel scope link src 192.168.10.1
192.168.11.0/24 via 192.168.10.102 dev br0
blackhole 10.4.16.0/20 dev br3
192.168.50.0/24 dev br1 linkdown
10.4.10.0/24 via 172.16.1.1 dev zt123ab456
`, `default dev br0
fe80::/64 dev br0
fd12::/64 dev br2 proto kernel
fd12::/64 dev br2 proto kernel
`)
	before, _ := json.Marshal(snap)
	got := r.collectMonitorRoutes(snap, read)
	after, _ := json.Marshal(snap)
	if string(before) != string(after) || !gb(got, "complete") || gb(got, "truncated") {
		t.Fatalf("changed or incomplete snapshot: %#v", got)
	}
	type view struct {
		prefix, source, via string
		online, primary     bool
		issues              string
	}
	var actual []view
	for _, row := range nativeMaps(got["routes"]) {
		_, hasInstalled := row["installed"]
		if row["issues"] == nil || hasInstalled != (gs(row, "source") == "peer") {
			t.Fatalf("wrong route schema: %#v", row)
		}
		actual = append(actual, view{gs(row, "prefix"), gs(row, "source"), gs(row, "via"), gb(row, "online"), gb(row, "primary"), strings.Join(strList(row["issues"]), ",")})
	}
	want := []view{
		{"0.0.0.0/0", "peer", "p2", false, false, ""},
		{"10.4.10.0/24", "local", "zt123ab456", true, false, "overlay-overlap"},
		{"10.4.10.0/24", "peer", "p1", true, true, "overlay-overlap,duplicate"},
		{"10.4.10.0/24", "peer", "p2", false, false, "overlay-overlap,duplicate"},
		{"10.4.16.0/20", "peer", "p1", true, true, "nested"},
		{"10.4.20.8/32", "peer", "p2", false, false, "nested"},
		{"192.168.10.0/24", "advertised", "", true, false, "duplicate"},
		{"192.168.10.0/24", "local", "br0", true, false, "local-overlap"},
		{"192.168.10.0/24", "peer", "p1", true, true, "local-overlap,duplicate"},
		{"192.168.50.0/24", "local", "br1", false, false, ""},
		{"::/0", "advertised", "", true, false, ""},
		{"fd12::/64", "local", "br2", true, false, "local-overlap"},
		{"fd12::/64", "peer", "p1", true, true, "local-overlap"},
	}
	if !slices.Equal(actual, want) {
		t.Fatalf("map: %+v, want %+v", actual, want)
	}
	if want := (M{"id": "zerotier", "state": "overlap", "evidence": []string{"interface", "route"}}); !reflect.DeepEqual(got["integrations"].([]M)[2], want) {
		t.Fatalf("integration = %#v", got["integrations"])
	}
	slices.Reverse(snap["peers"].([]M))
	if !reflect.DeepEqual(got, r.collectMonitorRoutes(snap, read)) {
		t.Fatal("unstable output")
	}
}

func TestMonitorRoutesIntegrationEvidence(t *testing.T) {
	r := routerAt(&Service{}, t.TempDir())
	touch := func(name string) {
		t.Helper()
		path := r.path(name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("private"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	touch("/opt/etc/init.d/S99xkeen-ui-umarcheh001.bak")
	if gs(r.monitorIntegrations(false, false)[1], "state") != "unknown" {
		t.Fatal("backup reported as live installation")
	}
	touch("/opt/etc/init.d/S99xkeen-ui-umarcheh001")
	if gs(r.monitorIntegrations(false, false)[1], "state") != "detected" {
		t.Fatal("missed umarcheh001 init file")
	}
	touch("/opt/sbin/xkeen-ui")
	touch("/opt/etc/init.d/S99xkeen-ui")
	touch("/opt/etc/init.d/xkeen-ui")
	touch("/opt/sbin/xkeen.old")
	touch("/opt/etc/ndm/netfilter.d/015-hrneo.sh")
	touch("/opt/etc/ndm/ifstatechanged.d/015-hrneo.sh")
	touch("/opt/etc/init.d/S69neofit")
	snap := M{"online": true, "prefs": M{"AdvertiseRoutes": []string{"192.168.16.0/24"}}, "peers": []M{}}
	got := r.collectMonitorRoutes(snap, monitorRouteFixture("192.168.16.0/24 dev br0\n10.120.0.0/16 dev ztabc\n", ""))
	want := []M{
		{"id": "xkeen", "state": "unknown", "evidence": []string{}},
		{"id": "xkeenwebui", "state": "detected", "evidence": []string{"binary", "service"}},
		{"id": "zerotier", "state": "detected", "evidence": []string{"interface", "route"}},
		{"id": "hydraroute", "state": "detected", "evidence": []string{"hook"}},
		{"id": "neofit", "state": "detected", "evidence": []string{"service"}},
	}
	if !reflect.DeepEqual(got["integrations"], want) {
		t.Fatalf("integrations = %#v", got["integrations"])
	}
	for _, row := range nativeMaps(got["routes"]) {
		if len(strList(row["issues"])) != 0 {
			t.Errorf("normal advertisement flagged: %#v", row)
		}
	}
	touch("/opt/sbin/xkeen")
	if gs(r.monitorIntegrations(false, false)[0], "state") != "detected" {
		t.Fatal("missing XKeen")
	}
	if err := os.MkdirAll(r.path("/sys/class/net/zt123456"), 0755); err != nil {
		t.Fatal(err)
	}
	if got := r.monitorIntegrations(false, false)[2]; !reflect.DeepEqual(got, M{"id": "zerotier", "state": "detected", "evidence": []string{"interface"}}) {
		t.Fatalf("unaddressed interface: %#v", got)
	}
}

func TestMonitorRoutesInstalled(t *testing.T) {
	r := routerAt(&Service{tun: "opkgtun7"}, t.TempDir())
	snap := M{"prefs": M{}, "peers": []M{
		{"ID": "p1", "PrimaryRoutes": []string{"10.1.1.0/24", "10.1.2.0/24", "10.1.3.8/32", "10.1.4.0/24", "10.1.5.0/24", "10.1.6.0/24", "fd12::/64", "fd13::/64", "::/0", "0.0.0.0/0"}},
		{"ID": "p2", "AllowedIPs": []string{"10.1.1.0/24"}},
	}}
	want := map[string]bool{
		"10.1.1.0/24": true, "10.1.2.0/24": false, "10.1.3.8/32": true,
		"10.1.4.0/24": false, "10.1.5.0/24": false, "10.1.6.0/24": false,
		"fd12::/64": true, "fd13::/64": false, "::/0": true, "0.0.0.0/0": false,
	}
	var calls []string
	got := r.collectMonitorRoutes(snap, func(family, table string) (string, bool, bool) {
		calls = append(calls, table+family)
		switch table + family {
		case "main-4":
			return "10.1.2.0/24 dev opkgtun7", true, false
		case "main-6":
			return "", true, false
		case "52-4":
			return `10.1.1.0/24 dev opkgtun7
10.1.2.0/24 dev opkgtun0
10.1.3.8 dev opkgtun7
10.1.0.0/16 dev opkgtun7
10.1.4.0/25 dev opkgtun7
throw 10.1.5.0/24 dev opkgtun7
blackhole 10.1.6.0/24 dev opkgtun7
fd13::/64 dev opkgtun7
default dev eth0`, true, false
		case "52-6":
			return "unicast fd12::/64 dev opkgtun7\ndefault dev opkgtun7\n10.1.2.0/24 dev opkgtun7", true, false
		default:
			panic("unexpected command")
		}
	})
	if !slices.Equal(calls, []string{"main-4", "main-6", "52-4", "52-6"}) || !gb(got, "complete") || len(nativeMaps(got["routes"])) != len(want)+1 {
		t.Fatalf("unexpected reads %v or result %#v", calls, got)
	}
	for _, row := range nativeMaps(got["routes"]) {
		if expected, ok := want[gs(row, "prefix")]; !ok || row["installed"] != expected {
			t.Errorf("wrong TUN result: %#v", row)
		}
	}
}

func TestMonitorRoutesInstalledUnknown(t *testing.T) {
	snap := M{"prefs": M{}, "peers": []M{{"ID": "p1", "PrimaryRoutes": []string{"10.1.2.0/24", "fd12::/64"}}}}
	for _, truncated := range []bool{false, true} {
		r := routerAt(&Service{tun: "opkgtun0"}, t.TempDir())
		got := r.collectMonitorRoutes(snap, func(family, table string) (string, bool, bool) {
			if table == "52" && family == "-4" {
				return "10.1.2.0/24 dev opkgtun0", false, truncated
			}
			return "", true, false
		})
		rows := nativeMaps(got["routes"])
		if gb(got, "complete") || gb(got, "truncated") != truncated || len(rows) != 2 || rows[1]["installed"] != false {
			t.Fatalf("partial table must preserve other family: %#v", got)
		}
		if installed, exists := rows[0]["installed"]; !exists || installed != nil {
			t.Fatalf("unavailable table: %#v", rows[0])
		}
	}
	r := routerAt(&Service{}, t.TempDir())
	got := r.collectMonitorRoutes(snap, monitorRouteFixture("", ""))
	if gb(got, "complete") || nativeMaps(got["routes"])[0]["installed"] != nil {
		t.Fatalf("unknown TUN: %#v", got)
	}
	r = routerAt(&Service{tun: "opkgtun0"}, t.TempDir())
	got = r.collectMonitorRoutes(snap, func(family, table string) (string, bool, bool) {
		if table == "52" && family == "-4" {
			return "10.1.2.0/24 dev opkgtun0\ninvalid response", true, false
		}
		return "unreachable default dev lo", true, false
	})
	rows := nativeMaps(got["routes"])
	if gb(got, "complete") || len(rows) != 2 || rows[0]["installed"] != nil || rows[1]["installed"] != false {
		t.Fatalf("malformed route table: %#v", got)
	}
}

func TestMonitorRoutesPartial(t *testing.T) {
	r := routerAt(&Service{}, t.TempDir())
	snap := M{"prefs": M{}, "peers": []M{{"ID": "bad id", "AllowedIPs": []any{"192.0.2.0/24"}}, {"ID": "p1", "AllowedIPs": []any{nil, "malformed", "10.1.1.0/24"}}}}
	got := r.collectMonitorRoutes(snap, monitorRouteFixture("", ""))
	if gb(got, "complete") || gb(got, "truncated") || len(nativeMaps(got["routes"])) != 1 {
		t.Fatalf("invalid snapshot: %#v", got)
	}
	for _, bad := range []any{M{}, []any{true}, nil} {
		broken := r.collectMonitorRoutes(M{"prefs": M{}, "peers": bad}, monitorRouteFixture("", ""))
		if gb(broken, "complete") || gb(broken, "truncated") || !reflect.DeepEqual(broken["routes"], []M{}) {
			t.Fatalf("bad peers: %#v", broken)
		}
	}
	for _, truncated := range []bool{false, true} {
		got = r.collectMonitorRoutes(M{"prefs": M{}, "peers": []M{}}, func(family, table string) (string, bool, bool) {
			if table != "main" {
				t.Fatalf("unnecessary query for %s", table)
			}
			if family == "-4" {
				return "192.0.2.0/24 dev zt1234", false, truncated
			}
			return "fd00::/64 dev br2", true, false
		})
		if gb(got, "complete") || gb(got, "truncated") != truncated || len(nativeMaps(got["routes"])) != 1 || gs(nativeMaps(got["integrations"])[2], "state") != "unknown" {
			t.Fatalf("partial table: %#v", got)
		}
	}
}

func TestMonitorRoutesBounded(t *testing.T) {
	r := routerAt(&Service{}, t.TempDir())
	values := make([]any, monitorRouteLimit+1)
	for i := range values {
		values[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
	}
	snap := M{"prefs": M{"AdvertiseRoutes": values}, "peers": []M{}}
	got := r.collectMonitorRoutes(snap, monitorRouteFixture("10.2.0.0/16 dev br9", ""))
	if !gb(got, "truncated") || gb(got, "complete") || len(nativeMaps(got["routes"])) != monitorRouteLimit {
		t.Fatal("route limit ignored")
	}
	got = r.collectMonitorRoutes(M{"prefs": M{}, "peers": make([]any, monitorRoutePeerLimit+1)}, monitorRouteFixture("", ""))
	if !gb(got, "truncated") || gb(got, "complete") {
		t.Fatal("peer limit ignored")
	}
}
