package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestPublicInputs(t *testing.T) {
	got, err := publicInputs([]any{" 8.8.8.8 ", "Example.Test.", "8.8.8.8/32", "example.test", " 1.1.1.0/24 "})
	if err != nil || !slices.Equal(got, []string{"8.8.8.8/32", "example.test", "1.1.1.0/24"}) {
		t.Fatal(got, err)
	}
	if empty, err := publicInputs([]string{}); err != nil || empty == nil || len(empty) != 0 {
		t.Fatal(empty, err)
	}
	for _, bad := range []string{"", "localhost", "*.example.test", "https://example.test", "name.local", "name.lan", "name.onion", "1.2.3.999", "1.1.1.0/23", "1.1.1.1/24", "0.0.0.0/0", "::/0", "2001:4860:4860::8888", "0.0.0.1", "127.0.0.1", "100.64.0.1", "10.0.0.0/24", "169.254.1.5", "172.16.0.1", "192.168.10.1", "192.0.0.1", "192.0.2.3", "192.88.99.1", "198.18.1.2", "198.51.100.1", "203.0.113.1", "224.0.0.1", "255.255.255.255"} {
		if _, err := publicInputs([]string{bad}); err == nil || err.Error() != publicInvalid {
			t.Fatalf("accepted %q: %v", bad, err)
		}
	}
	items := []string{}
	for i := range 33 {
		items = append(items, fmt.Sprintf("site-%d.test", i))
	}
	if rows, err := publicInputs(items[:32]); err != nil || len(rows) != 32 {
		t.Fatal(rows, err)
	}
	for _, bad := range []any{nil, "example.test", []any{"example.test", 1}, items} {
		if _, err := publicInputs(bad); err == nil {
			t.Fatalf("invalid input %#v", bad)
		}
	}
}

func TestPublicResolve(t *testing.T) {
	var calls []string
	lookup := func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		if _, ok := ctx.Deadline(); !ok || network != "ip4" {
			t.Fatal("unbounded or non-IPv4 lookup")
		}
		calls = append(calls, name)
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("::ffff:1.1.1.1"), netip.MustParseAddr("8.8.8.8")}, nil
	}
	got, err := publicResolve([]string{"one.test", "8.8.8.0/24", "8.8.8.0/25", "two.test", "1.0.0.1/32"}, lookup)
	if err != nil || !slices.Equal(calls, []string{"one.test.", "two.test."}) ||
		!slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24"), netip.MustParsePrefix("1.0.0.1/32"), netip.MustParsePrefix("1.1.1.1/32")}) {
		t.Fatal(got, calls, err)
	}
	for _, bad := range []string{"", "one.test.", "*.one.test", "10.0.0.0/24", "192.0.2.0/24"} {
		if _, err := publicResolve([]string{bad}, lookup); err == nil || len(calls) != 2 {
			t.Fatal("invalid lookup", bad)
		}
	}
	for _, tc := range []struct {
		addr string
		err  error
	}{
		{"", nil}, {"", errors.New("resolver detail")}, {"10.0.0.4", nil}, {"100.64.1.2", nil}, {"203.0.113.90", nil}, {"2001:4860:4860::8888", nil},
	} {
		result, err := publicResolve([]string{"1.0.0.1/32", "one.test"}, func(context.Context, string, string) ([]netip.Addr, error) {
			if tc.addr == "" {
				return nil, tc.err
			}
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(tc.addr)}, nil
		})
		if err == nil || err.Error() != publicDNS || len(result) != 0 {
			t.Fatalf("mixed or failed response returned partial results: %v %v", result, err)
		}
	}
	for _, size := range []int{64, 65} {
		result, err := publicResolve([]string{"one.test"}, func(context.Context, string, string) ([]netip.Addr, error) {
			var ips []netip.Addr
			for i := range size {
				ips = append(ips, netip.AddrFrom4([4]byte{8, 8, 8, byte(i)}))
			}
			return ips, nil
		})
		if size == 64 && (err != nil || len(result) != 64) || size == 65 && (err == nil || len(result) != 0) {
			t.Fatal(size, len(result), err)
		}
	}
}

func TestPublicMerge(t *testing.T) {
	live := []string{"192.168.10.0/24", "8.8.8.8/32", "fd00:1::/64"}
	owned := []string{"8.8.8.8/32", "8.8.4.4/32"}
	want := []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")}
	networks, err := publicMerge(live, owned, want)
	if err != nil || !slices.Equal(networks, []string{"1.1.1.1/32", "192.168.10.0/24", "fd00:1::/64"}) {
		t.Fatal(networks, err)
	}
	if off, err := publicMerge(live, owned, nil); err != nil || !slices.Equal(off, []string{"192.168.10.0/24", "fd00:1::/64"}) {
		t.Fatal(off, err)
	}
	for _, manual := range []string{"1.1.1.1/32", "1.1.1.0/24", "malformed"} {
		if _, err := publicMerge([]string{manual}, nil, want); err == nil || err.Error() != publicConflict {
			t.Fatal(manual, err)
		}
	}
	if _, err := publicMerge(live, nil, []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}); err == nil {
		t.Fatal("absorbed manual route")
	}
	var many []string
	for i := range 64 {
		many = append(many, fmt.Sprintf("10.0.%d.0/24", i))
	}
	if _, err := publicMerge(many, nil, want); err == nil || err.Error() != publicInvalid {
		t.Fatal(err)
	}
	if all, err := publicMerge(many[:63], nil, want); err != nil || len(all) != 64 {
		t.Fatal(len(all), err)
	}
}

func publicFixture(t *testing.T) (*Service, M, M) {
	t.Helper()
	s := &Service{state: t.TempDir()}
	snap := M{"self": M{"ID": "node-a"}, "backend_state": "Running", "online": true, "exit_advertised": true,
		"prefs": M{"ControlURL": "https://controller.test", "AdvertiseRoutes": []any{"0.0.0.0/0", "::/0", "8.8.8.8/32", "192.168.10.0/24"}, "RouteAll": true}}
	cfg := M{"realm": lanPeerRealm(snap), "enabled": true, "entries": []string{"one.test"}, "owned": []string{"8.8.8.8/32"}}
	writeTestJSON(t, s.publicPath(snap), cfg)
	return s, snap, cfg
}

func TestPublicProfileGuard(t *testing.T) {
	s, snap, cfg := publicFixture(t)
	view, err := s.publicView(snap)
	if err != nil || !gb(view, "enabled") || !gb(view, "accept") || gb(view, "drift") || len(gs(view, "revision")) != 64 {
		t.Fatal(view, err)
	}
	path := s.publicPath(snap)
	p := M{"enabled": false, "entries": []any{}, "revision": view["revision"]}
	gm(snap, "self")["ID"] = "node-b"
	other, err := s.publicView(snap)
	if err != nil || gb(other, "enabled") || len(strList(other["owned"])) != 0 || s.publicPath(snap) == path {
		t.Fatal(other, err)
	}
	if err := s.planPublic(p, snap, M{}, M{}); err == nil || err.Error() != publicStale {
		t.Fatal(err)
	}
	gm(snap, "self")["ID"] = "node-a"
	gm(snap, "prefs")["ControlURL"] = "https://other.test"
	if s.publicPath(snap) == path {
		t.Fatal("same node on other server reused ownership")
	}
	writeTestJSON(t, s.publicPath(snap), cfg)
	if _, err := s.publicConfig(snap); err == nil || err.Error() != publicStale {
		t.Fatal(err)
	}
	gm(snap, "prefs")["ControlURL"] = "https://controller.test"
	writeTestJSON(t, filepath.Join(s.state, "egress.json"), M{"target": "policy:office"})
	if err := s.planPublic(p, snap, M{}, M{}); err == nil || err.Error() != publicStale {
		t.Fatal("stale egress", err)
	}
	gm(snap, "prefs")["AdvertiseRoutes"] = []string{"192.168.10.0/24"}
	if v, err := s.publicView(snap); err != nil || !gb(v, "drift") {
		t.Fatal(v, err)
	}
	snap["backend_state"] = "Stopped"
	if _, err := s.publicView(snap); err == nil {
		t.Fatal("accepted inactive profile")
	}
	cfg["owned"] = []string{"192.168.10.0/24"}
	writeTestJSON(t, path, cfg)
	if _, err := s.publicConfig(snap); err == nil || err.Error() != publicUnknown {
		t.Fatal("accepted corrupt ownership", err)
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.publicConfig(snap); err == nil || err.Error() != publicUnknown {
		t.Fatal("treated malformed file as empty", err)
	}
}

func TestProtectPublic(t *testing.T) {
	s, snap, cfg := publicFixture(t)
	for _, p := range []M{{"accept_dns": true}, {"routes": []any{"8.8.8.8/32", "10.1.0.0/16"}}} {
		if err := s.protectPublic(p, snap); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.protectPublic(M{"routes": []string{"192.168.10.0/24"}}, snap); err == nil || err.Error() != publicManaged {
		t.Fatal(err)
	}
	if err := s.protectPublic(M{"routes": []any{false}}, snap); err == nil || err.Error() != publicInvalid {
		t.Fatal(err)
	}
	cfg["pending"] = M{"before": publicLive(snap)}
	writeTestJSON(t, s.publicPath(snap), cfg)
	if err := s.protectPublic(M{"routes": publicLive(snap)}, snap); err == nil || err.Error() != publicUnknown {
		t.Fatal(err)
	}
}

func TestPublicChangeOwnershipAndRecovery(t *testing.T) {
	s, snap, cfg := publicFixture(t)
	live := publicLive(snap)
	if !slices.Equal(live, []string{"192.168.10.0/24", "8.8.8.8/32"}) {
		t.Fatal(live)
	}
	record, preview := M{}, M{}
	if err := s.publicChange(snap, []string{"one.test"}, []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")}, true, false, record, preview); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(strList(record["route_desired"]), []string{"1.1.1.1/32", "192.168.10.0/24"}) ||
		!slices.Equal(strList(gm(record, "route_after")["owned"]), []string{"1.1.1.1/32"}) ||
		!netEqual(readJSON(s.publicPath(snap)), cfg) || !slices.Equal(publicLive(snap), live) ||
		gs(preview, "message") != publicWarning || len(nativeMaps(preview["changes"])) != 3 {
		t.Fatal(record, preview)
	}
	args, _, err := setArgs(M{"routes": publicList(strList(record["route_desired"]))}, snap)
	if err != nil || len(args) != 1 || !strings.Contains(args[0], "0.0.0.0/0") || !strings.Contains(args[0], "::/0") || strings.Contains(args[0], "exit-node") {
		t.Fatal(args, err)
	}
	cfg["pending"] = M{"before": live, "after": record["route_desired"], "owned": gm(record, "route_after")["owned"]}
	writeTestJSON(t, s.publicPath(snap), cfg)
	for _, state := range []string{"before", "after", "ambiguous"} {
		if state == "after" {
			gm(snap, "prefs")["AdvertiseRoutes"] = record["route_desired"]
		}
		if state == "ambiguous" {
			gm(snap, "prefs")["AdvertiseRoutes"] = []string{"10.20.0.0/16"}
		}
		next := M{}
		err := s.publicChange(snap, []string{"one.test"}, nil, false, false, next, nil)
		if state == "ambiguous" {
			if err == nil || err.Error() != publicUnknown || len(next) != 0 {
				t.Fatal(state, next, err)
			}
		} else if err != nil || !slices.Equal(strList(next["route_desired"]), []string{"192.168.10.0/24"}) || gb(gm(next, "route_after"), "enabled") {
			t.Fatal(state, next, err)
		}
	}
}

func TestPublicChangeDegradedKeepsSavedNamesAndManualRoutes(t *testing.T) {
	s, snap, cfg := publicFixture(t)
	entries := []string{"one.test", "two.test", "1.1.1.1/32"}
	cfg["entries"] = entries
	cfg["owned"] = []string{"1.1.1.1/32", "8.8.8.8/32", "8.8.4.4/32"}
	writeTestJSON(t, s.publicPath(snap), cfg)
	gm(snap, "prefs")["AdvertiseRoutes"] = []string{"192.168.10.0/24", "8.8.8.8/32", "8.8.4.4/32", "1.1.1.1/32"}
	snap["exit_advertised"] = false
	next := M{}
	healthy := []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32"), netip.MustParsePrefix("8.8.4.4/32")}
	if err := s.publicChange(snap, entries, healthy, true, true, next, nil); err != nil {
		t.Fatal(err)
	}
	after := gm(next, "route_after")
	if !gb(after, "enabled") || !gb(after, "degraded") ||
		!slices.Equal(strList(after["entries"]), entries) ||
		!slices.Equal(strList(next["route_desired"]), []string{"1.1.1.1/32", "192.168.10.0/24", "8.8.4.4/32"}) {
		t.Fatal(next)
	}
	gm(snap, "prefs")["AdvertiseRoutes"] = next["route_desired"]
	writeTestJSON(t, s.publicPath(snap), after)
	view, err := s.publicView(snap)
	if err != nil || gb(view, "drift") || !gb(view, "degraded") {
		t.Fatal(view, err)
	}
	off := M{}
	if err := s.planPublic(M{"entries": entries, "enabled": false, "revision": view["revision"]}, snap, off, M{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(strList(off["route_desired"]), []string{"192.168.10.0/24"}) ||
		len(strList(gm(off, "route_after")["owned"])) != 0 || !netEqual(readJSON(s.publicPath(snap)), after) {
		t.Fatal("disabling a degraded group changed the manual list or committed during preview", off)
	}
}
