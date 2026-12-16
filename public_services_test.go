package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func serviceFixture() (M, M) {
	view := serviceFields(nil)
	view["service_ready"] = true
	view["catalog"] = []M{{"id": "discord", "entries": []string{"b.test", "a.test"}}, {"id": "youtube", "entries": []string{"a.test", "c.test"}}}
	p := M{"services": []string{"discord", "youtube"}, "exclusions": []string{"One.Test.", "8.8.8.8"}, "limit": float64(32), "revision": "r", "enabled": true, "xkeen": false, "xkeen_auto": false, "entries": []string{}}
	return view, p
}
func TestServiceSelection(t *testing.T) {
	view, p := serviceFixture()
	cfg, e := selectedServices(p, view)
	if e != nil || !validServiceConfig(cfg) || !netEqual(cfg["service_entries"], []string{"a.test", "b.test", "c.test"}) || !netEqual(cfg["exclusions"], []string{"one.test", "8.8.8.8/32"}) {
		t.Fatal(cfg, e)
	}
	old := pick(p, []string{"enabled", "entries", "revision", "xkeen", "xkeen_auto"})
	if _, e := selectedServices(old, cfg); e == nil {
		t.Fatal("old form overwrote selection")
	}
	for k, items := range map[string][]any{"services": {[]string{"discord", "discord"}, []string{"youtube", "discord"}, []string{"unknown"}, []string{"happ"}, []string{"youtube.com"}, true}, "exclusions": {[]string{"192.168.11.0/24"}, []string{"*.example.com"}, 123}, "limit": {0, 63, 2.4, "32"}, "xkeen": {true}} {
		for _, item := range items {
			_, p := serviceFixture()
			p[k] = item
			if _, err := selectedServices(p, view); err == nil {
				t.Fatalf("accepted %v / %v", k, item)
			}
		}
	}
	if _, e := selectedServices(p, cfg); e == nil {
		t.Fatal("accepted inactive service")
	}
	p["enabled"] = false
	if got, e := selectedServices(p, cfg); e != nil || !netEqual(got, cfg) {
		t.Fatal(got, e)
	}
	if len(withServicePresets(nil)) != 7 {
		t.Fatal("templates")
	}
	for _, preset := range withServicePresets(nativeMaps(view["catalog"])) {
		id := gs(preset, "id")
		if !serviceID.MatchString(id) || id == "preset-discord" || id == "preset-youtube" {
			t.Fatalf("template %s", id)
		}
	}
}
func TestServiceDisableAndLock(t *testing.T) {
	s, snap, cfg := publicFixture(t)
	view, p := serviceFixture()
	selected, _ := selectedServices(p, view)
	for k, v := range selected {
		cfg[k] = v
	}
	writeTestJSON(t, s.publicPath(snap), cfg)
	if !s.usesSelectedServices() {
		t.Fatal("missing policy lock")
	}
	v, e := s.publicView(snap)
	if e != nil {
		t.Fatal(e)
	}
	p["enabled"] = false
	p["revision"] = v["revision"]
	record, preview := M{}, M{}
	if e := s.planPublic(p, snap, record, preview); e != nil {
		t.Fatal(e)
	}
	changes := preview["changes"].([]M)
	if len(changes) != 10 || !netEqual(changes[7]["after"], selected["service_entries"]) || !netEqual(changes[2]["after"], []string{"192.168.10.0/24"}) {
		t.Fatal(changes)
	}
	after := gm(record, "route_after")
	if !validServiceConfig(after) {
		t.Fatal("invalid result")
	}
	writeTestJSON(t, s.publicPath(snap), after)
	if s.usesSelectedServices() {
		t.Fatal("disabled lock")
	}
	after["pending"] = M{"selected": true}
	writeTestJSON(t, s.publicPath(snap), after)
	if !s.usesSelectedServices() {
		t.Fatal("in-flight policy not protected")
	}
}
func TestServiceRefreshPinned(t *testing.T) {
	imp, p := serviceFixture()
	cfg, _ := selectedServices(p, imp)
	if names, bad := selectionNames(cfg, imp); bad || len(names) != 3 {
		t.Fatal(names, bad)
	}
	imp["catalog"] = []M{{"id": "youtube", "entries": []string{"c.test", "new.test"}}}
	if names, bad := selectionNames(cfg, imp); !bad || !slices.Equal(names, []string{"c.test"}) {
		t.Fatal(names, bad)
	}
	imp["service_ready"] = false
	if names, bad := selectionNames(cfg, imp); !bad || len(names) != 0 {
		t.Fatal(names, bad)
	}
}
func TestServiceProtectionAndRefresh(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "04_outbounds.json")
	body := "{\"outbounds\":[{\"settings\":{/* comment */\"vnext\":[{\"address\":\"proxy.test\"}],\"servers\":[{\"address\":\"1.0.0.1\"}]}}]}"
	if e := os.WriteFile(file, []byte(body), 0600); e != nil {
		t.Fatal(e)
	}
	servers, e := outboundNames(dir, true)
	if e != nil || len(servers) != 2 {
		t.Fatal(e, servers)
	}
	lookup := func(_ context.Context, network, name string) ([]netip.Addr, error) {
		d := map[string][]string{"proxy.test.": {"2.2.2.2"}, "control.test.": {"3.3.3.3"}, "service.test.": {"8.8.8.8", "8.8.4.4", "2.2.2.2", "3.3.3.3", "1.0.0.1", "1.1.1.1", "9.9.9.9"}, "unsafe.test.": {"127.0.0.1", "8.8.8.8"}}
		if name == "skip.test." || network != "ip4" {
			t.Fatal("unexpected DNS", name)
		}
		var out []netip.Addr
		for _, s := range d[name] {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
	snap := M{"prefs": M{"ControlURL": "https://control.test:8443"}, "peers": []M{{"CurAddr": "1.1.1.1:41641"}}}
	guard, e := protectedEndpoints(context.Background(), snap, servers, lookup)
	if e != nil || len(guard) != 4 {
		t.Fatal(e, guard)
	}
	cfg := M{"limit": 2, "exclusions": []string{"skip.test", "9.9.9.0/24"}, "owned": []string{"8.8.8.8/32"}}
	names := []string{"skip.test", "service.test", "unsafe.test", "missing.test"}
	out, bad, e := resolveSelected([]string{"1.0.0.0/24"}, names, cfg, guard, lookup, false)
	if !bad || e != nil || !slices.Equal(out, []netip.Prefix{netip.MustParsePrefix("8.8.4.4/32"), netip.MustParsePrefix("8.8.8.8/32")}) {
		t.Fatal(e, bad, out)
	}
	cfg["limit"] = 1
	if _, _, e := resolveSelected(nil, names, cfg, guard, lookup, false); e == nil || e.Error() != serviceLimit {
		t.Fatal(e)
	}
	if out, bad, e := resolveSelected(nil, names, cfg, guard, lookup, true); !bad || e != nil || len(out) != 1 || out[0].String() != "8.8.8.8/32" {
		t.Fatal(e, bad, out)
	}
	if _, _, e := resolveSelected([]string{"2.2.2.0/24"}, nil, cfg, guard, lookup, false); e == nil || e.Error() != serviceConflict {
		t.Fatal(e)
	}
	if _, _, e := resolveSelected([]string{"missing.test"}, names, cfg, guard, lookup, false); e == nil || e.Error() != publicDNS {
		t.Fatal(e)
	}
	if _, e := protectedEndpoints(context.Background(), snap, []string{"missing.test"}, lookup); e == nil {
		t.Fatal("unresolved management endpoint")
	}
	if e := os.WriteFile(file, []byte("malformed"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := outboundNames(dir, true); e == nil {
		t.Fatal("malformed config")
	}
}

func TestServiceReload(t *testing.T) {
	ready, p := serviceFixture()
	cfg, _ := selectedServices(p, ready)
	empty := M{"service_ready": false}
	incomplete := M{"service_ready": true, "catalog": []M{{"id": "discord", "entries": []string{"a.test"}}}}
	for _, test := range []struct {
		states    []M
		calls     int
		remaining int
	}{
		{[]M{ready}, 1, 3},
		{[]M{empty, empty, incomplete, ready}, 4, 3},
		{[]M{empty, empty, empty, empty}, 4, 0},
		{[]M{incomplete, incomplete, incomplete, incomplete}, 4, 1},
	} {
		calls := 0
		got, e := stableServiceImport(context.Background(), cfg, func() M { calls++; return test.states[calls-1] }, []time.Duration{0, 0, 0})
		names, _ := selectionNames(cfg, got)
		if e != nil || calls != test.calls || len(names) != test.remaining {
			t.Fatal(e, calls, names)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, e := stableServiceImport(ctx, cfg, func() M { cancel(); return empty }, []time.Duration{time.Minute}); e != context.Canceled {
		t.Fatal(e)
	}
}
