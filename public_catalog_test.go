package main

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

func TestCatalogStrictProjectionAndCapacity(t *testing.T) {
	names := func(n int) []string {
		hosts := make([]string, n)
		for i := range hosts {
			hosts[i] = fmt.Sprintf("video-%d.example.org", i)
		}
		return hosts
	}
	row := func(name string, on bool, n int) M {
		return M{"name": name, "kind": "dns", "enabled": on, "entries": names(n)}
	}
	ip := M{"kind": "ipv4", "enabled": true, "name": "DNS", "entries": []string{"1.1.1.1/32"}}
	valid := []any{ip, row("Video", true, 63), row("Extra", true, 3), row("Disabled", false, 957)}
	got, err := catalogProjection(valid)
	if err != nil || len(got) != 64 || got[0] != "1.1.1.1/32" || got[63] != "video-62.example.org" {
		t.Fatal(len(got), err)
	}
	for _, bad := range []any{
		nil, M{}, []any{nil}, []any{ip, ip}, []any{row("too many", true, 65)}, []any{row("overflow", false, 1025)},
		[]any{row("", false, 1)}, []any{row("video", false, 1), row("Video", true, 4)}, []any{row("hidden\u202e", false, 1)},
		[]any{M{"kind": "dns", "enabled": false, "name": "x", "entries": []string{"*.example.org"}}},
		[]any{M{"kind": "dns", "enabled": true, "name": "x", "entries": []string{"8.8.8.8"}}},
		[]any{M{"kind": "dns", "enabled": "false", "name": "x", "entries": []string{"video.example.org"}}},
		[]any{M{"kind": "ipv4", "enabled": false, "name": "", "entries": []string{"0.0.0.0/0"}}},
		[]any{M{"kind": "ipv4", "enabled": true, "name": "", "entries": []string{"10.0.0.0/24"}}},
		[]any{M{"kind": "ipv4", "enabled": true, "name": "", "entries": []string{"1.1.1.1/32"}, "gateway": "fake"}},
	} {
		if _, err := catalogProjection(bad); err == nil {
			t.Fatal("accepted invalid catalogue")
		}
	}
	for _, p := range []M{
		{"catalog": valid, "entries": got[1:], "enabled": true},
		{"catalog": valid, "entries": got, "enabled": false},
		{"catalog": []any{}, "entries": []string{"8.8.8.8/32"}, "enabled": true},
	} {
		if _, e := catalogEntries(p); e == nil {
			t.Fatal("mismatched payload")
		}
	}
}

func TestCatalogPlanAndRefreshPreserveUnmanagedRoutes(t *testing.T) {
	s, snap, cfg := publicFixture(t)
	v, err := s.publicView(snap)
	if err != nil || v["catalog"] != nil || !slices.Equal(strList(v["live"]), publicLive(snap)) {
		t.Fatal(v, err)
	}
	rows := []any{M{"kind": "dns", "name": "Video", "entries": []any{"video.example.org"}, "enabled": false}}
	params := M{"catalog": rows, "enabled": false, "entries": []string{}, "revision": v["revision"]}
	record, preview := M{}, M{}
	if err = s.planPublic(params, snap, record, preview); err != nil {
		t.Fatal(err)
	}
	if !netEqual(preview["catalog"], rows) || len(preview["changes"].([]M)) != 4 ||
		!slices.Equal(strList(record["route_desired"]), []string{"192.168.10.0/24"}) ||
		!netEqual(readJSON(s.publicPath(snap)), cfg) {
		t.Fatal("unsafe or incomplete preview", preview)
	}
	// A periodic DNS change must not drop disabled records.
	rows = append(rows, M{"kind": "dns", "name": "Current", "entries": []string{"one.test"}, "enabled": true})
	cfg["catalog"] = rows
	writeTestJSON(t, s.publicPath(snap), cfg)
	v, err = s.publicView(snap)
	if err != nil || !netEqual(v["catalog"], rows) {
		t.Fatal(v, err)
	}
	delete(params, "catalog")
	params["revision"] = v["revision"]
	if err = s.planPublic(params, snap, M{}, M{}); err == nil || err.Error() != publicStale {
		t.Fatal("legacy overwrite", err)
	}
	if err = s.publicChange(snap, []string{"one.test"}, []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")}, true, false, record, nil); err != nil {
		t.Fatal(err)
	}
	after := gm(record, "route_after")
	if !netEqual(after["catalog"], rows) || !slices.Equal(strList(after["owned"]), []string{"1.1.1.1/32"}) {
		t.Fatal(after)
	}
	cfg["entries"] = []string{"different.test"}
	writeTestJSON(t, s.publicPath(snap), cfg)
	if _, err = s.publicView(snap); err == nil {
		t.Fatal("accepted divergent projection")
	}
}
