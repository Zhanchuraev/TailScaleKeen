package main

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"
)

func TestXkeenPublicationIndependent(t *testing.T) {
	s, snap, _ := publicFixture(t)
	view := M{"xkeen_import": M{"available": true, "ready": true, "entries": []string{"1.1.1.1/32", "one.test"}}}
	p := M{"revision": "r", "enabled": false, "entries": []string{"8.8.8.8/32"}, "xkeen": true, "xkeen_auto": true}
	settings, e := publicationSettings(p, view)
	if e != nil {
		t.Fatal(e)
	}
	inputs, e := publicationInputs(strList(p["entries"]), false, settings)
	if e != nil || !slices.Equal(inputs, []string{"1.1.1.1/32", "one.test"}) {
		t.Fatal(inputs, e)
	}
	record, preview := M{}, M{}
	if err := s.publicChange(snap, strList(p["entries"]), []netip.Prefix{netip.MustParsePrefix("1.1.1.1/32")}, false, false, record, preview); err != nil {
		t.Fatal(err)
	}
	previewXkeen(view, settings, record, preview)
	changes := preview["changes"].([]M)
	if len(changes) != 6 || !netEqual(changes[5]["after"], inputs) || !netEqual(record["route_desired"], []string{"1.1.1.1/32", "192.168.10.0/24"}) {
		t.Fatal(preview)
	}
	after := gm(record, "route_after")
	if gb(after, "enabled") || !gb(after, "xkeen_auto") || !netEqual(after["entries"], p["entries"]) {
		t.Fatal(after)
	}
	writeTestJSON(t, s.publicPath(snap), after)
	if !s.usesXkeenPublication() {
		t.Fatal("missing policy lock")
	}
	cfg, e := s.publicConfig(snap)
	if e != nil || !netEqual(cfg, after) {
		t.Fatal(e, cfg)
	}
	cfg["xkeen_saved"] = []string{"0.0.0.0/0"}
	writeTestJSON(t, s.publicPath(snap), cfg)
	if _, e := s.publicConfig(snap); e == nil {
		t.Fatal("corrupt import")
	}
	writeTestJSON(t, s.publicPath(snap), M{"pending": M{"xkeen": true}})
	if !s.usesXkeenPublication() {
		t.Fatal("pending switch not guarded")
	}
}

func TestXkeenPublicationRefresh(t *testing.T) {
	cfg := M{"enabled": true, "entries": []string{"one.test"}, "xkeen": true, "xkeen_auto": false, "xkeen_saved": []string{"8.8.8.8/32"}}
	imp := M{"ready": true, "available": true, "entries": []string{"one.test", "1.1.1.1/32"}}
	got, next, bad := refreshPublication(cfg, imp)
	if bad || !slices.Equal(got, []string{"one.test", "8.8.8.8/32"}) {
		t.Fatal(got, next)
	}
	cfg["xkeen_auto"] = true
	got, next, bad = refreshPublication(cfg, imp)
	if bad || !netEqual(next["xkeen_saved"], imp["entries"]) || !netEqual(got, imp["entries"]) {
		t.Fatal(got, next)
	}
	many := []string{}
	for i := range 32 {
		many = append(many, fmt.Sprintf("host-%d.test", i))
	}
	for _, badImport := range []M{nil, {"ready": true, "available": false}, {"ready": true, "available": true, "entries": []string{}}, {"ready": true, "available": true, "entries": many}} {
		got, next, bad = refreshPublication(cfg, badImport)
		if !bad || !slices.Equal(got, []string{"one.test"}) || !netEqual(next["xkeen_saved"], cfg["xkeen_saved"]) {
			t.Fatal(got, next)
		}
	}
	cfg["enabled"] = false
	got, _, bad = refreshPublication(cfg, nil)
	if !bad || len(got) != 0 {
		t.Fatal(got)
	}
}

func TestXkeenPublicationValidation(t *testing.T) {
	v := M{"xkeen": true}
	p := M{"enabled": false, "entries": []string{}, "revision": "r"}
	if _, err := publicationSettings(p, v); err == nil {
		t.Fatal("old form overwrote settings")
	}
	if settings, err := publicationSettings(p, nil); err != nil || settings != nil {
		t.Fatal("legacy form")
	}
	p["xkeen"], p["xkeen_auto"] = false, false
	if _, e := publicationSettings(p, v); e != nil {
		t.Fatal("cannot disable", e)
	}
	p["xkeen_auto"] = true
	if _, e := publicationSettings(p, v); e == nil {
		t.Fatal("auto without source")
	}
	p["xkeen"] = true
	if _, e := publicationSettings(p, v); e == nil {
		t.Fatal("missing policy")
	}
	v["xkeen_import"] = M{"ready": true, "available": true, "entries": []string{"8.8.8.8/32"}}
	p["xkeen_saved"] = []string{"9.9.9.9/32"}
	if _, e := publicationSettings(p, v); e == nil {
		t.Fatal("browser supplied snapshot")
	}
	lookup := func(_ context.Context, _, name string) ([]netip.Addr, error) {
		if name == "one.test." {
			return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("9.9.9.9")}, nil
	}
	if _, _, e := previewPublication([]string{"one.test"}, nil, false, lookup); e == nil {
		t.Fatal("empty DNS preview")
	}
	if _, _, e := previewPublication([]string{"one.test", "two.test"}, []string{"one.test"}, true, lookup); e == nil {
		t.Fatal("accepted failed manual name")
	}
	targets, bad, e := previewPublication([]string{"1.1.1.1/32", "one.test", "two.test"}, []string{"one.test"}, false, lookup)
	if !bad || e != nil || len(targets) != 2 || targets[1].String() != "9.9.9.9/32" {
		t.Fatal(targets, bad, e)
	}
}
