package main

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestPublicationDNSOnlyShowsCurrentConfiguredNames(t *testing.T) {
	d := publicationDNS{}
	answers := publicAnswers{}
	calls := 0
	check := answers.watch([]string{"video.test", "missing.test", "local.test"}, func(_ context.Context, _, name string) ([]netip.Addr, error) {
		calls++
		if name == "video.test." || name == "missing.test." && calls > 4 {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		if name == "local.test." {
			return []netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil
		}
		return nil, context.DeadlineExceeded
	})
	for _, host := range []string{"video.test.", "missing.test.", "private-proxy.test.", "local.test."} {
		_, _ = check(context.Background(), "ip4", host)
	}
	cfg := M{"realm": "first", "enabled": true}
	d.update(cfg, answers)
	v := M{}
	d.include(cfg, v)
	if calls != 4 || v["dns_checked"] != 3 || !slices.Equal(strList(v["dns_missing"]), []string{"local.test", "missing.test"}) {
		t.Fatal(v, calls)
	}
	if ips := v["dns_addresses"].(map[string][]string); len(ips) != 3 || !slices.Equal(ips["video.test"], []string{"1.1.1.1"}) || len(ips["local.test"]) != 0 {
		t.Fatal(ips)
	}
	for _, other := range []M{{"realm": "second", "enabled": true}, {"realm": "first", "enabled": false}} {
		view := M{}
		d.include(other, view)
		if len(view) != 0 {
			t.Fatal("stale DNS results", view)
		}
	}
	_, _ = check(context.Background(), "ip4", "missing.test.")
	d.update(cfg, answers)
	d.include(cfg, v)
	if !slices.Equal(strList(v["dns_missing"]), []string{"local.test"}) || calls != 5 {
		t.Fatal(v)
	}
	d.at = time.Now().Add(-3 * time.Minute)
	v = M{}
	d.include(cfg, v)
	if len(v) != 0 {
		t.Fatal("expired", v)
	}
}
