package main

import (
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMonitorSampleCoalesces(t *testing.T) {
	var cache monitorSample
	var calls atomic.Int32
	collect := func() M { return M{"id": calls.Add(1)} }
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() { cache.read("a", time.Minute, collect) })
	}
	wg.Wait()
	if calls.Load() != 1 || cache.last("a") == nil || cache.last("b") != nil {
		t.Fatal("cache scope or deduplication")
	}
	cache.read("b", time.Minute, collect)
	cache.at = time.Now().Add(-6 * time.Minute)
	if cache.last("b") != nil {
		t.Fatal("stale observation")
	}
	cache.read("b", time.Minute, collect)
	if calls.Load() != 3 {
		t.Fatal("did not refresh")
	}
}

func TestMonitorEpoch(t *testing.T) {
	snap := M{"self": M{"ID": "self"}, "prefs": M{"ControlURL": "https://private.example"}}
	key := monitorEpoch(snap)
	snap["updated_at"] = time.Now().Unix()
	if monitorEpoch(snap) != key {
		t.Fatal("timestamp changed cache key")
	}
	gm(snap, "prefs")["ControlURL"] = "https://another.example"
	if monitorEpoch(snap) == key {
		t.Fatal("different networks share a key")
	}
}

func TestMonitorAccessAndPassiveSnapshot(t *testing.T) {
	app := testPanel(t)
	if w := panelRequest(app, "GET", "/api/monitor", nil, nil, ""); w.Code != 401 {
		t.Fatalf("guest %d", w.Code)
	}
	writeTestJSON(t, app.acc.path, M{"username": "fixture", "password_hash": "fixture"})
	token, sess := app.createSession("fixture")
	cookie := &http.Cookie{Name: "ts_panel", Value: token}
	const endpoint = "/api/monitor/check"
	if w := panelRequest(app, "POST", endpoint, M{}, cookie, ""); w.Code != 403 {
		t.Fatalf("csrf %d", w.Code)
	}
	if w := panelRequest(app, "POST", endpoint, M{"target": "https://example.org"}, cookie, sess.csrf); w.Code != 400 {
		t.Fatalf("unexpected target %d", w.Code)
	}
	snap := M{"self": M{"ID": "test-node"}, "prefs": M{"ControlURL": "https://private.example"}, "peers": []M{}}
	key := monitorEpoch(snap)
	app.svc.ts.cache = snap
	app.svc.ts.cached = time.Now()
	app.svc.monitor.passive.read(key, time.Minute, func() M { return M{"routing": M{"complete": true}} })
	w := panelRequest(app, "GET", "/api/monitor", nil, cookie, "")
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, key) || strings.Contains(body, "private.example") || app.svc.monitor.active.last(key) != nil {
		t.Fatalf("passive read %d %q", w.Code, body)
	}
	app.svc.monitor.active.read(key, time.Minute, func() M { return M{"dns": "ok"} })
	if w = panelRequest(app, "POST", endpoint, M{}, cookie, sess.csrf); w.Code != 200 || !strings.Contains(w.Body.String(), `"dns"`) {
		t.Fatalf("manual %d", w.Code)
	}
}
