package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNoticeChecksShareResultsAndRetryFailures(t *testing.T) {
	var c releaseCache
	var calls atomic.Int32
	fetch := func() (M, error) {
		calls.Add(1)
		return M{"current": "1.0.0", "latest": "1.1.0", "available": true, "checked_at": time.Now().Unix()}, nil
	}
	var wait sync.WaitGroup
	for i := 0; i < 10; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := c.check(clientFileState{}, true, fetch); err != nil {
				t.Error(err)
			}
		}()
	}
	wait.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatal("duplicate checks", n)
	}
	failure := func() (M, error) {
		calls.Add(1)
		return nil, errors.New("provider unavailable")
	}
	c.attempted = time.Now().Add(-16 * time.Minute)
	for range 2 {
		notice := releaseNotice(c.check(clientFileState{}, false, failure))
		if gs(notice, "status") != "stale" || notice["latest"] != "1.1.0" || gb(notice, "available") {
			t.Fatal("unverified release advertised", notice)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("failed check was requested %d times", n-1)
	}
	c.lastOK = time.Now().Add(-25 * time.Hour)
	if notice := releaseNotice(c.check(clientFileState{}, false, failure)); notice["status"] != "error" || notice["latest"] != "" {
		t.Fatal("expired release leaked", notice)
	}
	c.attempted = time.Now().Add(-2 * time.Minute)
	if notice := releaseNotice(c.check(clientFileState{}, false, fetch)); notice["status"] != "ok" || !gb(notice, "available") {
		t.Fatal("failed to recover", notice)
	}
}

func TestUpdateNoticesKeepProvidersIndependent(t *testing.T) {
	app := testPanel(t)
	writeTestJSON(t, app.acc.path, M{"username": "demo", "password_hash": "fixture"})
	panel := &app.svc.panelReleases
	client := &app.svc.clientReleases
	panel.check(clientFileState{}, false, func() (M, error) {
		return M{"current": "1.0.0", "latest": "2.0.0", "available": true}, nil
	})
	client.check(installedClientFiles(app.svc.ts.bin), false, func() (M, error) {
		return nil, errors.New("unavailable")
	})
	token, _ := app.createSession("demo")
	r := panelRequest(app, "GET", "/api/update-notices", nil, &http.Cookie{Name: "ts_panel", Value: token}, "")
	var out M
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &out) != nil || gm(out, "panel")["available"] != true || gm(out, "client")["status"] != "error" {
		t.Fatal("lost partial result", r.Code, r.Body.String())
	}
}

func TestExternalClientReplacementInvalidatesNotices(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tailscale")
	var c releaseCache
	current := "1.0.0"
	fetch := func() (M, error) { return M{"current": current}, nil }
	c.check(installedClientFiles(path), false, fetch)
	if err := os.WriteFile(path, []byte("new binary"), 0600); err != nil {
		t.Fatal(err)
	}
	current = "2.0.0"
	if got, _ := c.check(installedClientFiles(path), false, fetch); got["current"] != current {
		t.Fatal("client install did not invalidate", got)
	}
}

func TestClientStableNeverDowngrades(t *testing.T) {
	for _, tc := range []struct {
		cli, daemon, running string
		want                 bool
	}{
		{"1.10.0", "1.10.0", "1.10.0", false},
		{"1.9.9", "1.9.9", "1.9.9", true},
		{"1.10.0", "1.9.9", "", true},
		{"1.10.0", "1.10.0", "1.9.9", true},
		{"1.11.0", "1.9.9", "1.9.9", false},
		{"1.9.9", "1.11.0", "", false},
		{"1.9.9", "1.9.9", "1.11.0", false},
	} {
		if got := clientNeedsUpdate("1.10.0", tc.cli, tc.daemon, tc.running); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
}

func TestAWGNoticeKeepsRevisionAndNeverOffersCachedInstall(t *testing.T) {
	info := M{"channel": "awg", "current": "v1.106.4-r1", "latest": awgTag, "available": true}
	fresh := releaseNotice(info, nil)
	if !gb(fresh, "available") || gs(fresh, "channel") != "awg" || gs(fresh, "latest") != awgTag {
		t.Fatal(fresh)
	}
	stale := releaseNotice(info, errors.New("offline"))
	if gb(stale, "available") || gs(stale, "channel") != "awg" || gs(stale, "status") != "stale" {
		t.Fatal(stale)
	}
	info["blocked"], info["available"] = true, false
	if limited := releaseNotice(info, nil); !gb(limited, "blocked") || gb(limited, "available") {
		t.Fatal(limited)
	}
}
