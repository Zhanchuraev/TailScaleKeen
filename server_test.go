package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeTestJSON(t *testing.T, path string, data M) {
	t.Helper()
	if err := writeJSON(path, data); err != nil {
		t.Fatal(err)
	}
}
func testPanel(t *testing.T) *App {
	t.Helper()
	state := t.TempDir()
	writeTestJSON(t, filepath.Join(state, "config.json"), M{"port": 8092})
	svc := NewService(state)
	// Router tests must never call tools on the host or modify real policy.
	svc.ts.bin = filepath.Join(state, "no-client-installed")
	app, err := NewApp(state, svc)
	if err != nil {
		t.Fatal(err)
	}
	return app
}
func panelRequest(a *App, method, path string, body M, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(jsonBytes(body))
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	return w
}
func TestAccountMigrationAndProtectedEndpoints(t *testing.T) {
	app := testPanel(t)
	// Known PBKDF2-HMAC-SHA256 record produced by the old format.
	digest := "pbkdf2:sha256:100000$fixture$a08e70c6fdbce17ce889ac637e1a35a959b588ab7d0f922c0318f2c37f64ee53"
	writeTestJSON(t, app.acc.path, M{"username": "Тест", "password_hash": digest})
	w := panelRequest(app, "GET", "/api/session", nil, nil, "")
	var session M
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || !gb(session, "configured") {
		t.Fatal("session", w.Code)
	}
	guest := w.Result().Cookies()[0]
	fields := M{"username": "Тест", "password": "пароль-legacy"}
	if panelRequest(app, "POST", "/api/login", fields, guest, "").Code != 403 {
		t.Fatal("login accepted missing CSRF")
	}
	w = panelRequest(app, "POST", "/api/login", fields, guest, gs(session, "csrf"))
	if w.Code != 200 {
		t.Fatal("login", w.Code)
	}
	admin := w.Result().Cookies()[0]
	for _, endpoint := range []string{"/api/actions/plan", "/api/client-tools"} {
		if result := panelRequest(app, "POST", endpoint, M{"kind": "dns"}, admin, ""); result.Code != http.StatusForbidden {
			t.Fatalf("%s without CSRF returned %d", endpoint, result.Code)
		}
	}
	for _, path := range []string{"/api/routing", "/api/serve", "/api/native", "/api/device-egress", "/api/app-connector", "/api/site-routes", "/api/public-routes", "/api/egress", "/api/updates", "/api/update-notices", "/api/uninstall-plan", "/api/lan-devices", "/api/lan-segments", "/api/jobs", "/api/backups", "/api/panel-settings"} {
		if panelRequest(app, "GET", path, nil, guest, "").Code != 401 {
			t.Fatalf("%s accepted old session", path)
		}
	}
	if panelRequest(app, "GET", "/api/dashboard", nil, admin, "").Code != 200 {
		t.Fatal("dashboard")
	}
	writeTestJSON(t, app.acc.path, M{"username": "Тест", "password_hash": "externally-reset"})
	if panelRequest(app, "GET", "/api/dashboard", nil, admin, "").Code != 401 {
		t.Fatal("session survived SSH reset")
	}
}
func TestCorruptAccountCannotBeClaimed(t *testing.T) {
	app := testPanel(t)
	if err := os.WriteFile(app.acc.path, []byte("{broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if panelRequest(app, "GET", "/api/session", nil, nil, "").Code != 503 {
		t.Fatal("corrupt record appeared unconfigured")
	}
	err := app.acc.setup(M{"username": "x", "password": "secret123", "password_confirm": "secret123"})
	if e, ok := asError(err); !ok || e.Status != 503 {
		t.Fatal("setup must fail closed", err)
	}
	if data, _ := os.ReadFile(app.acc.path); string(data) != "{broken" {
		t.Fatal("overwrote existing account")
	}
}
func TestPublicUpdateReceipt(t *testing.T) {
	app := testPanel(t)
	id := strings.Repeat("a", 24)
	data := M{"id": id, "state": "done", "version": "1.2.0", "token": "private", "message": "private", "worker_pid": 123}
	writeTestJSON(t, filepath.Join(app.state, "panel-update", "transaction.json"), data)
	w := panelRequest(app, "GET", "/api/session?update_id="+id, nil, nil, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), id) || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "worker_pid") {
		t.Fatal("receipt", w.Code)
	}
	if r := app.svc.publicUpdate(url.Values{"update_id": {"../config"}}); len(r) > 0 {
		t.Fatal("invalid transaction disclosed")
	}
	writeTestJSON(t, filepath.Join(app.state, "panel-update", "transaction.json"), M{"id": strings.Repeat("b", 24), "state": "installing"})
	writeTestJSON(t, filepath.Join(app.state, "jobs", id+".json"), M{"id": id, "panel_update_version": "1.2.0", "panel_update_receipt": data})
	if gs(app.svc.publicUpdate(url.Values{"update_id": {id}}), "state") != "done" {
		t.Fatal("missing archived receipt")
	}
	tok, session := app.createSession("")
	w = panelRequest(app, "POST", "/api/setup", M{}, &http.Cookie{Name: "ts_panel", Value: tok}, session.csrf)
	if w.Code != 409 {
		t.Fatal("setup during update", w.Code)
	}
}
func TestDashboardLANAndLock(t *testing.T) {
	app := testPanel(t)
	policy := M{"mode": "selected", "bridges": []string{"br0", "br2"}, "devices": []string{}, "subnets": []string{"192.0.2.0/24"}, "grants": M{}}
	writeTestJSON(t, filepath.Join(app.state, "lan-access.json"), policy)
	snap, err := app.svc.dashboard()
	if err != nil || gs(snap, "lan_access_revision") != policyRevision(policy) || gs(gm(snap, "lan_access"), "mode") != "selected" || gs(snap, "panel_version") != Version {
		t.Fatal("dashboard shape", err)
	}
	if err := withOpLock(app.state, func() error {
		_, _, err := app.login("local", "username", "password")
		if e, ok := asError(err); !ok || e.Status != 409 {
			t.Fatal("lost cross-process lock", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := app.svc.apply(strings.Repeat("0", 32)); err == nil {
		t.Fatal("unknown plan executed")
	}
}
func TestVerifiedPortChange(t *testing.T) {
	a := testPanel(t)
	p := &Ports{app: a, bind: "127.0.0.1", timeout: time.Minute}
	a.ports = p
	if err := p.start(0); err != nil {
		t.Fatal(err)
	}
	defer p.close()
	c, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	candidate := c.Addr().(*net.TCPAddr).Port
	c.Close()
	next, err := p.begin(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.confirm(gs(next, "id"), p.current); err == nil {
		t.Fatal("old port confirmed change")
	}
	writeTestJSON(t, a.acc.path, M{"username": "test", "password_hash": "test-revision"})
	tok, session := a.createSession("test")
	req, _ := http.NewRequest("POST", "http://127.0.0.1:"+strconv.Itoa(candidate)+"/api/panel-port/confirm", bytes.NewReader(jsonBytes(M{"id": next["id"]})))
	req.AddCookie(&http.Cookie{Name: "ts_panel", Value: tok})
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", session.csrf)
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || readJSON(filepath.Join(a.state, "config.json"))["port"] != float64(candidate) {
		t.Fatal("new listener confirmation", resp.StatusCode)
	}
}

func TestPanelPrivacyHeaders(t *testing.T) {
	app := testPanel(t)
	for _, path := range []string{"/", "/api/session", "/static/app.js", "/static/serve.js", "/static/client_extra.js", "/static/profiles.js", "/static/routing.css", "/static/routing.js", "/static/publication.js", "/static/wake.js", "/static/search.js", "/static/traffic.js", "/static/traffic.css"} {
		res := panelRequest(app, http.MethodGet, path, nil, nil, "")
		if res.Code != http.StatusOK {
			t.Fatalf("%s returned %d", path, res.Code)
		}
		for key, want := range map[string]string{
			"Referrer-Policy":        "same-origin",
			"Permissions-Policy":     "camera=(), microphone=(), geolocation=()",
			"X-Frame-Options":        "DENY",
			"X-Content-Type-Options": "nosniff",
		} {
			if actual := res.Header().Get(key); actual != want {
				t.Errorf("%s %s=%q, want %q", path, key, actual, want)
			}
		}
		if path == "/api/session" && res.Header().Get("Cache-Control") != "no-store" {
			t.Error("session response must not be stored")
		}
	}
}
