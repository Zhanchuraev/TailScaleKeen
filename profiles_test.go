package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProfileStrictList(t *testing.T) {
	for _, raw := range []string{
		`null`, `{}`, `not-json`, `[{"nickname":"Office"}]`,
		`[{"id":"--help"}]`, `[{"id":"remove"}]`, `[{"id":"a001"},{"id":"a001"}]`,
		`[{"id":"a001","selected":true},{"id":"a002","selected":true}]`,
	} {
		if _, e := parseProfiles(raw); e == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if rows, e := parseProfiles("[]"); e != nil || len(rows) != 0 || rows == nil {
		t.Fatal(rows, e)
	}
	rows, e := parseProfiles(`[{"id":"a002","nickname":"Office","saved":{"server":"injected"}},{"id":"a001","nickname":"Office","selected":true,"private_key":"hidden"}]`)
	if e != nil || len(rows) != 2 || selectedID(rows) != "a001" || rows[0].ID != "a001" || rows[1].Saved != nil || strings.Contains(string(jsonBytes(rows)), "hidden") {
		t.Fatal(rows, e)
	}
}

func TestProfileSwitchReadback(t *testing.T) {
	a := loginProfile{ID: "a001", Account: "test@example.org", Selected: true}
	b := loginProfile{ID: "b002", Account: "other@example.org", Saved: M{"server": "https://control.example"}}
	before := []loginProfile{a, b}
	b.Selected = true
	cur := M{"prefs": M{"ControlURL": "https://control.example/"}, "self": M{"ID": "other"}, "backend_state": "Running", "online": true}
	verify := func() (M, error) { return verifySwitched(before, []loginProfile{b}, "b002", cur) }
	if m, e := verify(); e != nil || gb(m, "needs_login") {
		t.Fatal(m, e)
	}
	b.Account = "reused@example.org"
	if _, e := verify(); e == nil {
		t.Error("accepted reused id")
	}
	b.Account = "other@example.org"
	for _, state := range []string{"NeedsLogin", "NeedsMachineAuth"} {
		cur["backend_state"] = state
		if m, e := verify(); e != nil || !gb(m, "needs_login") {
			t.Fatal(state, m, e)
		}
	}
	cur["backend_state"] = "Starting"
	if _, e := verify(); e == nil {
		t.Error("starting is not ready")
	}
	cur["backend_state"] = "Running"
	cur["online"] = false
	if _, e := verify(); e == nil {
		t.Error("offline is not ready")
	}
	cur["online"] = true
	cur["prefs"] = M{"ControlURL": "https://other.example"}
	if _, e := verify(); e == nil {
		t.Error("wrong controller")
	}
}

func TestProfileSettingsAllowlist(t *testing.T) {
	data := M{"self": M{"HostName": "router", "KeyExpiry": "2030-01-02T03:04:05Z", "Private": "fixture-private"}, "auth_url": "fixture-secret",
		"prefs": M{"ControlURL": "https://control.example", "AdvertiseRoutes": []any{"::/0", "192.0.2.0/24", "0.0.0.0/0"}, "AdvertiseTags": []any{"tag:fixture-internal"}, "ExitNodeID": "n-test", "RouteAll": true, "Persist": "fixture-persist"}, "exit_advertised": true}
	view := profileSettings(data)
	if strings.Contains(string(jsonBytes(view)), "fixture") || gs(view, "hostname") != "router" || !gb(view, "advertise_exit_node") || strings.Join(strList(view["advertise_routes"]), ",") != "192.0.2.0/24" {
		t.Fatal(view)
	}
	argv := loginArgs("https://control.example", "router", "test", gm(data, "prefs"))
	for _, arg := range []string{"--accept-routes=false", "--accept-dns=false", "--advertise-routes=", "--exit-node=", "--advertise-exit-node=false", "--ssh=false", "--nickname=test"} {
		if !contains(argv, arg) {
			t.Error("missing", arg)
		}
	}
	if strings.Contains(strings.Join(argv, " "), "fixture") || strings.Contains(strings.Join(argv, " "), "192.0.2.") {
		t.Fatal("copied settings")
	}
}

func TestProfileInterlocks(t *testing.T) {
	s := NewService(t.TempDir())
	if s.profileBlocked() != "" {
		t.Fatal("new installation blocked")
	}
	for _, name := range []string{"lan-access.json", "egress.json", "lan-access-pending.json"} {
		f := filepath.Join(s.state, name)
		if e := os.WriteFile(f, []byte("{"), 0600); e != nil {
			t.Fatal(e)
		}
		if s.profileBlocked() == "" {
			t.Error("unreadable policy treated as off", name)
		}
		if e := os.Remove(f); e != nil {
			t.Fatal(e)
		}
	}
	s.profileGate.RLock()
	defer s.profileGate.RUnlock()
	if _, err := s.applyProfile(M{"action": "switch_profile"}, func(string) {}); err == nil || err.Error() != profileBusy {
		t.Fatal("transfer in progress", err)
	}
}

func TestProfileLoginURLIsTransient(t *testing.T) {
	j := NewJobs(t.TempDir())
	u := "https://login.example/private-registration-link"
	job, e := j.start("test", func(func(string)) (any, error) {
		return M{"auth_url": u, "needs_login": true}, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	j.lock.Lock()
	j.lock.Unlock()
	id := gs(job, "id")
	if strings.Contains(string(jsonBytes(j.list())), u) {
		t.Fatal("URL in job history")
	}
	read := func() string {
		v, e := j.get(id)
		if e != nil {
			t.Fatal(e)
		}
		return gs(gm(v, "result"), "auth_url")
	}
	if read() != u {
		t.Fatal("missing temporary link")
	}
	j.loginUntil = time.Now().Add(-time.Minute)
	if read() != "" {
		t.Error("expired link")
	}
	j.clearLogin()
	if j.loginURL != "" {
		t.Error("stale registration link")
	}
}
