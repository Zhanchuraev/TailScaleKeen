package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestClientChannelSelection(t *testing.T) {
	for _, a := range []string{"", "install_awg", "update_awg", "restore_official", "repair_official", "something"} {
		for _, fork := range []bool{false, true} {
			if validClientRequest(true, fork, a) != (a == "" && !fork) {
				t.Fatalf("fresh %t %s", fork, a)
			}
			expected := a == "" || a == "restore_official" || a == "repair_official"
			if fork {
				expected = a == "install_awg" || a == "update_awg"
			}
			if validClientRequest(false, fork, a) != expected {
				t.Fatalf("existing %t %s", fork, a)
			}
		}
	}
}
func TestAWGExplicitDowngrade(t *testing.T) {
	for _, raw := range []string{"", "null", "{}", `{"Enabled":"false"}`, `{"Enabled":null}`, `{"Enabled":true}`, `{"Enabled":false}error`} {
		if lockDisabled(raw) {
			t.Fatal("unknown lock condition accepted")
		}
	}
	if !lockDisabled(`{"Enabled":false,"extra":"ignored"}`) {
		t.Fatal("not disabled")
	}
	off := func() bool { return true }
	on := func() bool { return false }
	from := "1.108.0"
	if _, e := awgTransition(from, from, from, on); e == nil {
		t.Fatal("lock ignored")
	}
	if v, e := awgTransition(from, from, from, off); e != nil || v != from {
		t.Fatal(v, e)
	}
	if _, e := awgTransition(from, awgBase, from, off); e == nil {
		t.Fatal("mixed pair")
	}
	if _, e := awgTransition("", "", "", off); e == nil {
		t.Fatal("unconfirmed version")
	}
	if v, e := awgTransition(awgBase, awgBase, awgBase, on); e != nil || v != "" {
		t.Fatal("same version", e)
	}
	for _, p := range []M{nil, {}, {"downgrade_from": from}, {"downgrade_from": from, "downgrade_to": "other"}, {"downgrade_from": "stale", "downgrade_to": awgTag}, {"downgrade_from": from, "downgrade_to": awgTag, "extra": true}} {
		if checkAWGAck(from, p) == nil {
			t.Fatal("unconfirmed downgrade")
		}
	}
	valid := M{"downgrade_from": from, "downgrade_to": awgTag}
	if checkAWGAck(from, valid) != nil || checkAWGAck("", valid) == nil || checkAWGAck("", M{}) != nil {
		t.Fatal("ack not bound to versions")
	}
}
func TestAWGRestoreOnlyFromWireGuard(t *testing.T) {
	snap := M{"backend_state": "Running", "online": true, "self": M{"ID": "n"}, "version": awgLong}
	good := awgState{profile: M{}, node: "n", editable: true}
	if e := verifyOfficialRestore(awgTag, snap, good); e != nil {
		t.Fatal(e)
	}
	for _, live := range []awgState{{}, {node: "n", editable: true}, {node: "n", editable: false, profile: M{}}, {node: "n", editable: true, pending: true, profile: M{}}, {node: "other", editable: true, profile: M{}}, {node: "n", editable: true, profile: M{"jc": 1}}} {
		if verifyOfficialRestore(awgTag, snap, live) == nil {
			t.Fatal("unsafe return to stock")
		}
	}
	if verifyOfficialRestore(awgUnknown, snap, good) == nil {
		t.Fatal("unknown binary")
	}
	snap["version"] = "1.0.0"
	if verifyOfficialRestore(awgTag, snap, good) == nil {
		t.Fatal("other daemon")
	}
}
func TestAWGEditorDoesNotApplyOrPublish(t *testing.T) {
	a := testPanel(t)
	writeTestJSON(t, a.acc.path, M{"username": "fixture", "password_hash": "fixture"})
	token, session := a.createSession("fixture")
	cookie := &http.Cookie{Name: "ts_panel", Value: token}
	for _, u := range []string{"/api/awg/generate", "/api/awg/export"} {
		if panelRequest(a, "POST", u, M{}, nil, "").Code != 401 || panelRequest(a, "POST", u, M{}, cookie, "").Code != 403 {
			t.Fatal("missing account or CSRF", u)
		}
		if panelRequest(a, "POST", u, M{"url": "unknown"}, cookie, session.csrf).Code == 200 {
			t.Fatal("unexpected argument accepted")
		}
	}
	keys := map[string]bool{}
	for range 4 {
		r := panelRequest(a, "POST", "/api/awg/generate", M{}, cookie, session.csrf)
		var data M
		if r.Code != 200 || !strings.Contains(r.Header().Get("Cache-Control"), "no-store") || json.Unmarshal(r.Body.Bytes(), &data) != nil {
			t.Fatal("generation or cache", r.Code)
		}
		profile, err := awgInput(M{"mode": "awg", "profile": string(jsonBytes(data["profile"]))})
		key := gs(profile, "header_protection_key")
		if err != nil || awgMode(profile) != "awg31" || gb(profile, "disable_cookies") || len(key) != 64 || keys[key] {
			t.Fatal("invalid or reused key")
		}
		keys[key] = true
	}
	if a.svc.awgPending() || len(a.svc.plans) > 0 || panelRequest(a, "POST", "/api/awg/export", M{}, cookie, session.csrf).Code != 409 {
		t.Fatal("generation changed state")
	}
	w := panelRequest(a, "GET", "/api/awg", nil, cookie, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "header_protection_key") {
		t.Fatal("unexpected public transport response")
	}
}
