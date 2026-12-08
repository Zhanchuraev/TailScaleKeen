package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativePlanPrivacyAndJobLifetime(t *testing.T) {
	app := testPanel(t)
	fakeReadClient(t, app.svc)
	plan := func(action string, p M) M {
		t.Helper()
		preview, err := app.svc.plan(M{"action": action, "params": p})
		if err != nil {
			t.Fatal(err)
		}
		return preview
	}
	preview := plan("connect", M{"auth_key": "fixture-once"})
	if bytes.Contains(jsonBytes(preview), []byte("fixture-once")) {
		t.Fatal("preview leaked auth key")
	}
	id := gs(preview, "id")
	if _, err := app.svc.cancelPlan(id); err != nil {
		t.Fatal(err)
	}
	if _, err := app.svc.apply(id); err == nil {
		t.Fatal("cancelled plan applied")
	}
	cli := app.svc.ts.bin
	original, err := os.ReadFile(cli)
	if err != nil {
		t.Fatal(err)
	}
	fixture := strings.Replace(string(original), "*) exit 1", "down) i=0; while [ ! -e finish ] && [ \"$i\" -lt 40 ]; do i=$((i+1)); sleep .1; done; test -e finish;;\n*) exit 1", 1)
	if err = os.WriteFile(cli, []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	id = gs(plan("disconnect", M{}), "id")
	job, err := app.svc.apply(id)
	if err != nil || gs(job, "state") != "running" {
		t.Fatal("early receipt", job, err)
	}
	if app.svc.jobs.lock.TryLock() {
		app.svc.jobs.lock.Unlock()
		t.Fatal("active operation is not serialized")
	}
	if _, err = app.svc.apply(id); err == nil {
		t.Fatal("reused plan")
	}
	if err = os.WriteFile(filepath.Join(filepath.Dir(cli), "finish"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	app.svc.jobs.lock.Lock()
	app.svc.jobs.lock.Unlock()
	final := readJSON(filepath.Join(app.svc.jobs.dir, gs(job, "id")+".json"))
	if gs(final, "state") != "done" {
		t.Fatal(final)
	}
	id = gs(plan("disconnect", M{}), "id")
	app.svc.plans[id].expires = time.Now().Add(-time.Second)
	if _, err = app.svc.apply(id); err == nil {
		t.Fatal("expired plan applied")
	}
}

func TestLegacyStateCompatibility(t *testing.T) {
	app := testPanel(t)
	fakeReadClient(t, app.svc)
	device := "192.0.2.10 02:00:00:00:00:01"
	old := M{"mode": "selected", "bridge": "br0", "devices": []string{device}, "subnets": []string{"198.51.100.0/24"}, "grants": M{device: []string{"198.51.100.0/24"}}, "annotations": M{"router": "Тест"}}
	path := filepath.Join(app.state, "lan-access.json")
	writeTestJSON(t, path, old)
	snap, err := app.svc.dashboard()
	if err != nil {
		t.Fatal(err)
	}
	payload := M{"action": "lan_access", "params": M{"mode": "off", "bridge": "br0", "devices": []any{}, "subnets": []any{}}, "lan_revision": snap["lan_access_revision"]}
	preview, err := app.svc.plan(payload)
	if err != nil || gs(preview, "action") != "lan_access" {
		t.Fatal("legacy policy preview", err)
	}
	old["grants"] = M{}
	writeTestJSON(t, path, old)
	_, err = app.svc.plan(payload)
	if e, ok := asError(err); !ok || e.Status != 409 {
		t.Fatal("stale policy", err)
	}
	const stored = "scrypt:1024:8:1$fixture$9e8a2851a7cc0119001f11490b62fcf70e30c3601f02f720a3cccb0af809723dccdc52ed4531bb30536f73da808bebf68bdcdd13fa699d170dc128e4bf982a88"
	if !passwordCheck(stored, "пароль") || passwordCheck(stored, "incorrect") {
		t.Fatal("legacy scrypt account")
	}
}

func TestRouteSettingsValidation(t *testing.T) {
	snap := M{"prefs": M{"AdvertiseRoutes": []string{"0.0.0.0/0", "::/0"}}}
	args, _, err := setArgs(M{"routes": []any{"198.51.100.0/255.255.255.0", "2001:db8::1", "192.0.2.1", "192.0.2.1/32"}}, snap)
	want := "--advertise-routes=192.0.2.1/32,198.51.100.0/24,2001:db8::1/128,0.0.0.0/0,::/0"
	if err != nil || strings.Join(args, " ") != want {
		t.Fatal(args, err)
	}
	for _, input := range []M{{"routes": []any{"192.0.2.5/24"}}, {"routes": []any{"0.0.0.0/0"}}, {"routes": []any{4}}, {"accept_dns": "on"}, {"routes": []any{}, "advertise_exit": true}} {
		if _, _, err := setArgs(input, snap); err == nil {
			t.Fatal("invalid settings accepted", input)
		}
	}
}

func TestLANAccessAllowsExternalExitNode(t *testing.T) {
	app := testPanel(t)
	writeTestJSON(t, filepath.Join(app.state, "lan-access.json"), M{"mode": "selected"})
	if err := app.svc.checkLANSettings(M{"exit_node": "100.64.0.42"}, M{}); err != nil {
		t.Fatal("selecting an exit node with its default LAN access", err)
	}
	snap := M{"prefs": M{"ExitNodeID": "exit-1", "ExitNodeAllowLANAccess": true}}
	for _, p := range []M{{"accept_routes": false}, {"allow_lan": false}, {"exit_node": "100.64.0.42", "allow_lan": false}} {
		if err := app.svc.checkLANSettings(p, snap); err == nil {
			t.Fatalf("allowed incompatible settings: %v", p)
		}
	}
	if err := app.svc.checkLANSettings(M{"exit_node": "", "allow_lan": false}, snap); err != nil {
		t.Fatal("clearing the exit node", err)
	}
}
