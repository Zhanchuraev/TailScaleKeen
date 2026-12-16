package main

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testRebootPanel(t *testing.T, response *RunResult) (*App, *[][]string) {
	t.Helper()
	app := testPanel(t)
	app.ports = &Ports{app: app, current: 8092}
	var calls [][]string
	// No command runner or host tools, even when testing the HTTP endpoints.
	app.svc.reboot = &routerReboot{
		ports:     app.ports,
		available: func() bool { return true },
		router: &keenRouter{exec: func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
			calls = append(calls, slices.Clone(args))
			return response, nil
		}},
	}
	return app, &calls
}

func waitRebootJob(t *testing.T, s *Service, id string) M {
	t.Helper()
	s.jobs.lock.Lock()
	defer s.jobs.lock.Unlock()
	job, err := s.jobs.get(id)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func TestRouterRebootRequiresConfirmedPlan(t *testing.T) {
	a, calls := testRebootPanel(t, &RunResult{})
	writeTestJSON(t, a.acc.path, M{"username": "test", "password_hash": "test-revision"})
	token, session := a.createSession("test")
	admin := &http.Cookie{Name: "ts_panel", Value: token}
	fields := M{"action": "router_reboot", "params": M{}}
	for _, path := range []string{"/api/actions/plan", "/api/actions/apply"} {
		if panelRequest(a, "POST", path, fields, nil, "").Code != 401 ||
			panelRequest(a, "POST", path, fields, admin, "").Code != 403 {
			t.Fatal("authentication or CSRF check missing", path)
		}
	}
	post := func(action string, fields M, status int) M {
		t.Helper()
		w := panelRequest(a, "POST", "/api/actions/"+action, fields, admin, session.csrf)
		var result M
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &result) != nil {
			t.Fatalf("%s returned %d: %s", action, w.Code, w.Body.String())
		}
		return result
	}
	post("plan", M{"action": "router_reboot", "params": M{"command": "other"}}, 400)
	preview := post("plan", fields, 200)
	if !strings.Contains(gs(preview, "message"), "VPN") || !strings.Contains(string(jsonBytes(preview["commands"])), "system reboot") {
		t.Fatal("missing reboot warning or command", preview)
	}
	cancelled := M{"plan_id": preview["id"]}
	post("cancel", cancelled, 200)
	post("apply", cancelled, 409)
	confirm := M{"plan_id": post("plan", fields, 200)["id"]}
	other := M{"plan_id": post("plan", fields, 200)["id"]}
	if len(*calls) != 0 {
		t.Fatal("reboot attempted before confirmation")
	}
	job := post("apply", confirm, 200)
	final := waitRebootJob(t, a.svc, gs(job, "id"))
	if gs(final, "state") != "done" || gs(gm(final, "result"), "message") == "" {
		t.Fatal(final)
	}
	post("apply", confirm, 409)
	post("apply", other, 409)
	post("plan", fields, 409)
	if _, err := a.ports.begin(8092); err == nil {
		t.Fatal("port trial accepted during reboot")
	}
	if len(*calls) != 1 || !slices.Equal((*calls)[0], []string{"ndmc", "-c", "system reboot"}) {
		t.Fatal("unexpected commands", *calls)
	}
}

func TestRouterRebootRechecksBeforeDispatch(t *testing.T) {
	for _, state := range []string{"missing-ndmc", "port", "update", "awg", "busy"} {
		t.Run(state, func(t *testing.T) {
			a, calls := testRebootPanel(t, &RunResult{})
			s := a.svc
			preview, err := s.plan(M{"action": "router_reboot"})
			if err != nil {
				t.Fatal(err)
			}
			switch state {
			case "missing-ndmc":
				s.reboot.available = func() bool { return false }
			case "port":
				a.ports.pending = M{"new_port": 8093}
			case "update":
				writeTestJSON(t, filepath.Join(s.state, "panel-update", "transaction.json"), M{"state": "installing"})
			case "awg":
				writeTestJSON(t, s.awgPath(), M{"state": "pending"})
			case "busy":
				s.jobs.lock.Lock()
				defer s.jobs.lock.Unlock()
			}
			if _, err := s.apply(gs(preview, "id")); err == nil || len(*calls) != 0 {
				t.Fatal("unsafe reboot accepted")
			}
		})
	}
}

func TestRouterRebootNoFallback(t *testing.T) {
	a, calls := testRebootPanel(t, &RunResult{Stderr: "Command failed: private details"})
	preview, err := a.svc.plan(M{"action": "router_reboot"})
	if err != nil {
		t.Fatal(err)
	}
	job, err := a.svc.apply(gs(preview, "id"))
	if err != nil {
		t.Fatal(err)
	}
	final := waitRebootJob(t, a.svc, gs(job, "id"))
	if len(*calls) != 1 || gs(final, "state") != "error" || strings.Contains(gs(final, "error"), "private") {
		t.Fatal(final, *calls)
	}
	if _, err := a.svc.plan(M{"action": "router_reboot"}); err == nil {
		t.Fatal("immediate retry after ambiguous failure")
	}
}
