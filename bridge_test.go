package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Subprocess protocol fixture: no router commands or shared settings.
func TestWorkerFixture(t *testing.T) {
	if os.Getenv("TAILSCALEKEEN_GO_TEST_WORKER") != "1" {
		return
	}
	var request struct {
		Operation string
		Data      M
	}
	if json.NewDecoder(os.Stdin).Decode(&request) != nil {
		os.Exit(3)
	}
	id := strings.Repeat("c", 32)
	switch request.Operation {
	case "plan":
		if gs(request.Data, "action") != "connect" {
			os.Exit(4)
		}
		fmt.Print(string(jsonBytes(M{"result": M{"public": M{"id": id}, "private": M{"params": gm(request.Data, "params")}}})))
	case "apply":
		if gs(gm(gm(request.Data, "record"), "params"), "auth_key") != "fixture-once" {
			os.Exit(5)
		}
		fmt.Println(string(jsonBytes(M{"result": M{"id": strings.Repeat("d", 24), "state": "running"}})))
		// Keep the child alive after its first response, just like an active update.
		until := time.Now().Add(4 * time.Second)
		for time.Now().Before(until) {
			if _, err := os.Stat("finish"); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	default:
		os.Exit(6)
	}
	os.Exit(0)
}

func TestPrivatePreviewAndWorkerLifetime(t *testing.T) {
	app := testPanel(t)
	previous := newWorkerCommand
	t.Cleanup(func() { newWorkerCommand = previous })
	newWorkerCommand = func(ctx context.Context, state, op string, data M) (*exec.Cmd, error) {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestWorkerFixture$")
		cmd.Dir = state
		cmd.Env = append(os.Environ(), "TAILSCALEKEEN_GO_TEST_WORKER=1")
		cmd.Stdin = bytes.NewReader(jsonBytes(M{"operation": op, "data": data}))
		return cmd, nil
	}
	fields := M{"action": "connect", "params": M{"auth_key": "fixture-once"}}
	preview, err := app.svc.plan(fields)
	if err != nil || bytes.Contains(jsonBytes(preview), []byte("fixture-once")) {
		t.Fatal("private preview", err)
	}
	id := gs(preview, "id")
	if _, err := app.svc.cancelPlan(id); err != nil {
		t.Fatal(err)
	}
	if _, err = app.svc.apply(id); err == nil {
		t.Fatal("canceled plan accepted")
	}
	preview, err = app.svc.plan(fields)
	if err != nil {
		t.Fatal(err)
	}
	job, err := app.svc.apply(gs(preview, "id"))
	if err != nil || gs(job, "state") != "running" {
		t.Fatal("early job receipt", err)
	}
	if app.svc.jobs.lock.TryLock() {
		app.svc.jobs.lock.Unlock()
		t.Fatal("worker lost lock while still running")
	}
	if err := os.WriteFile(filepath.Join(app.state, "finish"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	app.svc.jobs.lock.Lock()
	app.svc.jobs.lock.Unlock()
	if _, err = app.svc.apply(gs(preview, "id")); err == nil {
		t.Fatal("already used plan applied twice")
	}
}

// Run against the actual worker in a source checkout. A copied test binary on
// an appliance intentionally does not depend on its installed Python modules.
func TestPythonInterop(t *testing.T) {
	if _, err := os.Stat("panel/go_bridge.py"); err != nil {
		t.Skip("source checkout required")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 required")
	}
	app := testPanel(t)
	previous := newWorkerCommand
	t.Cleanup(func() { newWorkerCommand = previous })
	newWorkerCommand = func(ctx context.Context, state, op string, data M) (*exec.Cmd, error) {
		// Only replace the router CLI's read-only snapshot. Planning, revision
		// checks, legacy hash validation and JSON all use the shipping modules.
		const driver = "from panel import go_bridge; from panel.core import Tailscale; Tailscale.snapshot=lambda self,*a,**k: {'prefs': {}, 'backend_state':'Running'}; go_bridge.main()"
		cmd := exec.CommandContext(ctx, python, "-B", "-c", driver, state)
		cmd.Stdin = bytes.NewReader(jsonBytes(M{"operation": op, "data": data}))
		return cmd, nil
	}
	device := "192.0.2.10 02:00:00:00:00:01"
	old := M{"mode": "selected", "bridge": "br0", "devices": []string{device}, "subnets": []string{"198.51.100.0/24"}, "grants": M{device: []string{"198.51.100.0/24"}}, "annotations": M{"router": "Тест"}}
	writeTestJSON(t, filepath.Join(app.state, "lan-access.json"), old)
	snap, err := app.svc.dashboard()
	if err != nil {
		t.Fatal(err)
	}
	payload := M{"action": "lan_access", "params": M{"mode": "off", "bridge": "br0", "devices": []string{}, "subnets": []string{}}, "lan_revision": snap["lan_access_revision"]}
	preview, err := app.svc.plan(payload)
	if err != nil || gs(preview, "action") != "lan_access" {
		t.Fatal("Go to Python plan", err)
	}
	old["grants"] = M{}
	writeTestJSON(t, filepath.Join(app.state, "lan-access.json"), old)
	_, err = app.svc.plan(payload)
	if e, ok := asError(err); !ok || e.Status != 409 {
		t.Fatal("accepted stale revision", err)
	}
	const stored = "scrypt:1024:8:1$fixture$9e8a2851a7cc0119001f11490b62fcf70e30c3601f02f720a3cccb0af809723dccdc52ed4531bb30536f73da808bebf68bdcdd13fa699d170dc128e4bf982a88"
	if !passwordCheck(stored, "пароль") || passwordCheck(stored, "incorrect") {
		t.Fatal("legacy account authentication")
	}
}
