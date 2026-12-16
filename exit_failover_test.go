//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// All commands, including a failed set whose result is unknown, run against
// disposable files. Never contact an exit node or touch host routing here.
func exitFixture(t *testing.T, lan bool) (*Service, string) {
	t.Helper()
	s := testPanel(t).svc
	fakeReadClient(t, s)
	dir := filepath.Dir(s.ts.bin)
	if err := writeJSON(filepath.Join(dir, "profiles"), []M{{"id": "a123", "selected": true}}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		peers := M{}
		for k, ip := range map[string]string{"a": "100.64.0.10", "b": "100.64.0.20"} {
			peers[k] = M{"ID": k, "HostName": "same", "TailscaleIPs": []string{ip}, "ExitNodeOption": true, "Online": true, "ExitNode": k == id}
		}
		writeTestJSON(t, filepath.Join(dir, "state"+id), M{"BackendState": "Running", "Self": M{"ID": "self", "Online": true}, "ExitNodeStatus": M{"ID": id, "Online": true}, "Peer": peers})
		writeTestJSON(t, filepath.Join(dir, "prefs"+id), M{"ExitNodeID": id, "ExitNodeAllowLANAccess": lan, "ControlURL": "https://controller.example", "RouteAll": true})
	}
	script := `#!/bin/sh
set -eu
cd "$(dirname "$0")"
id=a
[ ! -f switched ] || id=b
case "$1" in
 status) cat "state$id";;
 debug) cat "prefs$id";;
 switch) cat profiles;;
 set) echo "$*" >>events; [ ! -f refuse ] || exit 1; touch switched; [ ! -f lost ];;
 *) exit 1;;
esac
`
	if err := os.WriteFile(s.ts.bin, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func exitEnable(t *testing.T, s *Service) M {
	t.Helper()
	snap, err := s.ts.snapshot(true)
	if err != nil {
		t.Fatal(err)
	}
	choice := M{"enabled": true, "revision": s.exitInfo(snap)["revision"], "primary": "a", "backup": "b"}
	plan, err := s.plan(M{"action": "exit_failover", "params": choice})
	if err != nil {
		t.Fatal(err)
	}
	r := s.plans[gs(plan, "id")].record
	if err = s.validatePlan(r); err != nil {
		t.Fatal(err)
	}
	if _, err = s.executePlan(r, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.applyExit(r); err == nil {
		t.Fatal("replayed stale revision")
	}
	return readJSON(s.exitPath())
}

func exitSampleResult(t *testing.T, s *Service, result string, auto bool) M {
	t.Helper()
	v, err := s.sampleExit(t.Context(), "", "", auto, func(context.Context) string { return result })
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestExitThreeFailuresAndOneAttempt(t *testing.T) {
	for _, lan := range []bool{false, true} {
		s, dir := exitFixture(t, lan)
		if _, err := s.sampleExit(t.Context(), "", "", true, func(context.Context) string { t.Fatal("probe while disabled"); return "failed" }); err != nil {
			t.Fatal(err)
		}
		exitEnable(t, s)
		for _, ambiguous := range []string{"dns", "route", "unknown", "timeout", "ok"} {
			if got := exitSampleResult(t, s, "failed", true)["failures"]; got != 1 {
				t.Fatal(got)
			}
			if got := exitSampleResult(t, s, ambiguous, true)["failures"]; got != 0 {
				t.Fatal(ambiguous, got)
			}
		}
		for i := 1; i <= 2; i++ {
			if v := exitSampleResult(t, s, "failed", true); v["failures"] != i {
				t.Fatal(v)
			}
		}
		exitSampleResult(t, s, "failed", false)
		if _, e := os.Stat(filepath.Join(dir, "events")); !os.IsNotExist(e) {
			t.Fatal("manual probe or fewer than three failures caused a change")
		}
		writeTestJSON(t, filepath.Join(dir, "lost"), M{})
		exitSampleResult(t, s, "failed", true)
		if v := exitSampleResult(t, s, "ok", true); v["state"] != "backup" || v["checked_id"] != "b" || v["result"] != "ok" {
			t.Fatal(v)
		}
		restored := NewService(s.state)
		restored.ts.bin = s.ts.bin
		for i := 0; i < 4; i++ {
			exitSampleResult(t, restored, "failed", true)
		}
		b, e := os.ReadFile(filepath.Join(dir, "events"))
		if e != nil || string(b) != "set --exit-node=100.64.0.20 --exit-node-allow-lan-access="+boolStr(lan)+"\n" {
			t.Fatal(string(b), e)
		}
		if e = restored.cancelExit(); e != nil {
			t.Fatal(e)
		}
		snap, e := restored.ts.snapshot(true)
		if e != nil || exitSelected(snap) != "b" || restored.exitInfo(snap)["state"] != "off" {
			t.Fatal("disable changed selected exit")
		}
	}
}

func TestExitRefusedSwitchNeverReplays(t *testing.T) {
	s, dir := exitFixture(t, true)
	exitEnable(t, s)
	writeTestJSON(t, filepath.Join(dir, "refuse"), M{})
	for i := 0; i < 3; i++ {
		exitSampleResult(t, s, "failed", true)
	}
	snap, _ := s.ts.snapshot(true)
	if v := s.exitInfo(snap); v["state"] != "switch_error" {
		t.Fatal(v)
	}
	if _, e := s.sampleExit(t.Context(), "", "", true, func(context.Context) string { return "failed" }); e == nil {
		t.Fatal("repeat")
	}
	b, e := os.ReadFile(filepath.Join(dir, "events"))
	if e != nil || strings.Count(string(b), "--exit-node=") != 1 {
		t.Fatal(string(b), e)
	}
}

func TestExitChoiceIdentityAndConcurrentChanges(t *testing.T) {
	s, dir := exitFixture(t, false)
	c := exitEnable(t, s)
	snap, _ := s.ts.snapshot(true)
	for _, id := range []string{"", "a", "self", "unknown", "100.64.0.20"} {
		if _, err := s.exitChoice(M{"enabled": true, "backup": id, "primary": "a", "revision": policyRevision(c)}, snap); err == nil {
			t.Fatal(id)
		}
	}
	for _, mutate := range []func(M){
		func(x M) { gm(x, "self")["ID"] = "other" },
		func(x M) { gm(x, "prefs")["ControlURL"] = "https://other.example" },
		func(x M) { gm(x, "prefs")["ExitNodeExpression"] = "auto:any" },
		func(x M) { gm(x, "exit_status")["ID"] = "other" },
		func(x M) { x["exit_advertised"] = true },
		func(x M) { exitPeer(x, "b")["Online"] = false },
		func(x M) { exitPeer(x, "b")["Expired"] = true },
		func(x M) { exitPeer(x, "b")["ExitNodeOption"] = false },
		func(x M) { exitPeer(x, "b")["TailscaleIPs"] = []string{"100.64.0.10"} },
		func(x M) { exitPeer(x, "b")["TailscaleIPs"] = []string{} },
		func(x M) { delete(exitPeer(x, "a"), "Online") },
	} {
		snap, _ = s.ts.snapshot(true)
		mutate(snap)
		if _, err := s.backupArgs(c, snap); err == nil {
			t.Fatal("unsafe choice", snap)
		}
	}
	snap, _ = s.ts.snapshot(true)
	args, _, err := setArgs(M{"exit_node": "b"}, snap)
	if err != nil || !contains(args, "--exit-node-allow-lan-access=false") {
		t.Fatal(args, err)
	}
	if err := writeJSON(filepath.Join(dir, "profiles"), []M{{"id": "b234", "selected": true}}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.backupArgs(c, snap); err == nil {
		t.Fatal("changed profile")
	}
	_, err = s.sampleExit(t.Context(), "a", "", true, func(context.Context) string {
		if e := s.cancelExit(); e != nil {
			t.Fatal(e)
		}
		return "failed"
	})
	if err == nil || gb(s.exitInfo(snap), "enabled") {
		t.Fatal("stale result")
	}
	if _, err = os.Stat(filepath.Join(dir, "events")); !os.IsNotExist(err) {
		t.Fatal("stale write")
	}
}

func TestExitDisableWithoutClientAndAPIProtection(t *testing.T) {
	app := testPanel(t)
	s := app.svc
	if err := s.saveExit(M{"enabled": true, "primary": "a", "backup": "b"}); err != nil {
		t.Fatal(err)
	}
	for method, path := range map[string]string{"GET": "/api/exit-failover", "POST": "/api/exit-check"} {
		if w := panelRequest(app, method, path, M{}, nil, ""); w.Code < 400 || w.Code >= 500 {
			t.Fatal(path, w.Code)
		}
	}
	plan, e := s.plan(M{"action": "exit_failover", "params": M{"enabled": false, "revision": s.exitInfo(nil)["revision"]}})
	if e != nil {
		t.Fatal(e)
	}
	record := s.plans[gs(plan, "id")].record
	if e = s.validatePlan(record); e != nil {
		t.Fatal(e)
	}
	if _, e = s.applyExit(record); e != nil || gb(readJSON(s.exitPath()), "enabled") {
		t.Fatal(e)
	}
}

func TestExitOfflineAndUnavailableBackup(t *testing.T) {
	for _, ready := range []bool{false, true} {
		s, dir := exitFixture(t, true)
		exitEnable(t, s)
		path := filepath.Join(dir, "statea")
		state := readJSON(path)
		gm(state, "ExitNodeStatus")["Online"] = false
		gm(gm(state, "Peer"), "a")["Online"] = false
		gm(gm(state, "Peer"), "b")["Online"] = ready
		writeTestJSON(t, path, state)
		for i := 0; i < 3; i++ {
			exitSampleResult(t, s, "route", true)
		}
		snap, e := s.ts.snapshot(true)
		if e != nil {
			t.Fatal(e)
		}
		if ready {
			if exitSelected(snap) != "b" {
				t.Fatal("offline primary did not fail over")
			}
		} else {
			if v := s.exitInfo(snap); v["state"] != "unavailable" || v["result"] != "offline" {
				t.Fatal(v)
			}
			if _, e = os.Stat(filepath.Join(dir, "events")); !os.IsNotExist(e) {
				t.Fatal("both down: no WAN fallback allowed")
			}
		}
	}
}

func TestExitManualCommandHasPriority(t *testing.T) {
	s, dir := exitFixture(t, true)
	exitEnable(t, s)
	for i := 0; i < 2; i++ {
		exitSampleResult(t, s, "failed", true)
	}
	s.jobs.lock.Lock()
	exitSampleResult(t, s, "failed", true)
	s.jobs.lock.Unlock()
	if _, e := os.Stat(filepath.Join(dir, "events")); !os.IsNotExist(e) {
		t.Fatal("would race an interactive job")
	}
	_, err := s.sampleExit(t.Context(), "a", "", true, func(context.Context) string {
		writeTestJSON(t, filepath.Join(dir, "switched"), M{})
		return "failed"
	})
	if err == nil {
		t.Fatal("stale network result accepted")
	}
	if _, e := os.Stat(filepath.Join(dir, "events")); !os.IsNotExist(e) {
		t.Fatal("changed user choice")
	}
}

func TestExitWaitForPeerMap(t *testing.T) {
	s, dir := exitFixture(t, true)
	snap, _ := s.ts.snapshot(true)
	rev := policyRevision(readJSON(s.exitPath()))
	realm := lanPeerRealm(snap)
	// The first status has new prefs but the peer map is not ready yet.
	cli := s.ts.bin
	orig, err := os.ReadFile(cli)
	if err != nil {
		t.Fatal(err)
	}
	stale := readJSON(filepath.Join(dir, "statea"))
	gm(gm(stale, "Peer"), "a")["ExitNode"] = false
	writeTestJSON(t, filepath.Join(dir, "stale-status"), stale)
	script := strings.Replace(string(orig), `status) cat "state$id";;`, `status) if [ ! -e stale ]; then touch stale; cat stale-status; else cat "state$id"; fi;;`, 1)
	if err = os.WriteFile(cli, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	count := 0
	check := func(context.Context) string { count++; return "failed" }
	s.checkSelectedExit(t.Context(), "a", realm, rev, check, 0, 0, 0)
	if _, err = os.Stat(filepath.Join(dir, "stale")); err != nil || count != 1 {
		t.Fatal("missing or repeated probe", count, err)
	}
	if err = s.saveExit(M{"enabled": false}); err != nil {
		t.Fatal(err)
	}
	s.checkSelectedExit(t.Context(), "a", realm, rev, check, 0, 0)
	if count != 1 {
		t.Fatal("stale policy was probed")
	}
}
