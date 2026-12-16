//go:build linux

package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// All CLI invocations go to the fixture in t.TempDir. Two distinct profiles
// deliberately share a display name and login, so only an ID selects reliably.
func profileFlowFixture(t *testing.T) (*Service, string) {
	t.Helper()
	s := testPanel(t).svc
	fakeReadClient(t, s)
	dir := filepath.Dir(s.ts.bin)
	rows := []loginProfile{
		{ID: "a001", Nickname: "Office", Tailnet: "office.example", Account: "test@example.org", Selected: true},
		{ID: "b002", Nickname: "Office", Tailnet: "lab.example", Account: "test@example.org"},
	}
	save := func(name string) {
		t.Helper()
		if err := writeJSON(filepath.Join(dir, name), rows); err != nil {
			t.Fatal(err)
		}
	}
	save("profiles")
	rows[0].Selected = false
	rows[1].Selected = true
	save("switched")
	rows[1].Selected = false
	rows = append(rows, loginProfile{ID: "c003", Nickname: "Studio", Tailnet: "studio.example", Account: "test@example.org", Selected: true})
	save("registered")
	const cli = `#!/bin/sh
set -eu
cd "$(dirname "$0")"
case "$*" in
 "status --json") cat status;;
 "debug prefs") cat prefs;;
 "switch --list --json") cat profiles;;
 "switch b002")
    echo b002 >> changes
    cp switched profiles
    echo '{"ControlURL":"https://lab.example","Hostname":"new-node"}' > prefs
    echo '{"BackendState":"Running","Self":{"ID":"node-b","Online":true}}' > status;;
 "login --help") echo "  --nickname string" >&2;;
 login\ *)
    keyfile=""
    for arg in "$@"; do
        case "$arg" in
            --auth-key=file:*) keyfile=${arg#--auth-key=file:};;
            --auth-key=*|*fixture-registration*|--advertise-routes=?*|--advertise-tags=?*|--exit-node=?*|--advertise-exit-node=true|--accept-routes=true|--accept-dns=true|--ssh=true) exit 7;;
        esac
    done
    case " $* " in *" --nickname=Studio "*) ;; *) exit 8;; esac
    test -f "$keyfile"
    test "$(stat -c %a "$keyfile")" = 600
    test "$(cat "$keyfile")" = "fixture-registration-secret"
    cat "$keyfile" >&2
    echo c003 >> changes
    cp registered profiles
    echo '{"ControlURL":"https://studio.example","Hostname":"studio"}' > prefs
    echo '{"BackendState":"Running","Self":{"ID":"node-c","Online":true}}' > status;;
 *) exit 33;;
esac
`
	if err := os.WriteFile(s.ts.bin, []byte(cli), 0700); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

func profileFlowRead(t *testing.T, s *Service) M {
	t.Helper()
	data, err := s.profileInfo()
	if err != nil || !gb(data, "supported") || !gb(data, "can_add") || gs(data, "revision") == "" {
		t.Fatal("profile catalog", err)
	}
	return data
}

func profileFlowPlan(t *testing.T, s *Service, action string, p M) M {
	t.Helper()
	p["revision"] = profileFlowRead(t, s)["revision"]
	preview, err := s.plan(M{"action": action, "params": p})
	if err != nil {
		t.Fatal(action, err)
	}
	return preview
}

func profileFlowApply(t *testing.T, s *Service, preview M, want string) M {
	t.Helper()
	job, err := s.apply(gs(preview, "id"))
	if err != nil {
		t.Fatal(err)
	}
	s.jobs.lock.Lock()
	s.jobs.lock.Unlock()
	final, err := s.jobs.get(gs(job, "id"))
	if err != nil || gs(final, "state") != want {
		t.Fatalf("job state = %q, want %q (%v)", gs(final, "state"), want, err)
	}
	return final
}

func TestProfileFlowRememberAndSwitch(t *testing.T) {
	s, dir := profileFlowFixture(t)
	before := profileFlowRead(t, s)
	if selectedID(before["profiles"].([]loginProfile)) != "a001" {
		t.Fatal("wrong initial profile")
	}
	profileFlowApply(t, s, profileFlowPlan(t, s, "remember_profile", M{"id": "a001"}), "done")
	writeTestJSON(t, filepath.Join(dir, "prefs"), M{"ControlURL": "https://private.example", "CorpDNS": true})
	cur := profileFlowRead(t, s)
	saved := cur["profiles"].([]loginProfile)[0].Saved
	if !gb(gm(cur, "active"), "accept_dns") || gb(saved, "accept_dns") || !gb(saved, "advertise_exit_node") || !contains(strList(saved["advertise_routes"]), "192.0.2.0/24") {
		t.Fatal("remembered settings should be distinct from the current ones")
	}
	profileFlowApply(t, s, profileFlowPlan(t, s, "switch_profile", M{"id": "b002"}), "done")
	after := profileFlowRead(t, s)
	rows := after["profiles"].([]loginProfile)
	if selectedID(rows) != "b002" || gs(after, "previous_id") != "a001" || after["revision"] == cur["revision"] || gs(gm(after, "active"), "server") != "https://lab.example" || rows[1].Saved != nil || rows[0].Saved == nil {
		t.Fatal("profile and settings not refreshed or not isolated")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "changes")); err != nil || string(b) != "b002\n" {
		t.Fatal("expected exactly one switch by ID")
	}
}

func TestProfileFlowRejectStalePlan(t *testing.T) {
	s, dir := profileFlowFixture(t)
	prior := profileFlowRead(t, s)
	preview := profileFlowPlan(t, s, "switch_profile", M{"id": "b002"})
	if err := writeJSON(filepath.Join(dir, "profiles"), prior["profiles"].([]loginProfile)[:1]); err != nil {
		t.Fatal(err)
	}
	_, err := s.plan(M{"action": "switch_profile", "params": M{"id": "b002", "revision": prior["revision"]}})
	if e, ok := asError(err); !ok || e.Status != 409 {
		t.Fatal("stale revision admitted", err)
	}
	if gs(profileFlowApply(t, s, preview, "error"), "error") != profileChanged {
		t.Fatal("expected a stale catalog error at apply time")
	}
	if _, err := os.Stat(filepath.Join(dir, "changes")); !os.IsNotExist(err) {
		t.Fatal("switched after removal")
	}
}

func TestProfileFlowPolicyGuards(t *testing.T) {
	for path, policy := range map[string]M{"lan-access.json": {"mode": "selected"}, "lan-access-pending.json": {"prior": M{}}, "egress.json": {"target": "custom"}} {
		t.Run(path, func(t *testing.T) {
			s, dir := profileFlowFixture(t)
			preview := profileFlowPlan(t, s, "switch_profile", M{"id": "b002"})
			writeTestJSON(t, filepath.Join(s.state, path), policy)
			data := profileFlowRead(t, s)
			if gs(data, "blocked") == "" {
				t.Fatal("missing policy warning")
			}
			for _, action := range []string{"switch_profile", "connect", "add_profile"} {
				p := M{}
				if action == "switch_profile" {
					p = M{"id": "b002", "revision": data["revision"]}
				}
				if action == "add_profile" {
					p = M{"nickname": "Studio", "revision": data["revision"]}
				}
				_, err := s.plan(M{"action": action, "params": p})
				if e, ok := asError(err); !ok || e.Status != 409 || e.Msg != gs(data, "blocked") {
					t.Fatal(action, err)
				}
			}
			profileFlowApply(t, s, preview, "error")
			if _, err := os.Stat(filepath.Join(dir, "changes")); !os.IsNotExist(err) {
				t.Fatal("changed network despite policy")
			}
		})
	}
}

func TestProfileFlowRegister(t *testing.T) {
	s, _ := profileFlowFixture(t)
	const secret = "fixture-registration-secret"
	preview := profileFlowPlan(t, s, "add_profile", M{"server": "https://studio.example", "nickname": "Studio", "hostname": "studio", "auth_key": secret})
	final := profileFlowApply(t, s, preview, "done")
	after := profileFlowRead(t, s)
	if selectedID(after["profiles"].([]loginProfile)) != "c003" || gs(after, "previous_id") != "a001" || gb(gm(final, "result"), "needs_login") {
		t.Fatal("registration not confirmed")
	}
	for _, obj := range []M{preview, final, after} {
		if bytes.Contains(jsonBytes(obj), []byte(secret)) {
			t.Fatal("registration key returned by API")
		}
	}
	if err := filepath.WalkDir(s.state, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, e := os.ReadFile(path)
		if bytes.Contains(b, []byte(secret)) {
			t.Fatal("registration key left on disk", d.Name())
		}
		return e
	}); err != nil {
		t.Fatal(err)
	}
}
