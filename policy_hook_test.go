package main

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A synthetic template is approved only in the temporary test directory.
// Production fingerprints do not require distributing anyone's router config.
const sampleInit = `#!/bin/sh
wait_for_exit_default() {
    i=0
    while [ "$i" -lt 20 ]; do
        if ip route show table "$TS_TABLE" | grep -q "^default dev $TS_IF"; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}
configure_headscale_policy() {
    if wait_for_exit_default; then
        return 0
    fi
}
start() {
    for net in 192.0.2.0/24; do
        :
    done
    ip rule add pref 8 to 198.51.100.1/32 lookup 52 2>/dev/null || true
    configure_headscale_policy
    for lan_if in br0 br1 br2; do
        iptables -C FORWARD -i "$lan_if" -o "$TS_IF" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "$lan_if" -o "$TS_IF" -j ACCEPT
    done
    iptables -t nat -C POSTROUTING -s 192.0.2.0/24 -o "$TS_IF" -j MASQUERADE 2>/dev/null || iptables -t nat -I POSTROUTING 1 -s 192.0.2.0/24 -o "$TS_IF" -j MASQUERADE
}

stop() {
    :
}
case "$1" in
    restart) stop; start ;;
esac
`

func hookFixture(t *testing.T) (*App, policyHookFiles, string) {
	t.Helper()
	a := testPanel(t)
	h := newPolicyHookFiles(t.TempDir(), a.svc.state)
	h.slowShape = initShape(sampleInit)
	h.fastShape = initShape(sampleInit + "# fast\n")
	init := filepath.Join(h.opt, "etc/init.d/S07tailscale-policy")
	if putFile(init, []byte(sampleInit), 0755) != nil || putFile(h.path(), []byte(blockingHook), 0750) != nil {
		t.Fatal("fixture")
	}
	a.svc.hooks = h
	return a, h, init
}

func TestPolicyHookHTTP(t *testing.T) {
	a, h, init := hookFixture(t)
	writeTestJSON(t, a.acc.path, M{"username": "test", "password_hash": "test-revision"})
	token, session := a.createSession("test")
	admin := &http.Cookie{Name: "ts_panel", Value: token}
	if panelRequest(a, "GET", "/api/policy-hook", nil, nil, "").Code != 401 {
		t.Fatal("unauthenticated diagnosis")
	}
	check := func(state string) M {
		t.Helper()
		w := panelRequest(a, "GET", "/api/policy-hook", nil, admin, "")
		var v M
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || gs(v, "state") != state || strings.Contains(w.Body.String(), "192.0.2.") || strings.Contains(w.Body.String(), "#!/bin") {
			t.Fatal(w.Code, w.Body.String())
		}
		return v
	}
	post := func(path string, data M, want int) M {
		t.Helper()
		w := panelRequest(a, "POST", "/api/actions/"+path, data, admin, session.csrf)
		var v M
		if w.Code != want || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("%d: %s", w.Code, w.Body.String())
		}
		return v
	}
	v := check("risk")
	if v["can_fix"] != true || v["wait_seconds"] != float64(20) {
		t.Fatal(v)
	}
	params := M{"hook_revision": v["revision"]}
	req := M{"action": hookFix, "params": params}
	if panelRequest(a, "POST", "/api/actions/plan", req, admin, "").Code != 403 {
		t.Fatal("CSRF")
	}
	post("plan", M{"action": hookFix, "params": M{"hook_revision": v["revision"], "file": "other"}}, 409)
	cancelled := M{"plan_id": post("plan", req, 200)["id"]}
	post("cancel", cancelled, 200)
	post("apply", cancelled, 409)
	plan := M{"plan_id": post("plan", req, 200)["id"]}
	if _, err := os.Lstat(h.backup()); !os.IsNotExist(err) {
		t.Fatal("backup before confirmation")
	}
	if err := os.WriteFile(init, []byte(strings.ReplaceAll(sampleInit, "192.0.2.", "203.0.113.")), 0755); err != nil {
		t.Fatal(err)
	}
	post("apply", plan, 409)
	apply := func(action string, v M) {
		t.Helper()
		preview := post("plan", M{"action": action, "params": M{"hook_revision": v["revision"]}}, 200)
		if gs(preview, "message") == "" || len(nativeMaps(preview["changes"])) != 1 {
			t.Fatal(preview)
		}
		p := M{"plan_id": preview["id"]}
		j := post("apply", p, 200)
		if job := waitRebootJob(t, a.svc, gs(j, "id")); gs(job, "state") != "done" {
			t.Fatal(job)
		}
		post("apply", p, 409)
	}
	apply(hookFix, check("risk"))
	v = check("repaired")
	if v["can_restore"] != true || v["can_fix"] != false {
		t.Fatal(v)
	}
	saved, e := os.Stat(h.backup())
	if e != nil || saved.Mode() != 0600 {
		t.Fatal("private backup missing")
	}
	fixed, e := os.ReadFile(h.path())
	if e != nil || strings.Contains(string(fixed), "restart") || strings.Contains(string(fixed), "wait_for_exit") || strings.Count(string(fixed), "\nensure_rule ") != 4 {
		t.Fatal("unexpected callback")
	}
	if err := exec.Command("sh", "-n", h.path()).Run(); err != nil {
		t.Fatal(err)
	}
	apply(hookRestore, v)
	original, err := os.ReadFile(h.path())
	st, e := os.Stat(h.path())
	if err != nil || e != nil || st.Mode() != 0750 || string(original) != blockingHook {
		t.Fatal("restore changed callback")
	}
	apply(hookFix, check("risk"))
	if info, e := os.Stat(h.backup()); e != nil || !os.SameFile(info, saved) {
		t.Fatal("backup replaced")
	}
	if data, err := os.ReadFile(init); err != nil || string(data) != strings.ReplaceAll(sampleInit, "192.0.2.", "203.0.113.") {
		t.Fatal("init modified")
	}
	v = check("repaired")
	if err := os.WriteFile(h.path(), []byte("external edit"), 0750); err != nil {
		t.Fatal(err)
	}
	check("changed")
	post("plan", M{"action": hookRestore, "params": M{"hook_revision": v["revision"]}}, 409)
}

func TestPolicyHookGuards(t *testing.T) {
	_, h, init := hookFixture(t)
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0755); err != nil {
			t.Fatal(err)
		}
	}
	assert := func(state string, fix bool) {
		t.Helper()
		v := h.inspect().public()
		if v["state"] != state || v["can_fix"] != fix || v["can_restore"] != false {
			t.Fatal(v)
		}
	}
	assert("risk", true)
	assertNative := newPolicyHookFiles(h.opt, h.state).inspect().public()
	if assertNative["can_fix"] != false {
		t.Fatal("custom policy authorized")
	}
	write(init, sampleInit+"# fast\n")
	if h.inspect().target != refreshHook {
		t.Fatal("dedicated action not used")
	}
	write(h.path(), refreshHook)
	assert("protected", false)
	write(init, sampleInit)
	assert("unknown", false)
	write(h.path(), blockingHook+"# custom\n")
	assert("risk", false)
	write(h.path(), blockingHook)
	write(init, sampleInit+"echo custom\n")
	assert("risk", false)
	write(init, strings.Repeat("x", hookLimit+1))
	assert("unknown", false)
	write(init, sampleInit)
	if err := os.Chmod(filepath.Dir(h.path()), 0777); err != nil {
		t.Fatal(err)
	}
	assert("risk", false)
	if err := os.Chmod(filepath.Dir(h.path()), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(h.path()); err != nil {
		t.Fatal(err)
	}
	assert("clear", false)
	if err := os.Symlink(init, h.path()); err != nil {
		t.Fatal(err)
	}
	assert("unknown", false)
	if err := os.Remove(h.path()); err != nil {
		t.Fatal(err)
	}
	write(h.path(), blockingHook)
	write(h.backup(), "stale")
	assert("changed", false)
}

func TestPolicyHookRejectsUnexpectedRules(t *testing.T) {
	for _, bad := range []string{
		strings.Replace(sampleInit, "-I FORWARD 1", "-I INPUT 1", 1),
		strings.ReplaceAll(sampleInit, "ACCEPT", "ACCEPT; extra"),
		strings.Replace(sampleInit, "198.51.100.1/32", "0.0.0.0/0", 1),
		strings.Replace(sampleInit, "192.0.2.0/24;", "$(example);", 1),
	} {
		if filterCallback(bad) != "" {
			t.Fatal("accepted invalid rule")
		}
	}
	_, h, _ := hookFixture(t)
	v := h.inspect()
	if _, e := h.apply(hookFix, M{"hook_revision": v.revision}); e != nil {
		t.Fatal(e)
	}
	saved := h.inspect()
	if err := os.WriteFile(h.backup(), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, e := h.apply(hookRestore, M{"hook_revision": saved.revision}); e == nil {
		t.Fatal("restored a changed backup")
	}
}
