package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func sampleAWG(t *testing.T, key string) M {
	t.Helper()
	raw := M{"header_protection_key": strings.Repeat(key, 32), "random_trailers": true, "disable_cookies": false, "jc": 3, "jmin": 600, "jmax": 900, "s1": 19, "s2": 18, "s3": 22, "s4": 16, "h1": M{"min": 10000, "max": 10040}, "content_padding_addition": M{"min": 5, "max": 31}}
	profile, e := awgInput(M{"mode": "awg", "profile": string(jsonBytes(raw))})
	if e != nil || awgMode(profile) != "awg31" {
		t.Fatal("valid AWG v3.1 profile rejected", e)
	}
	return profile
}

func TestAWGProfileParsing(t *testing.T) {
	v31 := sampleAWG(t, "ab")
	delete(v31, "random_trailers")
	if awgMode(v31) != "awg3" {
		t.Fatal("expected v3")
	}
	for raw, want := range map[string]string{
		"{}": "wireguard",
		`{"H1":{"min":0,"max":0},"HeaderProtectionKey":"","RandomTrailers":false}`: "wireguard",
		`{"JC":4,"H2":999,"I1":"<b 0x55><r 8><t>"}`:                                "awg2",
		`{"RekeyAfterTime":{"min":120,"max":180}}`:                                 "awg3",
		`{"random_trailers":true,"h1":"100-200","h2":"500","jmin":50}`:             "awg31",
		`{"RandomTrailers":true}`:                                                  "awg31",
	} {
		p, e := parseAWGProfile([]byte(raw))
		if e != nil || awgMode(p) != want {
			t.Fatal(want, e)
		}
	}
	for _, bad := range []string{
		`{}`, `null`, `[]`, `{"jc":1}`, `{"random_trailers":true,"PrivateKey":"secret"}`, `{"random_trailers":true,"JC":1,"jc":2}`,
		`{"random_trailers":true,"RandomTrailers":true}`, `{"random_trailers":true} {}`, `{"random_trailers":true,"header_protection_key":"secret"}`,
		`{"random_trailers":true,"s4":381}`, `{"random_trailers":true,"h2":"5-3"}`, `{"random_trailers":true,"jmin":3,"jmax":1}`,
		`{"random_trailers":true,"jc":9999}`, `{"random_trailers":true,"h1":2}`, `{"random_trailers":true,"h1":{"min":23,"max":13}}`,
		`{"random_trailers":true,"h1":{"min":1,"min":3,"max":5}}`, `{"random_trailers":true,"i2":"<r 65535><t>"}`, `{"random_trailers":true,"i1":"secret"}`,
		`{"random_trailers":true,"s1":null}`, `{"random_trailers":true,"jc":-1}`, `{"random_trailers":true,"h1":9999999999}`, strings.Repeat("x", awgProfileLimit+1),
	} {
		if _, e := awgInput(M{"mode": "awg", "profile": bad}); e == nil || strings.Contains(e.Error(), "secret") {
			t.Fatal("unsafe profile or detailed error accepted")
		}
	}
	if _, e := awgInput(M{"mode": "wireguard", "profile": "{}"}); e == nil {
		t.Fatal("unexpected wireguard profile")
	}
}

func TestAWGTrialAndRecovery(t *testing.T) {
	for _, scenario := range []string{"confirm", "manual", "expired", "crash", "clock-reset", "restart-failed", "stopped", "changed", "stale", "patch-error"} {
		t.Run(scenario, func(t *testing.T) {
			s := NewService(t.TempDir())
			previous, next := sampleAWG(t, "ab"), sampleAWG(t, "de")
			state := awgState{node: "trusted", editable: true, profile: previous}
			calls := 0
			stopped, starts := false, 0
			a := awgRuntime{s: s,
				read: func() (awgState, error) {
					if stopped {
						return awgState{}, errors.New("daemon not running")
					}
					return state, nil
				},
				startStopped: func(trial *awgTrial) (awgState, error) {
					if !stopped || state.node != trial.Node {
						t.Fatal("unexpected start attempt")
					}
					starts++
					stopped = false
					return state, nil
				},
				patch: func(node string, m M) error {
					if node != state.node {
						t.Fatal("different identity")
					}
					if scenario == "patch-error" && netEqual(next, m) {
						return errors.New(gs(next, "header_protection_key"))
					}
					state.profile = m
					return nil
				},
				restart: func(node string, m M) error {
					calls++
					if (scenario == "restart-failed" || scenario == "stopped") && calls == 1 {
						stopped = scenario == "stopped"
						return errors.New(gs(next, "header_protection_key"))
					}
					if !netEqual(m, state.profile) {
						t.Fatal("restart before patch")
					}
					return nil
				}}
			rec, preview := M{}, M{}
			snap := M{"self": M{"ID": state.node}, "online": true, "backend_state": "Running"}
			if e := prepareAWGPlan(next, state, snap, rec, preview); e != nil {
				t.Fatal(e)
			}
			if scenario == "stale" {
				state.profile = M{}
			}
			var logs []string
			result, e := a.apply(rec, func(msg string) { logs = append(logs, msg) })
			if scenario == "stale" {
				if e == nil || s.awgPending() || calls != 0 {
					t.Fatal("stale preview applied")
				}
				return
			}
			if scenario == "restart-failed" || scenario == "patch-error" || scenario == "stopped" {
				if scenario == "stopped" && (starts != 1 || calls != 2) {
					t.Fatal("missing controlled service recovery")
				}
				if e == nil || s.awgPending() || !netEqual(state.profile, previous) || strings.Contains(e.Error(), gs(next, "header_protection_key")) {
					t.Fatal("rollback failed or leaked profile")
				}
				return
			}
			if e != nil || !netEqual(state.profile, next) || calls != 1 {
				t.Fatal("apply failed", e)
			}
			trial, e := s.awgReadTrial()
			if e != nil || trial == nil || trial.Phase != "pending" || trial.Deadline < time.Now().Unix()+115 {
				t.Fatal("trial not armed")
			}
			if info, e := os.Stat(s.awgPath()); e != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
				t.Fatal("private rollback record missing")
			}
			if _, e = a.finish("another", true); e == nil {
				t.Fatal("accepted mismatched trial")
			}
			if e = a.recoverExpired(); e != nil || calls != 1 {
				t.Fatal("rolled back an active trial")
			}
			switch scenario {
			case "confirm":
				if _, e = a.finish(trial.ID, true); e != nil || !netEqual(state.profile, next) || calls != 1 {
					t.Fatal("confirm failed", e)
				}
			case "manual":
				if _, e = a.finish(trial.ID, false); e != nil || !netEqual(state.profile, previous) {
					t.Fatal("revert failed")
				}
			case "expired", "crash", "clock-reset":
				trial.Deadline = time.Now().Unix() - 1
				if scenario == "clock-reset" {
					trial.Deadline = time.Now().Unix() + 86400
				}
				if scenario == "crash" {
					trial.Phase = "applying"
					trial.Deadline = 0
				}
				if e = writeJSON(s.awgPath(), trial); e != nil {
					t.Fatal(e)
				}
				a.s = NewService(s.state)
				if scenario == "clock-reset" && a.s.awgPublicTrial()["remaining"] != int64(0) {
					t.Fatal("public trial advertised extended confirmation after clock reset")
				}
				if _, e = a.finish(trial.ID, true); e == nil {
					t.Fatal("accepted stale confirmation")
				}
				if e = a.recoverExpired(); e != nil || !netEqual(state.profile, previous) || calls != 2 {
					t.Fatal("failed to recover after restart", e)
				}
			case "changed":
				state.node = "other"
				if _, e = a.finish(trial.ID, false); e == nil || calls != 1 || !s.awgPending() {
					t.Fatal("overwrote another identity")
				}
				return
			}
			if s.awgPending() {
				t.Fatal("left rollback file behind")
			}
			audit, _ := os.ReadFile(s.audit)
			visible := string(jsonBytes([]any{preview, logs, result})) + string(audit)
			for _, p := range []M{previous, next} {
				if strings.Contains(visible, gs(p, "header_protection_key")) || strings.Contains(visible, "header_protection_key") {
					t.Fatal("profile in public output")
				}
			}
		})
	}
}

func TestAWGLocalAPIScope(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux Unix socket test")
	}
	path := filepath.Join(t.TempDir(), "t.sock")
	listener, e := net.Listen("unix", path)
	if e != nil {
		t.Fatal(e)
	}
	var applied = make(chan M, 1)
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "local-tailscaled.sock" {
			t.Error("bad local host")
		}
		switch r.URL.Path {
		case "/localapi/v0/status":
			_, _ = w.Write([]byte(`{"Self":{"ID":"expected"}}`))
		case "/localapi/v0/packet-transport":
			_, _ = w.Write([]byte(`{"active_mode":"native","desired_mode":"native","awg_configured":true,"pending_restart":false}`))
		case "/localapi/v0/prefs":
			if r.Method == "PATCH" {
				var m M
				if json.NewDecoder(r.Body).Decode(&m) != nil {
					t.Error("bad PATCH body")
				}
				applied <- m
			}
			_, _ = w.Write([]byte(`{"Persist":{"PrivateNodeKey":"never-send"},"AmneziaWG":{"RandomTrailers":true}}`))
		default:
			http.Error(w, "never-print", 400)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	if _, e = awgSocketFor("other", []string{path}); e == nil {
		t.Fatal("matched another daemon")
	}
	socket, e := awgSocketFor("expected", []string{path})
	if e != nil {
		t.Fatal(e)
	}
	status, e := readAWGLocal(socket, "expected")
	if e != nil || !status.editable || awgMode(status.profile) != "awg31" {
		t.Fatal("read failed", e)
	}
	profile := sampleAWG(t, "cc")
	if e = patchAWGLocal(socket, profile); e != nil {
		t.Fatal(e)
	}
	if m := <-applied; len(m) != 2 || !gb(m, "AmneziaWGSet") || !netEqual(gm(m, "AmneziaWG"), profile) {
		t.Fatal("PATCH changed unrelated preferences")
	}
	if e = awgLocal(socket, "GET", "unknown", nil, nil); e == nil || strings.Contains(e.Error(), "never-print") {
		t.Fatal("LocalAPI response disclosed")
	}
}
