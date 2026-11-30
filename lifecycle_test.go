package main

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestActivationRollbackRestoresLegacyPanel(t *testing.T) {
	root := t.TempDir()
	at := func(path string) string { return filepath.Join(root, strings.TrimPrefix(path, "/")) }
	state, app := at(liveState), at(appPath)
	old := map[string]string{
		at(panelInit):                            "old init\n",
		at("/opt/bin/tailscale-panel"):           "old cli\n",
		filepath.Join(app, "panel", "server.py"): "# old panel fixture\n",
		filepath.Join(app, "VERSION"):            "1.2.0\n",
		filepath.Join(state, "config.json"):      "{\"port\":8155,\"custom\":\"retained\"}\n",
		filepath.Join(state, "auth.json"):        "{\"password_hash\":\"existing-owner\"}\n",
		filepath.Join(state, "manifest.json"):    "{\"schema\":1,\"created\":[]}\n",
		filepath.Join(state, "notes.json"):       "{\"note\":\"retain\"}\n",
	}
	for path, data := range old {
		if err := putFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	binary := filepath.Join(root, "candidate")
	if err := putFile(binary, []byte("#!/bin/sh\necho "+Version+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	var controls, checks []string
	ctrl := func(path, action string, timeout time.Duration) error {
		if path != at(panelInit) {
			t.Fatalf("escaped fixture path %s", path)
		}
		controls = append(controls, action)
		return nil
	}
	health := func(cfg M, v string, account bool) bool {
		if !account || cfg["port"] != float64(8155) {
			t.Fatalf("lost configured account or port %v", cfg)
		}
		checks = append(checks, v)
		return v == "1.2.0"
	}
	rec := M{"id": strings.Repeat("a", 24), "version": Version, "token": strings.Repeat("b", 32)}
	err := activatePanelAt(root, binary, readJSON(filepath.Join(state, "config.json")), rec, ctrl, health, func(*Service, M) (any, error) { t.Fatal("integration after bad health"); return nil, nil })
	if err == nil || !strings.Contains(err.Error(), "HTTP health") {
		t.Fatalf("expected failed health: %v", err)
	}
	if !reflect.DeepEqual(controls, []string{"stop", "start", "stop", "start"}) || !reflect.DeepEqual(checks, []string{Version, "1.2.0"}) {
		t.Fatalf("incorrect rollback lifecycle %v %v", controls, checks)
	}
	for path, before := range old {
		b, e := os.ReadFile(path)
		if e != nil || string(b) != before {
			t.Fatalf("changed %s: %v", path, e)
		}
	}
	for _, path := range []string{at("/opt/bin/tailscalekeen"), filepath.Join(app, serverFile), filepath.Join(state, "account-state.json")} {
		if fileExists(path) {
			t.Errorf("unexpected file after rollback: %s", path)
		}
	}
	j := readJSON(filepath.Join(state, "panel-update", "transaction.json"))
	if gs(j, "state") != "rolled_back" || j["token"] != nil {
		t.Fatalf("bad receipt %v", j)
	}
}

func TestFreshNativeActivationUsesHeldLockAndWritesReceipt(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "opt", "etc", "tailscale-panel")
	if err := os.MkdirAll(state, 0700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "native")
	if err := putFile(bin, []byte("#!/bin/sh\necho "+Version+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	rec := M{"id": strings.Repeat("c", 24), "version": Version}
	err := withOpLock(state, func() error {
		return activatePanelAt(root, bin, M{"bind": "127.0.0.1", "port": 8001}, rec,
			func(_ string, action string, _ time.Duration) error {
				if action != "start" {
					t.Errorf("unexpected %s", action)
				}
				return nil
			},
			func(cfg M, version string, configured bool) bool {
				return version == Version && !configured && gs(cfg, "version") == Version
			},
			func(s *Service, _ M) (any, error) {
				if s.state != state {
					t.Fatal("incorrect router filesystem")
				}
				return M{"state": "absent"}, nil
			})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !fileExists(filepath.Join(state, "account-state.json")) || gs(readJSON(filepath.Join(state, "panel-update", "transaction.json")), "state") != "done" {
		t.Fatal("fresh state not initialized")
	}
}

func TestClientArchiveRejectsRepeatedAndEscapingBinaries(t *testing.T) {
	for _, names := range [][]string{{"usr/tailscale", "usr/tailscaled"}, {"../tailscale", "usr/tailscaled"}, {"usr/tailscale", "usr/tailscaled", "twice/tailscale"}} {
		dir := t.TempDir()
		archive := filepath.Join(dir, "archive.tgz")
		f, e := os.Create(archive)
		if e != nil {
			t.Fatal(e)
		}
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		for _, n := range names {
			if e = tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0755, Size: 1}); e != nil {
				t.Fatal(e)
			}
			if _, e = tw.Write([]byte("x")); e != nil {
				t.Fatal(e)
			}
		}
		if e = tw.Close(); e != nil {
			t.Fatal(e)
		}
		if e = gz.Close(); e != nil {
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
		got := unpackClient(archive, dir)
		valid := len(names) == 2 && names[0] == "usr/tailscale"
		if (got == nil) != valid {
			t.Fatalf("%v -> %v", names, got)
		}
	}
}

func TestReleaseChecksumsBindFilename(t *testing.T) {
	sum := strings.Repeat("a", 64)
	for _, test := range []struct {
		text string
		ok   bool
	}{{sum, true}, {sum + "  " + binaryAsset, true}, {sum + " *" + binaryAsset, true}, {sum + " wrong", false}, {strings.Repeat("z", 64), false}, {sum + " file1 file2", false}} {
		_, err := checksumValue(test.text, binaryAsset)
		if (err == nil) != test.ok {
			t.Errorf("checksum %q: %v", test.text, err)
		}
	}
}

func TestInterruptedFreshClientCanResumeWithoutChangingForeignFiles(t *testing.T) {
	type scenario struct {
		name                    string
		installed               []string
		foreign                 string
		expectInit, expectError bool
	}
	for _, tc := range []scenario{
		{"after first file", []string{"tailscale"}, "", false, false},
		{"before service", []string{"tailscale", "tailscaled"}, "", true, false},
		{"modified external file", []string{"tailscale", "tailscaled"}, "tailscaled", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			state := filepath.Join(root, "opt", "etc", "tailscale-panel")
			stage := filepath.Join(root, "stage")
			for _, n := range []string{"tailscale", "tailscaled"} {
				if err := putFile(filepath.Join(stage, n), []byte("fixture:"+n), 0755); err != nil {
					t.Fatal(err)
				}
			}
			if err := beginFreshClient(state, "opkgtun2", stage); err != nil {
				t.Fatal(err)
			}
			for _, n := range tc.installed {
				v := "fixture:" + n
				if n == tc.foreign {
					v = "foreign"
				}
				if err := putFile(filepath.Join(root, "opt", "bin", n), []byte(v), 0755); err != nil {
					t.Fatal(err)
				}
			}
			idle := func(string) (string, error) { return "", nil }
			free := func(string) (string, error) { return "opkgtun2", nil }
			err := recoverFreshClient(root, state, false, idle, free)
			if (err != nil) != tc.expectError {
				t.Fatalf("unexpected recovery result %v", err)
			}
			init := filepath.Join(root, "opt", "etc", "init.d", "S06tailscaled")
			if fileExists(init) != tc.expectInit || fileExists(freshJournal(state)) != tc.expectError {
				t.Fatalf("incorrect commit state: %v", err)
			}
			for _, n := range tc.installed {
				target := filepath.Join(root, "opt", "bin", n)
				if tc.expectError || tc.expectInit {
					b, e := os.ReadFile(target)
					if e != nil {
						t.Fatal(e)
					}
					want := "fixture:" + n
					if n == tc.foreign {
						want = "foreign"
					}
					if string(b) != want {
						t.Fatal("binary changed", n)
					}
				} else if fileExists(target) {
					t.Fatal("partial owned binary blocks retry", target)
				}
			}
		})
	}
}

func TestPanelRecoveryIgnoresReusedPID(t *testing.T) {
	state := t.TempDir()
	s := NewService(state)
	rec := M{"id": strings.Repeat("b", 24), "state": "prepared", "version": Version, "worker_pid": os.Getpid(), "started_at": time.Now().Add(-time.Hour).Unix()}
	if err := writeJSON(filepath.Join(state, "panel-update", "transaction.json"), rec); err != nil {
		t.Fatal(err)
	}
	if _, err := recoverPanel(s); err != nil || gs(s.updateRecord(), "state") != "error" {
		t.Fatalf("unrelated live PID kept update active: %v", err)
	}
}

func TestWorkerRejectsChangedNativeAndCompatibilityFingerprints(t *testing.T) {
	state := t.TempDir()
	candidate := filepath.Join(state, "panel-update", "candidate-server")
	if err := putFile(candidate, []byte("original native executable"), 0700); err != nil {
		t.Fatal(err)
	}
	hash, err := digestFile(candidate)
	if err != nil {
		t.Fatal(err)
	}
	pin := filepath.Join(state, "panel-update", "candidate", "panel", "go_binary.py")
	if err := putFile(pin, []byte("ARM64_SHA256 = \""+hash+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pinHash, err := digestFile(pin)
	if err != nil {
		t.Fatal(err)
	}
	native := M{"binary_sha256": hash}
	legacy := M{"files": M{"panel/go_binary.py": pinHash}}
	for _, rec := range []M{native, legacy} {
		if err = verifyPreparedWorker(state, candidate, rec); err != nil {
			t.Fatal(err)
		}
	}
	if err = putFile(candidate, []byte("changed"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, rec := range []M{native, legacy} {
		if err = verifyPreparedWorker(state, candidate, rec); err == nil {
			t.Fatal("worker ran with changed fingerprint")
		}
	}
}
