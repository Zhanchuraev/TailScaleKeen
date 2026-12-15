package main

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPanelAssetURLSpelling(t *testing.T) {
	const current = "https://github.com/Zhanchuraev/TailscaleKeen/releases/download/v1.11.1/tailscalekeen-linux-arm64"
	old := strings.Replace(current, "TailscaleKeen", "TailScaleKeen", 1)
	for _, url := range []string{current, old} {
		if !panelAssetURLMatches(url, "1.11.1", binaryAsset) ||
			!panelAssetURLMatches(url+".sha256", "1.11.1", binaryAsset+".sha256") {
			t.Fatal("expected official asset", url)
		}
		for _, bad := range []string{
			strings.Replace(url, "Zhanchuraev", "someone", 1),
			strings.Replace(url, "github.com/", "github.com.example.org/", 1),
			strings.Replace(url, "/v1.11.1/", "/v1.10.0/", 1),
			strings.Replace(url, "-arm64", "-ARM64", 1),
			url + "?download=1", url + ".sha256",
		} {
			if panelAssetURLMatches(bad, "1.11.1", binaryAsset) {
				t.Fatal("unexpected match", bad)
			}
		}
	}
}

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

func TestActivationKeepsBothInstallationsWhenRollbackStopFails(t *testing.T) {
	root := t.TempDir()
	at := func(path string) string { return filepath.Join(root, strings.TrimPrefix(path, "/")) }
	app := at(appPath)
	previous := filepath.Join(filepath.Dir(app), ".tailscale-panel-previous")
	candidate := filepath.Join(root, "candidate")
	newBinary := "#!/bin/sh\necho " + Version + "\n"
	for path, data := range map[string]string{
		at(panelInit):                               "old service\n",
		filepath.Join(app, serverFile):              "old server\n",
		filepath.Join(app, "VERSION"):               "1.2.0\n",
		filepath.Join(at(liveState), "config.json"): "{\"port\":8155}\n",
		candidate: newBinary,
	} {
		if err := putFile(path, []byte(data), 0755); err != nil {
			t.Fatal(err)
		}
	}
	stopErr := errors.New("shutdown still in progress")
	var calls []string
	err := activatePanelAt(root, candidate, M{"port": 8155}, nil,
		func(_ string, action string, _ time.Duration) error {
			calls = append(calls, action)
			if action == "stop" && len(calls) == 3 {
				return stopErr
			}
			return nil
		},
		func(M, string, bool) bool { return false },
		func(*Service, M) (any, error) { t.Fatal("integration after bad health"); return nil, nil })
	if !errors.Is(err, stopErr) || !reflect.DeepEqual(calls, []string{"stop", "start", "stop"}) {
		t.Fatalf("rollback continued after a stop failure: calls=%v err=%v", calls, err)
	}
	for path, expected := range map[string]string{
		filepath.Join(app, serverFile):      newBinary,
		filepath.Join(previous, serverFile): "old server\n",
		at(panelInit):                       string(panelServiceScript),
	} {
		current, err := os.ReadFile(path)
		if err != nil || string(current) != expected {
			t.Fatalf("file changed while panel could still be active: %s (%v)", path, err)
		}
	}
}

func TestPanelServiceKeepsPIDAfterExecutableIsReplaced(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux /proc")
	}
	const fixtureEnv = "TAILSCALEKEEN_TEST_PANEL_PROCESS"
	if os.Getenv(fixtureEnv) == "1" {
		time.Sleep(40 * time.Second)
		return
	}
	root := t.TempDir()
	at := func(path string) string { return filepath.Join(root, strings.TrimPrefix(path, "/")) }
	server := filepath.Join(at(appPath), serverFile)
	if err := os.MkdirAll(filepath.Dir(server), 0755); err != nil {
		t.Fatal(err)
	}
	fixture, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err = copyAtomic(fixture, server, 0755); err != nil {
		t.Fatal(err)
	}
	process := exec.Command(server, "-test.run=^TestPanelServiceKeepsPIDAfterExecutableIsReplaced$")
	process.Env = append(os.Environ(), fixtureEnv+"=1")
	if err = process.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = process.Process.Kill()
		_ = process.Wait()
	})
	init, pidFile := at(panelInit), at("/opt/var/run/tailscale-panel.pid")
	pid := strconv.Itoa(process.Process.Pid) + "\n"
	paths := strings.NewReplacer(
		"/opt/share/", filepath.ToSlash(at("/opt/share"))+"/",
		"/opt/var/", filepath.ToSlash(at("/opt/var"))+"/",
		"/opt/etc/", filepath.ToSlash(at("/opt/etc"))+"/",
	)
	script := paths.Replace(string(panelServiceScript))
	if err = putFile(init, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	if err = putFile(pidFile, []byte(pid), 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("sh", init, "status").CombinedOutput(); err != nil {
		t.Fatalf("initial status: %v %s", err, output)
	}
	if err = copyAtomic(fixture, server, 0755); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"stop", "start", "restart"} {
		output, err := exec.Command("sh", init, action).CombinedOutput()
		if err == nil || !strings.Contains(string(output), "different executable inode") {
			t.Fatalf("%s accepted a second executable: %v %s", action, err, output)
		}
		current, err := os.ReadFile(pidFile)
		if err != nil || string(current) != pid {
			t.Fatalf("%s lost the panel PID: %q %v", action, current, err)
		}
	}
	running, err := os.ReadFile(filepath.Join("/proc", strings.TrimSpace(pid), "cmdline"))
	if err != nil || !strings.HasPrefix(string(running), server+"\x00") {
		t.Fatalf("original panel process was lost: %v", err)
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

func TestPanelRecoveryAfterClockChange(t *testing.T) {
	for _, tc := range []struct {
		age    time.Duration
		active bool
	}{
		{10 * time.Second, true},
		{2 * time.Minute, false},
		{-24 * time.Hour, false},
	} {
		t.Run(tc.age.String(), func(t *testing.T) {
			s := NewService(t.TempDir())
			rec := M{"started_at": time.Now().Add(-tc.age).Unix(), "token": "test"}
			if err := updateJournal(s.state, rec, "prepared", nil); err != nil {
				t.Fatal(err)
			}
			if _, err := recoverPanel(s); err != nil || s.updateActive() != tc.active {
				t.Fatalf("unexpected panel update state after recovery: %v", err)
			}
			if !tc.active {
				got := s.updateRecord()
				if gs(got, "state") != "error" || got["token"] != nil {
					t.Fatal("orphaned panel update was not finalized")
				}
			}
		})
	}
}

func TestClientRollbackErrorVisibleToJobs(t *testing.T) {
	cause := E("activation failed", 502)
	if clientRollbackFailure(cause, nil) != cause {
		t.Fatal("successful recovery changed original error")
	}
	err := clientRollbackFailure(cause, E("restart failed", 502))
	if got := errMsg(err); got != "activation failed; client rollback: restart failed" {
		t.Fatal("recovery failure missing from job error", got)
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
