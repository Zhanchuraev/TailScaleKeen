package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestActivationRefreshesOnlyOwnedRunningLegacyPolicy(t *testing.T) {
	shell, err := os.ReadFile("tests/testdata/legacy/S07tailscale-policy.v1.12.txt")
	if err != nil || nativeDigest(string(shell)) != legacyShellInitDigest {
		t.Fatalf("previous S07 fixture: %v", err)
	}
	for _, tc := range []struct {
		name           string
		skip, rollback bool
	}{
		{"running", false, false},
		{"shell-to-go", false, false},
		{"previous-inode", false, false},
		{"stopped", true, false},
		{"disabled", true, false},
		{"foreign-init", true, false},
		{"foreign-launcher", true, false},
		{"foreign-exe", true, false},
		{"other-command", true, false},
		{"missing-record", true, false},
		{"wrong-record", true, false},
		{"missing-baseline", true, true},
		{"rollback-after-health", false, true},
		{"rollback-after-wrong-inode", false, true},
		{"rollback-after-start-error", false, true},
		{"rollback-after-lost-routes", false, true},
		{"rollback-after-lost-exit", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			at := func(path string) string { return filepath.Join(root, strings.TrimPrefix(path, "/")) }
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			put := func(path, text string) { t.Helper(); must(putFile(path, []byte(text), 0755)) }
			app := at(appPath + "/" + serverFile)
			init, pid, status := at(legacyInit), at("/tmp/tailscale-policy.pid"), at(legacyStatusPath)
			proc := at("/proc/321")
			exe := filepath.Join(proc, "exe")
			put(app, "old server")
			put(at(panelInit), "old panel init")
			put(at("/opt/bin/tailscalekeen"), launcherScript)
			original := string(shell)
			if tc.name == "running" {
				original = legacyNativeInit
			}
			put(init, original)
			put(at(liveState+"/config.json"), `{"version":"1.0.0"}`)
			candidate := at("/candidate")
			put(candidate, "#!/bin/sh\necho "+Version+"\n")
			rec := legacyTxn{State: "done", Files: []legacyFile{{Path: legacyInit, Before: legacyOriginalInit, After: nativeDigest(original)}}}
			if tc.name == "wrong-record" {
				rec.Files[0].After = "other"
			}
			if tc.name != "missing-record" {
				must(writeJSON(at(liveState+"/native-legacy.json"), rec))
			}
			route := func(routes int, exit bool) {
				must(writeJSON(status, M{"routes": routes, "native_table": 42, "native_mark": 31, "exit_default": exit}))
			}
			route(8, true)
			put(pid, "321\n")
			args := appPath + "/" + serverFile + "\x00legacy-policy-daemon\x00"
			put(filepath.Join(proc, "cmdline"), args)
			target := app
			switch tc.name {
			case "previous-inode":
				target = at("/opt/share/.tailscale-panel-previous/" + serverFile)
				put(target, "obsolete daemon")
			case "foreign-init":
				put(init, "#!/bin/sh\necho foreign\n")
			case "foreign-launcher":
				put(at("/opt/bin/tailscalekeen"), "#!/bin/sh\necho custom\n")
			case "missing-baseline":
				must(os.Remove(status))
			case "foreign-exe":
				target = at("/other")
				put(target, "foreign daemon")
			case "other-command":
				put(filepath.Join(proc, "cmdline"), args+"extra\x00")
			case "disabled":
				must(os.Chmod(init, 0644))
			}
			if tc.name != "stopped" {
				must(os.Link(target, exe))
			}
			before, err := snapshotFile(init)
			must(err)
			journal, err := snapshotFile(at(liveState + "/native-legacy.json"))
			must(err)
			var calls []string
			control := func(path, action string, _ time.Duration) error {
				if path == at(panelInit) {
					return nil
				}
				if path != init || tc.skip {
					t.Fatalf("unwanted service call: %s %s", path, action)
				}
				server, err := os.ReadFile(app)
				must(err)
				version := "new"
				if string(server) == "old server" {
					version = "old"
				}
				expected := legacyNativeInit
				if version == "old" {
					expected = original
				}
				script, err := os.ReadFile(init)
				must(err)
				r := routerAt(&Service{state: at(liveState)}, root)
				if string(script) != expected {
					t.Fatalf("wrong S07 script for %s %s", action, version)
				}
				_, err = r.legacyPurgePaths()
				must(err)
				calls = append(calls, action+" "+version)
				if action == "stop" {
					return os.Remove(exe)
				}
				if action != "start" {
					t.Fatalf("unexpected action %s", action)
				}
				if version == "new" && tc.name == "rollback-after-start-error" {
					return errors.New("S07 failed")
				}
				source := app
				if version == "new" && tc.name == "rollback-after-wrong-inode" {
					source = at("/opt/share/.tailscale-panel-previous/" + serverFile)
				}
				must(os.Link(source, exe))
				switch {
				case version == "new" && tc.name == "rollback-after-lost-routes":
					route(0, true)
				case version == "new" && tc.name == "rollback-after-lost-exit":
					route(8, false)
				default:
					route(8, true)
				}
				return nil
			}
			check := func(_ M, v string, _ bool) bool { return tc.name != "rollback-after-health" || v == "1.0.0" }
			err = activatePanelAt(root, candidate, M{}, nil, control, check, func(*Service, M) (any, error) { return nil, nil })
			if (err != nil) != tc.rollback {
				t.Fatalf("unexpected activation result: %v", err)
			}
			if tc.skip || tc.rollback {
				for _, old := range []savedFile{before, journal} {
					now, err := snapshotFile(old.path)
					must(err)
					if now.present != old.present || now.mode != old.mode || string(now.data) != string(old.data) {
						t.Fatalf("changed original S07 file: %s", old.path)
					}
				}
			}
			if tc.skip {
				return
			}
			want := []string{"stop old", "start new"}
			if tc.rollback {
				if tc.name != "rollback-after-start-error" {
					want = append(want, "stop new")
				}
				want = append(want, "start old")
			}
			if !slices.Equal(calls, want) {
				t.Fatalf("lifecycle %v, want %v", calls, want)
			}
			installed, err := os.Stat(app)
			must(err)
			running, err := os.Stat(exe)
			must(err)
			v := readJSON(status)
			if !os.SameFile(installed, running) || v["routes"] != float64(8) || v["exit_default"] != true {
				t.Fatal("wrong daemon inode or policy state after activation")
			}
		})
	}
}
