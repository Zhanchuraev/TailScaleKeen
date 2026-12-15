package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHookWaitsForMaintenanceAndNeverRepeatsCallback(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, ".operation.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	err = withOpLock(dir, func() error { t.Fatal("ordinary operation entered busy lock"); return nil })
	if e, ok := asError(err); !ok || e.Status != 409 {
		t.Fatalf("ordinary operation: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		time.Sleep(80 * time.Millisecond)
		done <- syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	}()
	calls := 0
	conflict := E("policy conflict", 409)
	err = withOpLockWait(dir, 2*time.Second, func() error {
		calls++
		return conflict
	})
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if err != conflict || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestNetworkHookContentionIsBoundedAndAudited(t *testing.T) {
	for _, name := range []string{"lan-access-sync", "egress-sync"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := withOpLock(dir, func() error {
				start := time.Now()
				err := runNetworkHook(dir, name, 25*time.Millisecond, io.Discard)
				if e, ok := asError(err); !ok || e.Status != 409 || time.Since(start) < 25*time.Millisecond {
					t.Fatalf("unexpected contention result: %v", err)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			record := readJSON(filepath.Join(dir, "audit.jsonl"))
			details := gm(record, "details")
			if gs(record, "event") != "network_hook_failed" || len(details) != 2 || gs(details, "stage") != "lock" || gs(details, "hook") != name {
				t.Fatalf("unexpected audit: %v", record)
			}
			// No configured LAN or exit: an uncontended run must be a no-op.
			if err := runNetworkHook(dir, name, time.Second, io.Discard); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStartupLANWaitsForInstaller(t *testing.T) {
	dir := t.TempDir()
	hook := filepath.Join(dir, "lan.sh")
	if err := os.WriteFile(hook, []byte(lanHookScript), 0755); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	err := withOpLock(dir, func() error {
		go func() { done <- syncStartupLAN(dir, hook) }()
		select {
		case err := <-done:
			t.Fatalf("startup returned before the installer unlocked: %v", err)
		case <-time.After(2100 * time.Millisecond):
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("startup did not resume after the installer unlocked")
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("unexpected startup failure audit: %v", err)
	}
}

func TestStartupLANIgnoresUnmanagedHooks(t *testing.T) {
	dir := t.TempDir()
	hook := filepath.Join(dir, "lan.sh")
	check := func() {
		t.Helper()
		if err := syncStartupLAN(dir, hook); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, ".operation.lock")); !os.IsNotExist(err) {
			t.Fatal("unmanaged hook triggered network synchronization")
		}
	}
	check()
	if err := os.WriteFile(hook, []byte(lanHookScript), 0644); err != nil {
		t.Fatal(err)
	}
	check()
	if err := os.WriteFile(hook, []byte(strings.Repeat("x", len(lanHookScript))), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hook, 0755); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestExitReloadOnlyRetriesConfirmedMissingTargets(t *testing.T) {
	for _, tc := range []struct {
		name, failure    string
		recover, success bool
		writes           int
	}{
		{"reload", "iptables v1.4.21: Couldn't load target `xkeen_force':No such file or directory", true, true, 2},
		{"missing", "No chain/target/match by that name.", false, false, 1},
		{"foreign", "Couldn't load target 'someone_else':No such file or directory", true, false, 1},
		{"denied", "permission denied", true, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := testNet(t)
			queries, writes := 0, 0
			fail := errors.New(tc.failure)
			n.exec = func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
				cmd := strings.Join(args, " ")
				if strings.Contains(cmd, " -S xkeen_force") {
					queries++
					if !tc.recover || queries == 1 {
						return &RunResult{Code: 1}, nil
					}
					if strings.Contains(cmd, " -t nat ") {
						return &RunResult{Stdout: "-A xkeen_force -j REDIRECT"}, nil
					}
					return &RunResult{Stdout: "-A xkeen_force -j TPROXY"}, nil
				}
				if strings.Contains(cmd, " -A TSP_EXIT_MARK -p udp -j xkeen_force") {
					writes++
					if writes == 1 {
						return nil, fail
					}
					if queries < 3 {
						t.Fatal("retry without checking both proxy targets")
					}
				}
				if strings.Contains(cmd, exitGuard) || strings.Contains(cmd, " -F xkeen") || strings.Contains(cmd, " -X xkeen") {
					t.Fatalf("changed guard or foreign chain: %s", cmd)
				}
				return &RunResult{}, nil
			}
			spec := exitSpec{Family: "4", Tool: "iptables", Source: "100.64.0.0/10", Proxy: true, Enabled: true, NAT: true}
			err := n.replaceExitRules([]exitSpec{spec})
			if (err == nil) != tc.success || writes != tc.writes || (err != nil && !errors.Is(err, fail)) {
				t.Fatalf("writes=%d err=%v", writes, err)
			}
		})
	}
}
