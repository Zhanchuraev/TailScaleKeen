package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestEntwareInitBridges(t *testing.T) {
	for name, script := range map[string]string{"panel-service": string(panelServiceScript), "legacy-policy-service": legacyNativeInit} {
		if script != "#!/bin/sh\nexec "+appPath+"/"+serverFile+" "+name+" \"$@\"\n" {
			t.Fatalf("unexpected %s launcher: %q", name, script)
		}
		for _, args := range [][]string{{name, "install"}, {name, "start", "--purge"}, {name, "panel-worker"}} {
			if err := manageCLI(args); err == nil {
				t.Fatalf("accepted %q", args)
			}
		}
	}
}

func TestInitProcessIdentity(t *testing.T) {
	root := t.TempDir()
	r := routerAt(&Service{}, root)
	panel, policy := r.initService(false), r.initService(true)
	const pid = 321
	dir := r.path("/proc/321")
	if err := putFile(panel.exe, []byte("server"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(panel.exe, filepath.Join(dir, "exe")); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		args          []string
		panel, policy serviceProcess
	}{
		{panel.argv, serviceCurrent, serviceInactive},
		{policy.argv, serviceInactive, serviceCurrent},
		{[]string{panel.argv[0], "panel-worker"}, serviceInactive, serviceInactive},
		{[]string{panel.argv[0], "status"}, serviceInactive, serviceInactive},
		{[]string{panel.argv[0], "--state", "/tmp/other"}, serviceInactive, serviceInactive},
		{[]string{panel.argv[0], "legacy-policy-daemon", "x"}, serviceInactive, serviceInactive},
	} {
		if err := putFile(filepath.Join(dir, "cmdline"), []byte(strings.Join(test.args, "\x00")+"\x00"), 0600); err != nil {
			t.Fatal(err)
		}
		for i, s := range []initService{panel, policy} {
			got, err := s.process(pid)
			if got != []serviceProcess{test.panel, test.policy}[i] || err != nil {
				t.Fatalf("identity of %q for %v: %v %v", test.args, s.argv, got, err)
			}
		}
	}
}

func TestInitServiceRejectsInvalidFilesAndConcurrentCommands(t *testing.T) {
	root := t.TempDir()
	r := routerAt(&Service{}, root)
	s := r.initService(false)
	for _, bad := range []string{"-1", "1", "0", "0002", "123\n456", "2147483648", strings.Repeat("3", 128)} {
		if err := putFile(s.pidFile, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.pid(); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if err := os.Remove(s.pidFile); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "unrelated")
	if err := putFile(other, []byte("999\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, s.pidFile); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pid(); err == nil {
		t.Fatal("accepted symlinked PID file")
	}
	if err := os.Remove(s.pidFile); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(s.lock), 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := legacyLock(s.lock)
	if err != nil || lock == nil {
		t.Fatalf("lock: %v", err)
	}
	defer lock.Close()
	for _, action := range []string{"stop", "restart", "start"} {
		if err := s.control(action, io.Discard); err == nil || !strings.Contains(err.Error(), "in progress") {
			t.Fatalf("%s: %v", action, err)
		}
	}
	var out strings.Builder
	if err := s.control("status", &out); err == nil || out.String() != "stopped\n" {
		t.Fatalf("status: %v %q", err, out.String())
	}
	if err := os.MkdirAll(filepath.Dir(s.log), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, s.log); err != nil {
		t.Fatal(err)
	}
	if log, err := openPanelLog(s.log); err == nil {
		log.Close()
		t.Fatal("accepted symlinked log")
	}
	if err := os.Remove(s.log); err != nil {
		t.Fatal(err)
	}
	if err := putFile(s.log, make([]byte, 1<<20), 0600); err != nil {
		t.Fatal(err)
	}
	log, err := openPanelLog(s.log)
	if err != nil {
		t.Fatal(err)
	}
	log.Close()
	for name, size := range map[string]int64{s.log: 0, s.log + ".1": 1 << 20} {
		st, err := os.Stat(name)
		if err != nil || st.Size() != size || st.Mode().Perm() != 0600 {
			t.Fatalf("log %s: %v %v", name, st, err)
		}
	}
}

// Use a copy of the test process in its own session. The fixture never calls
// the panel server, Tailscale, or the real policy synchronization code.
func TestInitServiceRoundTrip(t *testing.T) {
	const env = "TAILSCALEKEEN_INIT_FIXTURE"
	if kind := os.Getenv(env); kind == "panel" || kind == "policy" {
		if kind == "policy" {
			if err := nativeAtomic("policy.pid", []byte(strconv.Itoa(os.Getpid())+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(45 * time.Second)
		return
	}
	for _, kind := range []string{"panel", "policy"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			r := routerAt(&Service{}, root)
			s := r.initService(kind == "policy")
			state := filepath.Dir(s.lock)
			if err := os.MkdirAll(state, 0700); err != nil {
				t.Fatal(err)
			}
			s.proc = "/proc"
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			s.exe = filepath.Join(root, "fixture")
			if err := copyAtomic(exe, s.exe, 0755); err != nil {
				t.Fatal(err)
			}
			s.argv = []string{s.exe, "-test.run=^TestInitServiceRoundTrip$"}
			s.stopTimeout = 3 * time.Second
			syncs := 0
			t.Setenv(env, kind)
			if kind == "policy" {
				s.pidFile = filepath.Join(root, "policy.pid")
				if err := putFile(s.status, []byte("status\n"), 0600); err != nil {
					t.Fatal(err)
				}
				s.syncPolicy = func() error { syncs++; return nil }
			}
			if err := withOpLock(state, func() error { return s.control("start", io.Discard) }); err != nil {
				t.Fatal(err)
			}
			pid, err := s.pid()
			if err != nil || pid <= 1 {
				t.Fatalf("child PID: %d %v", pid, err)
			}
			p, err := os.FindProcess(pid)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Kill(); _, _ = p.Wait() })
			if err := s.control("start", io.Discard); err != nil {
				t.Fatal(err)
			}
			if next, err := s.pid(); err != nil || next != pid {
				t.Fatalf("lost active PID: %d %v", next, err)
			}
			var out strings.Builder
			want := "running " + strconv.Itoa(pid) + "\n"
			if kind == "policy" {
				want = "status\n"
				if syncs != 1 {
					t.Fatalf("unexpected sync count: %d", syncs)
				}
			}
			if err := s.control("status", &out); err != nil || out.String() != want {
				t.Fatalf("status: %q %v", out.String(), err)
			}
			for range 2 {
				if err := s.control("stop", io.Discard); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Lstat(s.pidFile); !os.IsNotExist(err) {
				t.Fatalf("PID retained: %v", err)
			}
			status, err := p.Wait()
			if err != nil || status.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
				t.Fatalf("child shutdown: %v %v", status, err)
			}
			if kind == "policy" {
				fail := errors.New("sync failed")
				s.syncPolicy = func() error { return fail }
				if err := s.control("start", io.Discard); !errors.Is(err, fail) {
					t.Fatalf("sync failure: %v", err)
				}
			}
		})
	}
}
