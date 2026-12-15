package main

import (
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

//go:embed scripts/S98tailscale-panel
var panelServiceScript []byte

const launcherScript = "#!/bin/sh\nexec /opt/share/tailscale-panel/tailscalekeen-server \"$@\"\n"

func putFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".panel-file-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err != nil {
		return err
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}

type savedFile struct {
	path    string
	data    []byte
	mode    os.FileMode
	present bool
}

func snapshotFile(p string) (savedFile, error) {
	out := savedFile{path: p}
	fi, e := os.Lstat(p)
	if errors.Is(e, os.ErrNotExist) {
		return out, nil
	}
	if e != nil {
		return out, e
	}
	if !fi.Mode().IsRegular() {
		return out, E("Unexpected file type: " + p)
	}
	out.present = true
	out.mode = fi.Mode().Perm()
	out.data, e = os.ReadFile(p)
	return out, e
}
func (f savedFile) restore() error {
	if f.present {
		return putFile(f.path, f.data, f.mode)
	}
	if err := os.Remove(f.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
func localService(init, action string, timeout time.Duration) error {
	_, err := run([]string{init, action}, timeout, true, "")
	return err
}
func activatePanel(binary string, cfg M, rec M) error {
	return activatePanelAt("/", binary, cfg, rec, localService, nativeHealth, func(s *Service, cfg M) (any, error) {
		if gb(cfg, "managed_policy_sync") {
			if _, err := routerOp(s, "install-integration", nil); err != nil {
				return nil, err
			}
		}
		return routerOp(s, "legacy-migrate", nil)
	})
}

// The caller holds the installation's operation lock until activation or recovery finishes.
func activatePanelAt(root, binary string, cfg M, rec M,
	control func(string, string, time.Duration) error, check func(M, string, bool) bool,
	finish func(*Service, M) (any, error)) (failure error) {
	under := func(path string) string { return filepath.Join(root, strings.TrimPrefix(path, "/")) }
	appDir, state, init := under(appPath), under(liveState), under(panelInit)

	if err := os.MkdirAll(filepath.Dir(appDir), 0755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(appDir), ".tailscalekeen-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err = copyAtomic(binary, filepath.Join(stage, serverFile), 0755); err != nil {
		return err
	}
	version, err := firstVersion(filepath.Join(stage, serverFile), "--version")
	if err != nil || version != Version {
		return E("Staged Go server failed its version probe")
	}
	if err = putFile(filepath.Join(stage, "VERSION"), []byte(Version+"\n"), 0644); err != nil {
		return err
	}
	mutables := []string{init, under("/opt/bin/tailscale-panel"), under("/opt/bin/tailscalekeen")}
	for _, name := range []string{"config.json", "manifest.json", "auth.json", "account-state.json", "setup.json", "setup.token"} {
		mutables = append(mutables, filepath.Join(state, name))
	}
	if gb(cfg, "managed_policy_sync") {
		mutables = append(mutables, under(integrationHook))
	}
	var originals []savedFile
	for _, path := range mutables {
		file, e := snapshotFile(path)
		if e != nil {
			return e
		}
		originals = append(originals, file)
	}
	previous := filepath.Join(filepath.Dir(appDir), ".tailscale-panel-previous")
	had := fileExists(appDir)
	stopped, swapped, moved := false, false, false
	policy := legacyUpdate{r: routerAt(&Service{state: state}, root), control: control}
	if had && !fileExists(init) {
		return E("Existing panel service is missing; examine installation before migration")
	}
	old := readJSON(filepath.Join(state, "config.json"))
	oldVersion := gs(old, "version")
	if oldVersion == "" {
		b, _ := os.ReadFile(filepath.Join(appDir, "VERSION"))
		oldVersion = strings.TrimSpace(string(b))
	}
	wasConfigured := gs(readJSON(filepath.Join(state, "auth.json")), "password_hash") != ""
	defer func() {
		if failure == nil || (!stopped && !swapped) {
			return
		}
		var errs []error
		if swapped {
			if e := control(init, "stop", 250*time.Second); e != nil {
				failure = errors.Join(failure, fmt.Errorf("stop new panel for rollback: %w", e))
				return
			}
			if policy.attempted {
				if e := policy.stop(); e != nil {
					e = fmt.Errorf("stop new S07 policy for rollback: %w", e)
					if policy.daemon() != legacyInactive {
						// Keep both trees and bring the panel back on the same
						// version as the daemon that refused to stop.
						failure = errors.Join(failure, e, control(init, "start", 35*time.Second))
						return
					}
					errs = append(errs, e)
				}
			}
			if e := os.RemoveAll(appDir); e != nil {
				errs = append(errs, e)
			}
		}
		if moved {
			if e := os.Rename(previous, appDir); e != nil {
				errs = append(errs, e)
			}
		}
		for _, file := range originals {
			if e := file.restore(); e != nil {
				errs = append(errs, e)
			}
		}
		if policy.stopped {
			if e := policy.start(); e != nil {
				errs = append(errs, fmt.Errorf("restore previous S07 policy: %w", e))
			}
		}
		if stopped {
			if e := control(init, "start", 35*time.Second); e != nil {
				errs = append(errs, e)
			} else if !check(old, oldVersion, wasConfigured) {
				errs = append(errs, E("Previous panel did not pass its health check"))
			}
		}
		failure = errors.Join(append([]error{failure}, errs...)...)
		if rec != nil && len(errs) == 0 && stopped {
			_ = updateJournal(state, rec, "rolled_back", failure)
		}
	}()
	if had {
		if err = control(init, "stop", 250*time.Second); err != nil {
			return err
		}
		stopped = true
		if err = policy.stop(); err != nil {
			return fmt.Errorf("stop S07 policy for upgrade: %w", err)
		}
		if err = os.RemoveAll(previous); err != nil {
			return err
		}
		if err = os.Rename(appDir, previous); err != nil {
			return err
		}
		moved = true
	}
	if err = os.Rename(stage, appDir); err != nil {
		return err
	}
	swapped = true
	if err = putFile(init, panelServiceScript, 0755); err != nil {
		return err
	}
	for _, path := range []string{under("/opt/bin/tailscalekeen"), under("/opt/bin/tailscale-panel")} {
		if err = putFile(path, []byte(launcherScript), 0755); err != nil {
			return err
		}
	}
	config := M{}
	for k, v := range cfg {
		config[k] = v
	}
	config["version"] = Version
	if err = writeJSON(filepath.Join(state, "config.json"), config); err != nil {
		return err
	}
	accounts := NewAccounts(state)
	if err = accounts.ensureAccount(true); err != nil {
		return err
	}
	m := readJSON(filepath.Join(state, "manifest.json"))
	m["version"] = Version
	if m["schema"] == nil {
		m["schema"] = 1
	}
	created := strList(m["created"])
	for _, p := range []string{appDir, state, init, under("/opt/bin/tailscalekeen"), under("/opt/bin/tailscale-panel")} {
		if !contains(created, p) {
			created = append(created, p)
		}
	}
	m["created"] = created
	if err = writeJSON(filepath.Join(state, "manifest.json"), m); err != nil {
		return err
	}
	if rec != nil {
		if err = updateJournal(state, rec, "checking", nil); err != nil {
			return err
		}
	}
	if policy.stopped {
		if err = policy.start(); err != nil {
			return fmt.Errorf("start updated S07 policy: %w", err)
		}
	}
	if err = control(init, "start", 35*time.Second); err != nil {
		return err
	}
	if !check(config, Version, wasConfigured) {
		return E("New panel did not pass HTTP health check")
	}
	svc := NewService(state)
	legacy, err := finish(svc, config)
	if err != nil {
		return err
	}
	if rec != nil {
		rec["legacy_integration"] = legacy
		if err = updateJournal(state, rec, "done", nil); err != nil {
			return err
		}
	}
	// A 1.2.x update may have staged a Python bridge. It is only needed for the first transition.
	for _, name := range []string{"candidate", "candidate-server"} {
		if err := os.RemoveAll(filepath.Join(state, "panel-update", name)); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
	return nil
}

var initTUNRE = regexp.MustCompile(`(?:^|[\s"'])--tun(?:=|\s+)["']?([^\s"';\\]+)`)

func installedTUN() (string, error) {
	if !fileExists(clientInit) {
		return "", nil
	}
	raw, err := os.ReadFile(clientInit)
	if err != nil {
		return "", err
	}
	names := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range initTUNRE.FindAllStringSubmatch(line, -1) {
			names[m[1]] = true
		}
	}
	if len(names) != 1 {
		return "", E("Cannot identify the TUN of S06tailscaled")
	}
	for tun := range names {
		if !tunRE.MatchString(tun) {
			break
		}
		return tun, nil
	}
	return "", E("Unsupported client interface")
}
func installNative(port int, panelOnly bool) error {
	if os.Geteuid() != 0 || runtime.GOARCH != "arm64" || !fileExists("/opt/bin/opkg") {
		return E("Run on an Entware ARM64 router as root")
	}
	if port < 1024 || port > 65535 {
		return E("Invalid panel port")
	}
	state := liveState
	if err := os.MkdirAll(state, 0700); err != nil {
		return err
	}
	if err := freeSpace(state, 64); err != nil {
		return err
	}
	return withOpLock(state, func() error {
		cfg := readJSON(filepath.Join(state, "config.json"))
		s := NewService(state)
		if s.updateActive() {
			return E("Wait for the current panel update", 409)
		}
		self, err := os.Executable()
		if err != nil {
			return err
		}
		hasPanel := fileExists(appPath)
		if !hasPanel {
			hostPort := fmt.Sprintf("0.0.0.0:%d", port)
			listener, err := net.Listen("tcp4", hostPort)
			if err != nil {
				return err
			}
			listener.Close()
		}
		if cfg["port"] == nil {
			cfg["port"] = port
		}
		if cfg["bind"] == nil {
			cfg["bind"] = "0.0.0.0"
		}
		if panelOnly && hasPanel {
			return journalInstall(self, cfg)
		}
		if err := recoverFreshClient("/", state, panelOnly, verifiedRunningTUN, availableNativeTUN); err != nil {
			return err
		}
		existing, err := verifiedRunningTUN("/")
		if err != nil {
			return err
		}
		initTun, err := installedTUN()
		if err != nil {
			return err
		}
		if existing != "" && existing != initTun {
			return E("Existing client and S06tailscaled use different interfaces")
		}
		if initTun == "" {
			for _, path := range []string{"/opt/bin/tailscale", "/opt/bin/tailscaled", "/opt/sbin/tailscale", "/opt/sbin/tailscaled"} {
				if fileExists(path) {
					return E("Existing Tailscale files without a supported S06tailscaled service; inspect the installation")
				}
			}
		}
		tun := initTun
		if tun == "" {
			if panelOnly {
				return E("Panel-only install requires an existing supported Tailscale client")
			}
			tun, err = availableNativeTUN("/")
			if err != nil {
				return err
			}
		}
		if configured := gs(cfg, "tun"); configured != "" && configured != tun {
			return E("Configured tunnel disagrees with the router client")
		}
		cfg["tun"] = tun
		s.tun = tun
		if cfg["managed_policy_sync"] == nil {
			cfg["managed_policy_sync"] = !fileExists("/opt/etc/init.d/S07tailscale-policy") && !fileExists("/opt/etc/ndm/netfilter.d/95-tailscale-policy.sh") && !fileExists("/opt/etc/ndm/netfilter.d/99-tailscale.sh")
		}
		if !panelOnly {
			if _, err = updateClient(s, initTun == ""); err != nil {
				return err
			}
		}
		if initTun == "" {
			if err = putFile(clientInit, []byte(freshInitScript(tun)), 0755); err != nil {
				return err
			}
			if err = os.Remove(freshJournal(state)); err != nil {
				return err
			}
		}
		defaults, err := routerOp(s, "native-defaults", nil)
		if err != nil {
			return err
		}
		if _, err = routerOp(s, "native-apply", M{"fields": defaults}); err != nil {
			return err
		}
		actual, err := verifiedRunningTUN("/")
		if err != nil {
			return err
		}
		if actual == "" {
			if err = localService(clientInit, "start", 65*time.Second); err != nil {
				return err
			}
		}
		for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
			actual, err = verifiedRunningTUN("/")
			if err != nil {
				return err
			}
			if actual == tun {
				return journalInstall(self, cfg)
			}
		}
		return E("Tailscale did not return with the expected tunnel")
	})
}
func journalInstall(self string, cfg M) error {
	s := NewService(liveState)
	if err := previousReceipt(s); err != nil {
		return err
	}
	rec := M{"id": randHex(12), "version": Version, "from_version": gs(cfg, "version"), "started_at": time.Now().Unix(), "worker_pid": os.Getpid()}
	if err := updateJournal(liveState, rec, "installing", nil); err != nil {
		return err
	}
	err := activatePanel(self, cfg, rec)
	if err != nil && gs(rec, "state") != "rolled_back" {
		_ = updateJournal(liveState, rec, "error", err)
	}
	return err
}
func lifecycleCLI(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	printResult := func(v any, err error) (bool, error) {
		if err == nil {
			fmt.Println(string(jsonBytes(v)))
		}
		return true, err
	}
	switch args[0] {
	case "install":
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		port := fs.Int("port", 8092, "panel TCP port")
		only := fs.Bool("panel-only", false, "preserve installed Tailscale client")
		if err := fs.Parse(args[1:]); err != nil {
			return true, err
		}
		if fs.NArg() != 0 {
			return true, E("Unexpected install argument")
		}
		return true, installNative(*port, *only)
	case "panel-worker":
		return true, runPanelWorker()
	case "check-update":
		return printResult(panelReleaseInfo())
	case "update", "uninstall":
		if os.Geteuid() != 0 {
			return true, E("Entware root required")
		}
		s := NewService(liveState)
		if args[0] == "uninstall" {
			if len(args) != 2 {
				return true, E("Use uninstall --dry-run or --purge")
			}
			switch args[1] {
			case "--dry-run":
				return printResult(purgePlan(s))
			case "--purge":
				return true, withOpLock(s.state, func() error {
					if s.updateActive() {
						return E("Wait for the panel update before uninstalling", 409)
					}
					return purgeInstalled(s)
				})
			default:
				return true, E("Use uninstall --dry-run or --purge")
			}
		}
		var out any
		err := withOpLock(s.state, func() error { var err error; out, err = schedulePanel(s, nil); return err })
		return printResult(out, err)
	}
	return false, nil
}
