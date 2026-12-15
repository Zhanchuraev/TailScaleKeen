package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func clientReleaseInfo(s *Service) (M, error) {
	if tag := currentAWG(s); tag != "" {
		if tag == awgUnknown {
			return nil, E(awgChannelError, 409)
		}
		// An official update is advisory on this channel. Never route a
		// standard update into a replacement of the user's chosen transport.
		stable := make(chan string, 1)
		go func() { v, _, _ := officialCatalog(); stable <- v }()
		info, err := awgReleaseInfo(tag)
		if err != nil {
			return nil, err
		}
		if v := <-stable; v != "" {
			info["official_latest"] = v
			info["official_newer"] = newer(v, versionOf(awgRunningVersions[tag]))
		}
		return info, nil
	}
	return officialReleaseInfo(s)
}
func officialCatalog() (string, string, error) {
	raw, err := releaseMetadata(stableClient+"?mode=json", 1<<20)
	if err != nil {
		return "", "", err
	}
	var m struct {
		TarballsVersion string
		Tarballs        map[string]string
	}
	if json.Unmarshal([]byte(raw), &m) != nil || !releaseVersionRE.MatchString(m.TarballsVersion) {
		return "", "", E("Invalid official Tailscale release metadata")
	}
	expected := "tailscale_" + m.TarballsVersion + "_arm64.tgz"
	if m.Tarballs["arm64"] != expected {
		return "", "", E("Unexpected Tailscale package name")
	}
	return m.TarballsVersion, expected, nil
}
func officialReleaseInfo(s *Service) (M, error) {
	latest, expected, err := officialCatalog()
	if err != nil {
		return nil, err
	}
	current := installedBinaryVersion(s.ts.bin, "version")
	daemon := installedBinaryVersion(filepath.Join(filepath.Dir(s.ts.bin), "tailscaled"), "--version")
	running := ""
	if current != "" {
		if r, e := s.ts.run(4*time.Second, true, "status", "--json", "--peers=false"); e == nil {
			var status struct{ Version string }
			if json.Unmarshal([]byte(r.Stdout), &status) == nil {
				running = versionOf(status.Version)
			}
		}
	}
	return M{"current": current, "latest": latest, "available": clientNeedsUpdate(latest, current, daemon, running), "daemon_file": daemon, "daemon_running": running, "archive": expected, "source": stableClient, "checked_at": time.Now().Unix()}, nil
}

func installedBinaryVersion(exe, flag string) string {
	r, err := run([]string{exe, flag}, 3*time.Second, true, "")
	if err != nil {
		return ""
	}
	return versionOf(strings.TrimSpace(firstLine(r.Stdout)))
}

func clientNeedsUpdate(latest, cli, daemon, running string) bool {
	if newer(cli, latest) || newer(daemon, latest) || newer(running, latest) {
		return false
	}
	return cli != latest || daemon != latest || (running != "" && running != latest)
}
func unpackClient(file, dir string) error {
	f, e := os.Open(file)
	if e != nil {
		return e
	}
	defer f.Close()
	gz, e := gzip.NewReader(f)
	if e != nil {
		return e
	}
	defer gz.Close()
	tr := tar.NewReader(io.LimitReader(gz, 300<<20))
	seen := map[string]bool{}
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		name := path.Base(h.Name)
		if name != "tailscale" && name != "tailscaled" {
			continue
		}
		if h.Typeflag != tar.TypeReg || seen[name] || h.Size <= 0 || h.Size > 144<<20 || !filepath.IsLocal(filepath.FromSlash(h.Name)) {
			return E("Unsafe Tailscale archive")
		}
		out, e := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
		if e != nil {
			return e
		}
		_, e = io.CopyN(out, tr, h.Size)
		closeErr := out.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		seen[name] = true
	}
	if len(seen) != 2 {
		return E("Incomplete Tailscale archive")
	}
	return nil
}

var clientStates = []string{"/opt/var/tailscaled.state", "/opt/var/lib/tailscale/tailscaled.state", "/opt/var/tailscale/tailscaled.state"}

func machineIdentity() map[string]string {
	m := map[string]string{}
	for _, p := range clientStates {
		if key := gs(readJSON(p), "_machinekey"); key != "" {
			m[p] = key
		}
	}
	return m
}
func clientReady(s *Service, before M) (M, error) {
	for i := 0; i < 35; i++ {
		s.ts.invalidate()
		a, e := s.ts.snapshot(true)
		if e == nil && (gs(before, "backend_state") != "Running" || gs(a, "backend_state") == "Running" && gb(a, "online")) {
			return a, nil
		}
		time.Sleep(2 * time.Second)
	}
	return nil, E("Tailscale client did not return online")
}
func updateClient(s *Service, fresh bool) (result M, failure error) {
	// The panel installer may also invoke this path. It must preserve an
	// existing AWG pair, even when the official client has a newer base version.
	if tag := currentAWG(s); tag != "" {
		if tag == awgUnknown || fresh {
			return nil, E(awgChannelError, 409)
		}
		return M{"version": tag, "channel": "awg", "changed": false}, nil
	}
	return installClientPair(s, fresh, false, nil)
}

// Job reporting uses errMsg, which extracts the first *Error from wrapped
// errors. Keep the rollback failure visible alongside the original cause.
func clientRollbackFailure(cause, rollback error) error {
	if rollback == nil {
		return cause
	}
	return E(scrub(errMsg(cause)+"; client rollback: "+rollback.Error()), 500)
}

// An explicit local repair can replace a third-party build reporting the same
// base version. Never turn an update check into a reinstall or a downgrade.
func canRestoreOfficial(info M) bool {
	latest := gs(info, "latest")
	if !releaseVersionRE.MatchString(latest) {
		return false
	}
	for _, field := range []string{"current", "daemon_file", "daemon_running"} {
		v := gs(info, field)
		if !releaseVersionRE.MatchString(v) || newer(v, latest) {
			return false
		}
	}
	return true
}

// An empty action is the stock installer. Neither a fresh installation
// nor a normal update can request the third-party channel.
func validClientRequest(fresh, awg bool, action string) bool {
	if fresh {
		return !awg && action == ""
	}
	if awg {
		return action == "install_awg" || action == "update_awg"
	}
	return action == "" || action == "restore_official" || action == "repair_official"
}
func installClientPair(s *Service, fresh, awg bool, awgPlan M) (result M, failure error) {
	if runtime.GOARCH != "arm64" {
		return nil, E("Tailscale ARM64 package requires aarch64")
	}
	var info M
	var err error
	action := gs(awgPlan, "action")
	upgrading, restoring, repair := action == "update_awg", action == "restore_official", action == "repair_official"
	if !validClientRequest(fresh, awg, action) {
		return nil, E(awgChannelError, 409)
	}
	if s.awgPending() {
		return nil, E(awgWait, 409)
	}
	if !fresh && fileExists(filepath.Join(s.state, "lan-access-pending.json")) {
		return nil, E("Дождитесь завершения настройки доступа из локальной сети", 409)
	}
	if awg {
		if fresh || s.ts.bin != "/opt/bin/tailscale" {
			return nil, E("Сначала установите стандартный клиент Tailscale")
		}
		if upgrading {
			current := currentAWG(s)
			if current != gs(awgPlan, "awg_current") || gs(awgPlan, "awg_target") != awgTag || !awgNewer(awgTag, current) {
				return nil, E(awgUpdateChanged, 409)
			}
			// Always re-read upstream after confirmation. Never use stale
			// metadata or substitute a new target for the reviewed build.
			release, e := awgReleaseInfo(current)
			if e != nil {
				return nil, e
			}
			if !gb(release, "available") || gs(release, "latest") != awgTag {
				return nil, E(awgUpdateChanged, 409)
			}
		} else {
			if awgClientInstalled(s) {
				return nil, E(awgChanged, 409)
			}
			if err = s.recheckAWGInstall(awgPlan); err != nil {
				return nil, err
			}
		}
		info = M{"latest": awgBase, "available": true}
	} else {
		info, err = officialReleaseInfo(s)
		if err != nil {
			return nil, err
		}
		if restoring || repair {
			if !canRestoreOfficial(info) || restoring && (gs(info, "latest") != gs(awgPlan, "official_target") || currentAWG(s) != gs(awgPlan, "awg_current")) {
				return nil, E(awgOfficialChanged, 409)
			}
			info["available"] = true
		} else if currentAWG(s) != "" {
			return nil, E(awgChannelError, 409)
		}
	}
	ver := gs(info, "latest")
	if !fresh && !gb(info, "available") {
		return M{"version": gs(info, "current"), "changed": false}, nil
	}
	defer s.clientReleases.clear()
	if err = freeSpace(s.state, 240); err != nil {
		return nil, err
	}
	root := filepath.Join(s.state, "client-update")
	if err = os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(root, "stage-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	var hash string
	if awg {
		if err = stageAWGClient(stage, downloadHash); err != nil {
			return nil, err
		}
	} else {
		file := filepath.Join(stage, "client.tgz")
		name := gs(info, "archive")
		if err = downloadChecked(stableClient+name, name, file, 128<<20); err != nil {
			return nil, err
		}
		hash, err = digestFile(file)
		if err != nil {
			return nil, err
		}
		if err = unpackClient(file, stage); err != nil {
			return nil, err
		}
	}
	for _, b := range []struct{ name, flag string }{{"tailscale", "version"}, {"tailscaled", "--version"}} {
		// A fork can report its revision suffix. Its exact bytes were
		// pinned before launch and the full runtime identity is checked below.
		path := filepath.Join(stage, b.name)
		v, check := firstVersion(path, b.flag)
		if awg && check != nil {
			v = installedBinaryVersion(path, b.flag)
		}
		if v != ver {
			return nil, E("Client or daemon version does not match the catalog")
		}
	}
	var before M
	var policies any
	oldKeys := machineIdentity()
	if !fresh {
		before, err = s.ts.snapshot(true)
		if err != nil {
			if awg || restoring || repair {
				return nil, E(awgUnavailable, 503)
			}
			active, e := verifiedRunningTUN("/")
			if e != nil {
				return nil, e
			}
			if active != "" {
				return nil, E("Cannot verify the identity of the running client")
			}
			before = nil
		}
		if restoring {
			live, e := s.readAWG()
			if e != nil {
				return nil, e
			}
			if e = verifyOfficialRestore(currentAWG(s), before, live); e != nil {
				return nil, e
			}
			if live.node != gs(awgPlan, "awg_node") {
				return nil, E(awgChanged, 409)
			}
		}
		if !upgrading && !restoring && !repair && (currentAWG(s) != "" || awgCLIHint(s.ts.bin)) {
			return nil, E(awgChannelError, 409)
		}
		if awg && (gs(before, "backend_state") != "Running" || !gb(before, "online") || idOf(gm(before, "self")) == "") {
			return nil, E(awgChanged, 409)
		}
		if upgrading {
			state, e := s.readAWG()
			if e != nil || !sameAWGState(state, awgPlan) || currentAWG(s) != gs(awgPlan, "awg_current") || gs(before, "version") != awgRunningVersions[gs(awgPlan, "awg_current")] {
				return nil, E(awgChanged, 409)
			}
		}
		if gs(gm(before, "self"), "ID") != "" && len(oldKeys) == 0 {
			return nil, E("Existing Tailscale machine identity could not be verified")
		}
		policies, err = routerOp(s, "policy-list", nil)
		if err != nil {
			return nil, err
		}
	}
	var saved []savedFile
	for _, p := range clientStates {
		if fileExists(p) {
			item, e := snapshotFile(p)
			if e != nil {
				return nil, e
			}
			saved = append(saved, item)
		}
	}
	bins := []string{"tailscale", "tailscaled"}
	previous := filepath.Join(root, "previous")
	if restoring {
		previous = filepath.Join(root, "before-official")
	} else if upgrading {
		previous = filepath.Join(root, "previous-awg")
	} else if awg {
		previous = filepath.Join(root, "before-awg")
	}
	if err = os.MkdirAll(previous, 0700); err != nil {
		return nil, err
	}
	existed := map[string]bool{}
	for _, n := range bins {
		dest := filepath.Join("/opt/bin", n)
		if fileExists(dest) {
			if fresh {
				return nil, E("Unexpected existing client binary")
			}
			if err = copyAtomic(dest, filepath.Join(previous, n), 0700); err != nil {
				return nil, err
			}
			existed[n] = true
		}
	}
	if fresh {
		if err = beginFreshClient(s.state, s.tun, stage); err != nil {
			return nil, err
		}
	}
	for i, item := range saved {
		if err = putFile(filepath.Join(previous, fmt.Sprintf("state-%d.private.json", i)), item.data, 0600); err != nil {
			return nil, err
		}
	}
	var control func(string) error
	var network clientNetworkGuard
	if !fresh {
		control = func(action string) error { return localService(clientInit, action, 65*time.Second) }
		if s.awgPending() {
			return nil, E("Дождитесь подтверждения или отката нового транспорта", 409)
		}
		if !repair && currentAWG(s) != gs(awgPlan, "awg_current") {
			return nil, E(awgChannelError, 409)
		}
		// Do not rely on the state seen in the browser or before download.
		if action == "install_awg" {
			if err = s.recheckAWGInstall(awgPlan); err != nil {
				return nil, err
			}
		}
		network = captureClientNetwork(s, before)
		if err = control("stop"); err != nil {
			if active, probeErr := verifiedRunningTUN("/"); before != nil && probeErr == nil && active == "" {
				err = clientRollbackFailure(err, control("start"))
			}
			return nil, err
		}
		active, e := verifiedRunningTUN("/")
		if e != nil {
			return nil, e
		}
		if active != "" {
			return nil, E("Previous daemon still running; client files were not changed")
		}
	}
	restore := func() error {
		var errs []error
		for _, item := range saved {
			if e := item.restore(); e != nil {
				errs = append(errs, e)
			}
		}
		for _, n := range bins {
			dest := filepath.Join("/opt/bin", n)
			if existed[n] {
				if e := copyAtomic(filepath.Join(previous, n), dest, 0755); e != nil {
					errs = append(errs, e)
				}
			} else if e := os.Remove(dest); e != nil && !errors.Is(e, os.ErrNotExist) {
				errs = append(errs, e)
			}
		}
		return errors.Join(errs...)
	}
	defer func() {
		if failure == nil {
			return
		}
		rollbackErr := rollbackClientPair(verifiedRunningTUN, control, restore, before != nil)
		s.ts.invalidate()
		failure = clientRollbackFailure(failure, rollbackErr)
	}()
	for _, n := range bins {
		if err = copyAtomic(filepath.Join(stage, n), filepath.Join("/opt/bin", n), 0755); err != nil {
			return nil, err
		}
	}
	if !fresh {
		if err = control("start"); err != nil {
			return nil, err
		}
		after, e := clientReady(s, before)
		if e != nil {
			return nil, e
		}
		if strings.SplitN(gs(after, "version"), "-", 2)[0] != ver {
			return nil, E("Running daemon version differs from downloaded version")
		}
		if (restoring || repair) && (gb(after, "awg_capable") || awgBinaryTag(s.ts.bin) != "" || awgCLIHint(s.ts.bin)) {
			return nil, E(awgOfficialChanged, 409)
		}
		if awg && (currentAWG(s) != awgTag || gs(after, "version") != awgLong) {
			return nil, E("Запущена другая сборка Tailscale, восстановление прежнего клиента")
		}
		if awg {
			state, probeErr := s.readAWG()
			if upgrading {
				if probeErr != nil || !sameAWGState(state, awgPlan) {
					return nil, E("После обновления не удалось подтвердить прежний транспорт и профиль Tailscale-AWG.")
				}
			} else if probeErr != nil || !state.editable || len(state.profile) != 0 {
				return nil, E("Не подтверждён стандартный транспорт WireGuard после установки")
			}
		}
		proc, e := run([]string{"pidof", "tailscaled"}, 5*time.Second, true, "")
		if e != nil {
			return nil, e
		}
		id, e := strconv.Atoi(strings.TrimSpace(proc.Stdout))
		if e != nil || id < 1 {
			return nil, E("Ambiguous running daemon PID")
		}
		active, e := os.Stat(fmt.Sprintf("/proc/%d/exe", id))
		if e != nil {
			return nil, e
		}
		dest, e := os.Stat("/opt/bin/tailscaled")
		if e != nil || !os.SameFile(active, dest) {
			return nil, E("Running daemon does not match installed binary")
		}
		if len(oldKeys) > 0 && !reflect.DeepEqual(machineIdentity(), oldKeys) {
			return nil, E("Tailscale machine identity changed")
		}
		if before != nil {
			bs, as := gm(before, "self"), gm(after, "self")
			if gs(bs, "ID") != gs(as, "ID") || !reflect.DeepEqual(bs["TailscaleIPs"], as["TailscaleIPs"]) || !reflect.DeepEqual(before["prefs"], after["prefs"]) {
				return nil, E("Tailscale identity, addresses or preferences changed")
			}
		}
		if _, err = routerOp(s, "policy-sync", M{"policies": policies, "has_exit": gs(gm(after, "prefs"), "ExitNodeID") != ""}); err != nil {
			return nil, err
		}
		if err = network.verify(s, after); err != nil {
			return nil, err
		}
	}
	rec := M{"changed": true, "version": ver, "archive_sha256": hash, "installed_at": time.Now().Unix()}
	if awg {
		delete(rec, "archive_sha256")
		rec["channel"], rec["version"] = "awg", awgTag
		rec["cli_sha256"], rec["daemon_sha256"] = awgCLISHA, awgDaemonSHA
	}
	if err = writeJSON(filepath.Join(root, "receipt.json"), rec); err != nil {
		return nil, err
	}
	return rec, nil
}
