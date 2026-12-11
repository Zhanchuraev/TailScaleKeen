package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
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
		return awgReleaseInfo(tag)
	}
	raw, err := releaseMetadata(stableClient+"?mode=json", 1<<20)
	if err != nil {
		return nil, err
	}
	var m struct {
		TarballsVersion string
		Tarballs        map[string]string
	}
	if json.Unmarshal([]byte(raw), &m) != nil || !releaseVersionRE.MatchString(m.TarballsVersion) {
		return nil, E("Invalid official Tailscale release metadata")
	}
	expected := "tailscale_" + m.TarballsVersion + "_arm64.tgz"
	if m.Tarballs["arm64"] != expected {
		return nil, E("Unexpected Tailscale package name")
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
	return M{"current": current, "latest": m.TarballsVersion, "available": clientNeedsUpdate(m.TarballsVersion, current, daemon, running), "daemon_file": daemon, "daemon_running": running, "archive": expected, "source": stableClient, "checked_at": time.Now().Unix()}, nil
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

func installClientPair(s *Service, fresh, awg bool, awgPlan M) (result M, failure error) {
	if runtime.GOARCH != "arm64" {
		return nil, E("Tailscale ARM64 package requires aarch64")
	}
	var info M
	var err error
	upgrading := awgPlan != nil
	if upgrading && !awg {
		return nil, E(awgChannelError, 409)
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
				return M{"version": currentAWG(s), "changed": false}, nil
			}
			if err = checkAWGBase(s); err != nil {
				return nil, err
			}
		}
		info = M{"latest": awgBase, "available": true}
	} else {
		info, err = clientReleaseInfo(s)
		if err != nil {
			return nil, err
		}
		if gs(info, "channel") == "awg" || currentAWG(s) != "" {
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
		v, e := firstVersion(filepath.Join(stage, b.name), b.flag)
		if e != nil || v != ver {
			return nil, E("Client or daemon version does not match the catalog")
		}
	}
	var before M
	var policies any
	oldKeys := machineIdentity()
	if !fresh {
		before, err = s.ts.snapshot(true)
		if err != nil {
			if awg {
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
		if !upgrading && (currentAWG(s) != "" || awgCLIHint(s.ts.bin)) {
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
	if upgrading {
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
	if !fresh {
		if s.awgPending() {
			return nil, E("Дождитесь подтверждения или отката нового транспорта", 409)
		}
		if upgrading && currentAWG(s) != gs(awgPlan, "awg_current") || !upgrading && currentAWG(s) != "" {
			return nil, E(awgChannelError, 409)
		}
		if err = localService(clientInit, "stop", 65*time.Second); err != nil {
			if active, probeErr := verifiedRunningTUN("/"); probeErr == nil && active == "" {
				_ = localService(clientInit, "start", 65*time.Second)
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
	defer func() {
		if failure == nil {
			return
		}
		if !fresh {
			_ = localService(clientInit, "stop", 65*time.Second)
		}
		var restored []string
		for _, item := range saved {
			if e := item.restore(); e != nil {
				restored = append(restored, e.Error())
			}
		}
		for _, n := range bins {
			dest := filepath.Join("/opt/bin", n)
			if existed[n] {
				if e := copyAtomic(filepath.Join(previous, n), dest, 0755); e != nil {
					restored = append(restored, e.Error())
				}
			} else {
				_ = os.Remove(dest)
			}
		}
		if !fresh {
			if e := localService(clientInit, "start", 65*time.Second); e != nil {
				restored = append(restored, e.Error())
			}
		}
		s.ts.invalidate()
		if len(restored) > 0 {
			failure = fmt.Errorf("%w; client rollback: %s", failure, strings.Join(restored, ", "))
		}
	}()
	for _, n := range bins {
		if err = copyAtomic(filepath.Join(stage, n), filepath.Join("/opt/bin", n), 0755); err != nil {
			return nil, err
		}
	}
	if !fresh {
		if err = localService(clientInit, "start", 65*time.Second); err != nil {
			return nil, err
		}
		after, e := clientReady(s, before)
		if e != nil {
			return nil, e
		}
		if strings.SplitN(gs(after, "version"), "-", 2)[0] != ver {
			return nil, E("Running daemon version differs from downloaded version")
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
