package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const appPath = "/opt/share/tailscale-panel"
const liveState = "/opt/etc/tailscale-panel"
const serverFile = "tailscalekeen-server"
const binaryAsset = "tailscalekeen-linux-arm64"
const releaseRepo = "Zhanchuraev/TailscaleKeen"
const releaseBase = "https://github.com/" + releaseRepo + "/releases/download/v"
const panelInit = "/opt/etc/init.d/S98tailscale-panel"
const clientInit = "/opt/etc/init.d/S06tailscaled"
const stableClient = "https://pkgs.tailscale.com/stable/"

var maxPanelBinary int64 = 32 << 20
var nativeHTTP = &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
	if len(via) > 8 || req.URL.Scheme != "https" || req.URL.User != nil {
		return E("Unexpected download redirect")
	}
	return nil
}}

func downloadTo(url string, w io.Writer, limit int64) error {
	return downloadWithin(context.Background(), url, w, limit)
}

func downloadWithin(ctx context.Context, url string, w io.Writer, limit int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "TailscaleKeen/"+Version)
	res, err := nativeHTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("download returned HTTP %d", res.StatusCode)
	}
	if res.ContentLength > limit {
		return E("Download exceeds size limit")
	}
	n, err := io.Copy(w, io.LimitReader(res.Body, limit+1))
	if n > limit {
		return E("Download exceeds size limit")
	}
	return err
}
func releaseMetadata(url string, limit int64) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return releaseMetadataWithin(ctx, url, limit)
}

func releaseMetadataWithin(ctx context.Context, url string, limit int64) (string, error) {
	var b strings.Builder
	err := downloadWithin(ctx, url, &b, limit)
	return b.String(), err
}
func checksumValue(value, name string) (string, error) {
	fields := strings.Fields(value)
	if len(fields) < 1 || len(fields) > 2 || len(fields[0]) != 64 {
		return "", E("Invalid SHA256 file")
	}
	if _, err := hex.DecodeString(fields[0]); err != nil {
		return "", E("Invalid SHA256 digest")
	}
	if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") != name {
		return "", E("Checksum filename mismatch")
	}
	return strings.ToLower(fields[0]), nil
}
func digestFile(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), e
}
func downloadChecked(url, name, target string, max int64) error {
	var raw strings.Builder
	if err := downloadTo(url+".sha256", &raw, 8192); err != nil {
		return err
	}
	digest, err := checksumValue(raw.String(), name)
	if err != nil {
		return err
	}
	return downloadHash(url, target, digest, max)
}
func downloadHash(url, target, want string, max int64) error {
	f, err := os.CreateTemp(filepath.Dir(target), ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	err = downloadTo(url, io.MultiWriter(f, h), max)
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
	if hex.EncodeToString(h.Sum(nil)) != want {
		return E("SHA256 checksum mismatch")
	}
	return os.Rename(f.Name(), target)
}
func signedVersion(value string) []int {
	if !releaseVersionRE.MatchString(value) {
		return nil
	}
	var nums []int
	for _, s := range strings.Split(value, ".") {
		i, _ := strconv.Atoi(s)
		nums = append(nums, i)
	}
	return nums
}
func newer(a, b string) bool {
	aa, bb := signedVersion(a), signedVersion(b)
	if aa == nil || bb == nil {
		return false
	}
	for i := range aa {
		if aa[i] != bb[i] {
			return aa[i] > bb[i]
		}
	}
	return false
}

// Match only the two GitHub repository spellings, keeping the host, tag and asset name exact.
func panelAssetURLMatches(url, version, name string) bool {
	const legacy = "https://github.com/Zhanchuraev/TailScaleKeen/releases/download/v"
	suffix := version + "/" + name
	return url == releaseBase+suffix || url == legacy+suffix
}

func panelReleaseInfo() (M, error) {
	// Both GitHub views share the same deadline, including on slow WAN links.
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return checkPanelRelease(func(endpoint string) (string, error) {
		return releaseMetadataWithin(ctx, endpoint, 512<<10)
	})
}

type panelRelease struct {
	id      int64
	version string
	assets  M
}

func (r panelRelease) ready() bool {
	return r.assets[binaryAsset] != nil && r.assets[binaryAsset+".sha256"] != nil
}

func checkPanelRelease(fetch func(string) (string, error)) (M, error) {
	const api = "https://api.github.com/repos/" + releaseRepo + "/releases/"
	raw, err := fetch(api + "latest")
	if err != nil {
		return nil, err
	}
	r, err := parsePanelRelease(raw)
	if err != nil {
		return nil, err
	}
	available := newer(r.version, Version)
	if available && !r.ready() {
		// During publication /latest may lag behind the tagged release. Use
		// only a complete second snapshot, never a mix of the two asset lists.
		raw, err = fetch(api + "tags/v" + r.version)
		if err != nil {
			return nil, err
		}
		tagged, err := parsePanelRelease(raw)
		if err != nil {
			return nil, err
		}
		if tagged.version != r.version || (r.id != 0 && tagged.id != r.id) {
			return nil, E("Invalid GitHub release metadata")
		}
		if !tagged.ready() {
			return nil, E("Incomplete release assets", http.StatusServiceUnavailable)
		}
		r = tagged
	}
	return M{"current": Version, "latest": r.version, "available": available, "repository": releaseRepo,
		"url":    "https://github.com/" + releaseRepo + "/releases/tag/v" + r.version,
		"assets": r.assets, "checked_at": time.Now().Unix()}, nil
}

func parsePanelRelease(raw string) (panelRelease, error) {
	var r struct {
		ID                int64
		Tag               string `json:"tag_name"`
		Draft, Prerelease bool
		Assets            []struct {
			Name, State string
			Size        *int64
			URL         string `json:"browser_download_url"`
		}
	}
	if json.Unmarshal([]byte(raw), &r) != nil || r.ID < 0 || r.Draft || r.Prerelease || !strings.HasPrefix(r.Tag, "v") {
		return panelRelease{}, E("Invalid GitHub release metadata")
	}
	ver := strings.TrimPrefix(r.Tag, "v")
	if signedVersion(ver) == nil {
		return panelRelease{}, E("Invalid release version")
	}
	assets := M{}
	seen := map[string]bool{}
	for _, item := range r.Assets {
		switch item.Name {
		case binaryAsset, binaryAsset + ".sha256", "tailscalekeen.tar.gz", "tailscalekeen.tar.gz.sha256":
		default:
			continue
		}
		if seen[item.Name] {
			return panelRelease{}, E("Duplicate release asset")
		}
		seen[item.Name] = true
		if item.URL != "" && !panelAssetURLMatches(item.URL, ver, item.Name) {
			return panelRelease{}, E("Invalid GitHub release metadata")
		}
		if item.URL == "" || (item.State != "" && item.State != "uploaded") || (item.Size != nil && *item.Size <= 0) {
			continue
		}
		assets[item.Name] = item.URL
	}
	return panelRelease{id: r.ID, version: ver, assets: assets}, nil
}
func copyAtomic(from, to string, mode os.FileMode) error {
	fi, err := os.Lstat(from)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return E("Expected a regular source file")
	}
	input, err := os.Open(from)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.CreateTemp(filepath.Dir(to), ".copy-*")
	if err != nil {
		return err
	}
	defer os.Remove(output.Name())
	_, err = io.Copy(output, input)
	if err == nil {
		err = output.Chmod(mode)
	}
	if err == nil {
		err = output.Sync()
	}
	ce := output.Close()
	if err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return os.Rename(output.Name(), to)
}
func fileExists(p string) bool { _, e := os.Lstat(p); return e == nil }
func firstVersion(exe, flag string) (string, error) {
	r, err := run([]string{exe, flag}, 10*time.Second, true, "")
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(strings.SplitN(r.Stdout, "\n", 2)[0])
	if !releaseVersionRE.MatchString(v) {
		return "", E("Unexpected executable version")
	}
	return v, nil
}
func freeSpace(dir string, mb uint64) error {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return err
	}
	if s.Bavail*uint64(s.Bsize) < mb<<20 {
		return fmt.Errorf("at least %d MiB of free space required", mb)
	}
	return nil
}
func nativeHealth(cfg M, version string, configured bool) bool {
	host := gs(cfg, "bind")
	if host == "" || host == "0.0.0.0" {
		host = "127.0.0.1"
	}
	if host == "::" {
		host = "::1"
	}
	port := fmt.Sprint(cfg["port"])
	client := http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	address := url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: "/api/session"}
	for deadline := time.Now().Add(25 * time.Second); time.Now().Before(deadline); time.Sleep(400 * time.Millisecond) {
		response, e := client.Get(address.String())
		if e != nil {
			continue
		}
		var obj M
		e = json.NewDecoder(io.LimitReader(response.Body, 1<<16)).Decode(&obj)
		response.Body.Close()
		if e == nil && response.StatusCode == 200 && gs(obj, "version") == version && obj["configured"] == configured {
			return true
		}
	}
	return false
}
func previousReceipt(s *Service) error {
	old := publicReceipt(s.updateRecord())
	id := gs(old, "id")
	if !jobIDRE.MatchString(id) {
		return nil
	}
	switch gs(old, "state") {
	case "done", "error", "rolled_back":
	default:
		return nil
	}
	job, err := s.jobs.get(id)
	if err != nil || gs(job, "panel_update_version") == "" {
		return nil
	}
	job["panel_update_receipt"] = old
	return writeJSON(filepath.Join(s.state, "jobs", id+".json"), job)
}
func updateJournal(state string, record M, status string, cause error) error {
	record["state"] = status
	if msg := updateMessages[status]; msg != "" {
		record["message"] = msg
	}
	if cause != nil {
		record["error"] = scrub(cause.Error())
	}
	if status == "done" || status == "error" || status == "rolled_back" {
		record["finished_at"] = time.Now().Unix()
		delete(record, "token")
		delete(record, "files")
		delete(record, "binary_sha256")
	}
	return writeJSON(filepath.Join(state, "panel-update", "transaction.json"), record)
}
func schedulePanel(s *Service, p M) (M, error) {
	if s.state != liveState {
		return nil, E("Panel self-update requires installed state")
	}
	if s.updateActive() {
		return nil, E("Panel update already in progress", 409)
	}
	info, err := panelReleaseInfo()
	if err != nil {
		return nil, err
	}
	if want := gs(p, "version"); want != "" && want != gs(info, "latest") {
		return nil, E("Release changed; review again", 409)
	}
	if !gb(info, "available") {
		return M{"changed": false, "version": Version, "message": "Установлена актуальная версия панели"}, nil
	}
	if err = freeSpace(s.state, 64); err != nil {
		return nil, err
	}
	id := gs(p, "transaction")
	if id == "" {
		id = randHex(12)
	}
	if !jobIDRE.MatchString(id) {
		return nil, E("Invalid update ID")
	}
	dir := filepath.Join(s.state, "panel-update")
	if err = os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err = previousReceipt(s); err != nil {
		return nil, err
	}
	file := filepath.Join(dir, "candidate-server")
	remote := releaseBase + gs(info, "latest") + "/" + binaryAsset
	if err = downloadChecked(remote, binaryAsset, file, maxPanelBinary); err != nil {
		return nil, err
	}
	if err = os.Chmod(file, 0700); err != nil {
		return nil, err
	}
	v, err := firstVersion(file, "--version")
	if err != nil || v != gs(info, "latest") {
		return nil, E("Downloaded server failed version check")
	}
	digest, err := digestFile(file)
	if err != nil {
		return nil, err
	}
	rec := M{"id": id, "version": v, "from_version": Version, "started_at": time.Now().Unix(), "token": randHex(16), "binary_sha256": digest}
	if err = updateJournal(s.state, rec, "prepared", nil); err != nil {
		return nil, err
	}
	cmd := exec.Command(file, "panel-worker")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err = cmd.Start(); err != nil {
		_ = updateJournal(s.state, rec, "error", err)
		return nil, err
	}
	rec["worker_pid"] = cmd.Process.Pid
	if err = updateJournal(s.state, rec, "prepared", nil); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	_ = cmd.Process.Release()
	return M{"panel_update": true, "changed": true, "version": v, "transaction": id, "state": "prepared", "message": updateMessages["prepared"]}, nil
}
func panelWorkerActive(state string, pid int) bool {
	if pid <= 1 {
		return false
	}
	dir := filepath.Join("/proc", fmt.Sprint(pid))
	exe, err := os.Stat(filepath.Join(dir, "exe"))
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
	if err != nil {
		return false
	}
	args := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	base := filepath.Join(state, "panel-update")
	target, err := os.Stat(filepath.Join(base, "candidate-server"))
	if err == nil && os.SameFile(exe, target) && len(args) == 2 && args[1] == "panel-worker" {
		return true
	}
	// Older panels start the compatibility module in their verified candidate dir.
	cwd, e := os.Stat(filepath.Join(dir, "cwd"))
	legacy, e2 := os.Stat(filepath.Join(base, "candidate"))
	if e != nil || e2 != nil || !os.SameFile(cwd, legacy) {
		return false
	}
	return len(args) == 3 && args[1] == filepath.Join(base, "candidate", "install.sh") && args[2] == "--legacy-worker=panel.panel_update" ||
		len(args) == 6 && args[1] == "-m" && args[2] == "panel.panel_update" && args[3] == "--apply" && args[4] == "--state" && args[5] == state
}

func recoverPanel(s *Service) (any, error) {
	r := s.updateRecord()
	if !s.updateActive() {
		return M{"active": false}, nil
	}
	pid := 0
	if n, ok := r["worker_pid"].(float64); ok {
		pid = int(n)
	}
	if panelWorkerActive(s.state, pid) {
		return M{"active": true}, nil
	}
	if started, ok := r["started_at"].(float64); ok {
		// Once the worker is gone, a clock reset on reboot must not keep
		// all panel changes blocked until the old wall time catches up.
		age := time.Since(time.Unix(int64(started), 0))
		if age >= 0 && age < 90*time.Second {
			return M{"active": true}, nil
		}
	}
	return nil, updateJournal(s.state, r, "error", E("The update process was interrupted; check the installed version and service"))
}
func lifecycleOp(s *Service, op string, p M) (any, error) {
	switch op {
	case "panel-updates":
		return panelReleaseInfo()
	case "updates":
		return s.clientInfo(true)
	case "uninstall-plan":
		return purgePlan(s)
	case "panel-update-apply":
		return schedulePanel(s, p)
	case "client-update-apply":
		return updateClient(s, false)
	case "panel-recover":
		return recoverPanel(s)
	}
	return nil, E("Unknown lifecycle operation", 404)
}
func verifyPreparedWorker(state, self string, rec M) error {
	digest, err := digestFile(self)
	if err != nil {
		return err
	}
	if bound := gs(rec, "binary_sha256"); bound != "" {
		if bound != digest {
			return E("Prepared server digest changed")
		}
		return nil
	}
	// 1.2.0 records per-file hashes. The signed archive member pins the detached binary.
	pin := "panel/go_binary.py"
	expected := gs(gm(rec, "files"), pin)
	if expected == "" {
		return E("Missing migration release fingerprint")
	}
	pinPath := filepath.Join(state, "panel-update", "candidate", filepath.FromSlash(pin))
	actual, err := digestFile(pinPath)
	if err != nil || actual != expected {
		return E("Prepared migration manifest changed")
	}
	b, err := os.ReadFile(pinPath)
	if err != nil || strings.TrimSpace(string(b)) != "ARM64_SHA256 = \""+digest+"\"" {
		return E("Migration server digest mismatch")
	}
	return nil
}

func runPanelWorker() error {
	if os.Geteuid() != 0 {
		return E("Entware root required")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	state := liveState
	until := time.Now().Add(75 * time.Second)
	for {
		err = withOpLock(state, func() error {
			rec := readJSON(filepath.Join(state, "panel-update", "transaction.json"))
			if gs(rec, "state") != "prepared" || gs(rec, "version") != Version || !regexp.MustCompile("^[a-f0-9]{32}$").MatchString(gs(rec, "token")) {
				return E("Invalid prepared transaction")
			}
			if id, ok := rec["worker_pid"].(float64); ok && int(id) != os.Getpid() {
				return E("A different process owns this update")
			}
			if err := verifyPreparedWorker(state, self, rec); err != nil {
				_ = updateJournal(state, rec, "error", err)
				return err
			}
			if err := updateJournal(state, rec, "installing", nil); err != nil {
				return err
			}
			err := activatePanel(self, readJSON(filepath.Join(state, "config.json")), rec)
			if err != nil && gs(rec, "state") != "rolled_back" {
				_ = updateJournal(state, rec, "error", err)
			}
			return err
		})
		var e *Error
		if !errors.As(err, &e) || e.Status != 409 || time.Now().After(until) {
			return err
		}
		time.Sleep(250 * time.Millisecond)
	}
}
