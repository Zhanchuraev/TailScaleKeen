package main

import (
	"crypto/sha256"
	"encoding/hex"

	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Plan struct {
	record  M
	expires time.Time
}

type Service struct {
	state  string
	config M
	tun    string
	ts     *Tailscale

	devices *Devices
	jobs    *Jobs
	reboot  *routerReboot
	hooks   policyHookFiles

	profileGate sync.RWMutex // exclude network changes during Taildrop and profile reads
	plansMu     sync.Mutex
	plans       map[string]*Plan

	auditMu        sync.Mutex
	audit          string
	panelReleases  releaseCache
	clientReleases releaseCache
	publicDNS      publicationDNS
	sharing        listSharing
	monitor        networkMonitor
	exit           exitMonitor
	healthMu       sync.Mutex
	health         M
	healthAt       time.Time
}

func NewService(state string) *Service {
	_ = os.MkdirAll(state, 0o700)
	cfg := readJSON(filepath.Join(state, "config.json"))
	tun := gs(cfg, "tun")
	if tun == "" {
		tun = "opkgtun0"
	}
	ts := NewTailscale()
	return &Service{
		state: state, config: cfg, tun: tun, ts: ts,

		devices: NewDevices(state, ts),
		jobs:    NewJobs(state),
		hooks:   newPolicyHookFiles("/opt", state),
		exit:    exitMonitor{wake: make(chan struct{}, 1)},
		plans:   map[string]*Plan{},
		audit:   filepath.Join(state, "audit.jsonl"),
	}
}

func (s *Service) event(name string, details M) {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	if st, err := os.Stat(s.audit); err == nil && st.Size() > 512*1024 {
		_ = os.Rename(s.audit, filepath.Join(s.state, "audit.previous.jsonl"))
	}
	f, err := os.OpenFile(s.audit, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_ = f.Chmod(0o600)
	if details == nil {
		details = M{}
	}
	_, _ = f.Write(append(jsonBytes(M{"at": time.Now().Unix(), "event": name, "details": details}), '\n'))
}

func (s *Service) healthReport() M {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.health == nil || time.Since(s.healthAt) > 5*time.Second {
		s.health = s.inspect()
		s.healthAt = time.Now()
	}
	return s.health
}

// ---- активная политика доступа из LAN ----

func (s *Service) lanCurrent() M {
	m := readJSON(filepath.Join(s.state, "lan-access.json"))
	if len(m) == 0 {
		return M{"mode": "off", "bridge": "br0", "devices": []any{}, "subnets": []any{}}
	}
	return m
}

func policyRevision(m M) string {
	sum := sha256.Sum256(jsonBytes(m))
	return hex.EncodeToString(sum[:])
}

// ---- панель ----

func (s *Service) uptime() int64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return 0
	}
	return int64(v)
}

var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,16}$`)

func (s *Service) metrics(snap M) M {
	res := M{}
	if ifaceRE.MatchString(s.tun) {
		for _, key := range []string{"rx_bytes", "tx_bytes"} {
			b, err := os.ReadFile(filepath.Join("/sys/class/net", s.tun, "statistics", key))
			if err != nil {
				continue
			}
			if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
				res[key] = n
			}
		}
	}
	if len(res) != 2 {
		var rx, tx int64
		for _, p := range peersOf(snap) {
			if f, ok := p["RxBytes"].(float64); ok {
				rx += int64(f)
			}
			if f, ok := p["TxBytes"].(float64); ok {
				tx += int64(f)
			}
		}
		res = M{"rx_bytes": rx, "tx_bytes": tx}
	}
	return res
}

func machineName() string {
	switch runtime.GOARCH {
	case "arm64":
		return "aarch64"
	case "amd64":
		return "x86_64"
	}
	return runtime.GOARCH
}

func (s *Service) dashboard() (M, error) {
	snap, err := s.ts.snapshot(false)
	if err != nil {
		snap = M{
			"backend_state": "Unavailable", "online": false, "health": []any{errMsg(err)},
			"peers": []M{}, "prefs": M{}, "self": M{}, "version": "",
			"exit_advertised": false, "auth_url": "",
		}
	}
	devs, err := s.devices.list(snap)
	if err != nil {
		return nil, err
	}
	lan := s.lanCurrent()
	jobs := s.jobs.list()
	if len(jobs) > 8 {
		jobs = jobs[:8]
	}
	kernel := ""
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		kernel = strings.TrimSpace(string(b))
	}
	port := readJSON(filepath.Join(s.state, "config.json"))["port"]
	if port == nil {
		port = float64(8092)
	}
	channel, release := "stable", ""
	if tag := currentAWG(s); tag != "" {
		channel = "awg"
		if tag != awgUnknown {
			release = tag
		}
	}
	return M{
		"client_channel": channel,
		"client_release": release,
		"panel_version":  Version,
		"policy_hook":    s.hooks.inspect().public(),
		"tailscale":      snap,
		"exit_failover":  s.exitInfo(snap),
		"devices":        devs,
		"lan_access":     lan, "public_grants": lanPublicGrants(lan), "route_sources": true, "route_catalog": true, "list_realm": lanPeerRealm(snap),
		"lan_access_revision": lanRevision(lan),
		"awg_trial":           s.awgPublicTrial(),
		"jobs":                jobs,
		"metrics":             s.metrics(snap),
		"system":              M{"architecture": machineName(), "kernel": kernel, "uptime": s.uptime()},
		"config":              M{"tun": s.tun, "port": port, "auth_source": "Отдельная учётная запись панели"},
	}, nil
}

// ---- планы и применение ----

func (s *Service) prunePlans() {
	s.plansMu.Lock()
	defer s.plansMu.Unlock()
	s.prunePlansLocked()
}

func (s *Service) prunePlansLocked() {
	for k, p := range s.plans {
		if !p.expires.After(time.Now()) {
			delete(p.record, "params")
			delete(s.plans, k)
		}
	}
}

func (s *Service) rememberPlan(id string, p *Plan) error {
	s.plansMu.Lock()
	defer s.plansMu.Unlock()
	s.prunePlansLocked()
	if len(s.plans) >= 32 {
		return E("Слишком много ожидающих изменений. Закройте лишние окна или подождите три минуты.", 429)
	}
	s.plans[id] = p
	return nil
}

var planIDRE = regexp.MustCompile(`^[a-f0-9]{32}$`)

func (s *Service) cancelPlan(id string) (M, error) {
	if !planIDRE.MatchString(id) {
		return nil, E("Неверный предварительный просмотр")
	}
	s.plansMu.Lock()
	if p, ok := s.plans[id]; ok {
		delete(p.record, "params")
		delete(s.plans, id)
	}
	s.plansMu.Unlock()
	return M{"ok": true}, nil
}

func (s *Service) diagnostics(kind, target string) (M, error) {
	var args []string
	var timeout time.Duration
	switch kind {
	case "netcheck":
		args, timeout = []string{"/opt/bin/tailscale", "netcheck"}, 40*time.Second
	case "ping", "tsmp":
		snap, err := s.ts.snapshot(true)
		if err != nil {
			return nil, err
		}
		allowed := false
		for _, p := range peersOf(snap) {
			if contains(strList(p["TailscaleIPs"]), target) {
				allowed = true
			}
		}
		if target == "" || !allowed {
			return nil, E("Выберите известный узел сети")
		}
		args = []string{"/opt/bin/tailscale", "ping"}
		if kind == "tsmp" {
			args = append(args, "--tsmp")
		}
		args = append(args, "--c=3", "--timeout=5s", "--until-direct=false", target)
		timeout = 25 * time.Second
	case "routes":
		args, timeout = []string{"ip", "-4", "rule", "show"}, 10*time.Second
	case "exit":
		args = []string{"curl", "-q", "--noproxy", "*", "--interface", s.tun, "--connect-timeout", "5",
			"--max-time", "15", "-sS", "-o", "/dev/null", "-w", "HTTP %{http_code}; %{time_total} s",
			"https://www.google.com/generate_204"}
		timeout = 20 * time.Second
	default:
		return nil, E("Неизвестная проверка")
	}
	return s.jobs.start("Диагностика: "+kind, func(log func(string)) (any, error) {
		q, err := run(args, timeout, false, "")
		if err != nil {
			return nil, err
		}
		text := scrub(q.Stdout + q.Stderr)
		log(text)
		return M{"exit": q.Code, "output": text}, nil
	})
}

// ---- резервные копии и журналы ----

var backupIDRE = regexp.MustCompile(`^[a-f0-9]{24}$`)
var backupFileRE = regexp.MustCompile(`^[a-f0-9]{24}\.json$`)

func (s *Service) backupSettings() (M, error) {
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	p := gm(snap, "prefs")
	nf := netfilterName(p["NetfilterMode"])
	if nf == "" {
		nf = "on"
	}
	routes := []string{}
	for _, x := range strList(p["AdvertiseRoutes"]) {
		if !isDefaultRoute(x) {
			routes = append(routes, x)
		}
	}
	settings := M{
		"accept_dns": gb(p, "CorpDNS"), "accept_routes": gb(p, "RouteAll"),
		"shields_up": gb(p, "ShieldsUp"), "ssh": gb(p, "RunSSH"), "webclient": gb(p, "RunWebClient"),
		"snat": !gb(p, "NoSNAT"), "stateful": !gb(p, "NoStatefulFiltering"),
		"netfilter": nf, "routes": routes,
	}
	if h := gs(p, "Hostname"); h != "" {
		settings["hostname"] = h
	}
	id := randHex(12)
	rec := M{
		"id": id, "created_at": time.Now().Unix(), "schema": 1, "settings": settings,
		"server": p["ControlURL"], "note": "Ключ устройства не включён; Exit node выбирается отдельно",
	}
	if err := writeJSON(filepath.Join(s.state, "backups", id+".json"), rec); err != nil {
		return nil, E("Не удалось сохранить копию", 500)
	}
	s.event("backup_created", M{"id": id})
	return rec, nil
}

func (s *Service) importBackup(item M) (M, error) {
	settings := gm(item, "settings")
	if f, _ := item["schema"].(float64); f != 1 || settings == nil {
		return nil, E("Неверный формат копии")
	}
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	if _, _, err := setArgs(settings, snap); err != nil {
		return nil, err
	}
	id := randHex(12)
	rec := M{"id": id, "schema": 1, "created_at": time.Now().Unix(), "settings": settings, "note": "Импортировано пользователем"}
	if err := writeJSON(filepath.Join(s.state, "backups", id+".json"), rec); err != nil {
		return nil, E("Не удалось сохранить копию", 500)
	}
	return rec, nil
}

func (s *Service) backups() []M {
	files, _ := filepath.Glob(filepath.Join(s.state, "backups", "*.json"))
	type fm struct {
		path string
		mod  time.Time
	}
	var list []fm
	for _, f := range files {
		if !backupFileRE.MatchString(filepath.Base(f)) {
			continue
		}
		if st, err := os.Stat(f); err == nil {
			list = append(list, fm{f, st.ModTime()})
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].mod.After(list[j].mod) })
	out := []M{}
	for _, f := range list {
		out = append(out, readJSON(f.path))
	}
	return out
}

func (s *Service) getBackup(id string) (M, error) {
	if !backupIDRE.MatchString(id) {
		return nil, E("Копия не найдена", 404)
	}
	m := readJSON(filepath.Join(s.state, "backups", id+".json"))
	if f, _ := m["schema"].(float64); len(m) == 0 || f != 1 {
		return nil, E("Копия не найдена", 404)
	}
	return m, nil
}

func (s *Service) deleteBackup(id string) error {
	_, err := s.getBackup(id)
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.state, "backups", id+".json")); err != nil {
		return E("Не удалось удалить копию", 500)
	}
	return nil
}

func tailFile(path string, n int64) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", false
	}
	off := st.Size() - n
	if off < 0 {
		off = 0
	}
	buf := make([]byte, st.Size()-off)
	k, _ := f.ReadAt(buf, off)
	return string(buf[:k]), true
}

func (s *Service) logs(kind string) ([]M, error) {
	var paths []string
	switch kind {
	case "panel":
		paths = []string{s.audit, filepath.Join(s.state, "audit.previous.jsonl")}
	case "client":
		paths = []string{"/opt/var/log/tailscaled.log", "/opt/var/lib/tailscale/tailscaled.log1.txt", "/opt/var/tailscale/tailscaled.log1.txt"}
	default:
		return nil, E("Неизвестный журнал")
	}
	found := []M{}
	for _, p := range paths {
		if text, ok := tailFile(p, 60000); ok {
			found = append(found, M{"name": filepath.Base(p), "text": scrub(text)})
		}
	}
	if len(found) == 0 {
		found = append(found, M{"name": kind, "text": "Записей пока нет. Для проверки соединения откройте диагностику."})
	}
	return found, nil
}
func (s *Service) releaseInfo(fresh bool) (M, error) {
	return s.panelReleases.check(clientFileState{}, fresh, panelReleaseInfo)
}
