package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const legacyOriginalPolicy = "42bdd40e2e32646c0c3a0e9281a6e7c4029c14ee2e9983e3b5fb947094e17591"
const legacyFixedPolicy = "03701380179354040876d672751ec67c226bd1ede0cf942d922623bba25fb949"
const legacyOriginalInit = "8a70c53dabefea61dc846d1f27602af3bdc28df427af2a512cb5365d3b876c37"
const legacyFixedInit = "75b9c173d05505a6f2d46d9572d3c44a170f545decf1cd5de68ecd6472fe3952"
const legacyPolicy = "/opt/etc/tailscale/policy.py"
const legacyInit = "/opt/etc/init.d/S07tailscale-policy"
const legacySettings = "/opt/etc/tailscale/integration.json"
const legacyNativeHook = "#!/bin/sh\n/opt/bin/tailscalekeen legacy-policy-sync >/dev/null 2>&1\n"
const legacyNativeInit = `#!/bin/sh
PATH=/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin
pidfile=/tmp/tailscale-policy.pid
active() {
    [ -f "$pidfile" ] || return 1
    read -r pid <"$pidfile"
    case "$pid" in ''|*[!0-9]*) return 1;; esac
    [ -r "/proc/$pid/cmdline" ] || return 1
    [ "$(tr '\000' '\n' <"/proc/$pid/cmdline" | sed -n '1p')" = /opt/share/tailscale-panel/tailscalekeen-server ] &&
        [ "$(tr '\000' '\n' <"/proc/$pid/cmdline" | sed -n '2p')" = legacy-policy-daemon ]
}
case "$1" in
    start)
        active && exit 0
        /opt/bin/tailscalekeen legacy-policy-sync || exit 1
        nohup /opt/bin/tailscalekeen legacy-policy-daemon </dev/null >/dev/null 2>&1 &
        ;;
    stop)
        active || exit 0
        kill -TERM "$pid" || exit 1
        n=0
        while active; do
            [ "$n" -lt 10 ] || exit 1
            n=$((n+1))
            sleep 1
        done
        ;;
    restart) "$0" stop && "$0" start;;
    status) cat /tmp/tailscale-policy.status;;
    *) exit 2;;
esac
`

var legacyPolicyHeader = regexp.MustCompile(`(?m)^[ \t]*policy, name = ([A-Za-z0-9_]+), description = (.*):[ \t]*$`)
var legacyMarkLine = regexp.MustCompile(`(?m)^[ \t]*mark:[ \t]*((?:0x)?[a-fA-F0-9]+)[ \t]*$`)
var legacyTableLine = regexp.MustCompile(`(?m)^[ \t]*table4:[ \t]*(\d+)[ \t]*$`)
var legacyInterfaceRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
var legacyExcludes = regexp.MustCompile(`(?m)^[ ]*for net in \[NET,([^\r\n\]]+)\]:rule\(7,\['to',net\],'main'\)$`)
var legacyHookLine = regexp.MustCompile(`(?m)^/opt/bin/python3 /opt/etc/tailscale/policy\.py --once >/dev/null 2>&1$`)

func legacyNativeMetadata(text, name string) (M, error) {
	text = ansiSequence.ReplaceAllString(text, "")
	matches := legacyPolicyHeader.FindAllStringSubmatchIndex(text, -1)
	var result M
	for i, m := range matches {
		if text[m[2]:m[3]] != name {
			continue
		}
		end := len(text)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		body := text[m[1]:end]
		tables := legacyTableLine.FindAllStringSubmatch(body, -1)
		marks := legacyMarkLine.FindAllStringSubmatch(body, -1)
		if result != nil || len(tables) != 1 || len(marks) != 1 {
			return nil, E("Неоднозначная политика Keenetic", 409)
		}
		t, e := strconv.ParseUint(tables[0][1], 10, 31)
		v, e2 := strconv.ParseUint(strings.TrimPrefix(marks[0][1], "0x"), 16, 32)
		if e != nil || e2 != nil || t == 0 {
			return nil, E("Неверные реквизиты таблицы политики Keenetic", 409)
		}
		result = M{"description": text[m[4]:m[5]], "table4": int(t), "mark": v}
	}
	if result == nil {
		return nil, E("Профиль политики Keenetic не найден", 409)
	}
	return result, nil
}
func legacyExcluded(source string) ([]string, error) {
	m := legacyExcludes.FindAllStringSubmatch(source, -1)
	if len(m) != 1 {
		return nil, E("Неизвестный список исключений старого скрипта")
	}
	var list []string
	for _, item := range strings.Split(m[0][1], ",") {
		x := strings.TrimSpace(item)
		if len(x) < 3 || x[0] != '\'' || x[len(x)-1] != '\'' {
			return nil, E("Неверный префикс старой политики")
		}
		p, err := netip.ParsePrefix(x[1 : len(x)-1])
		if err != nil || !p.Addr().Is4() || p.Bits() == 0 {
			return nil, E("Неверный префикс старой политики")
		}
		list = append(list, p.Masked().String())
	}
	return list, nil
}
func nativeAtomic(path string, blob []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".tailscalekeen-native-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(mode); e == nil {
		_, e = f.Write(blob)
	}
	if e == nil {
		e = f.Sync()
	}
	err := f.Close()
	if e != nil {
		return e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

type legacyFile struct {
	Path   string `json:"path"`
	Before string `json:"before"`
	After  string `json:"after"`
	Mode   uint32 `json:"mode"`
}
type legacyTxn struct {
	State    string       `json:"state"`
	Excluded []string     `json:"excluded"`
	Files    []legacyFile `json:"files"`
}

func (r *keenRouter) legacyRecord() (legacyTxn, error) {
	var rec legacyTxn
	b, e := os.ReadFile(filepath.Join(r.s.state, "native-legacy.json"))
	if os.IsNotExist(e) {
		return rec, nil
	}
	if e == nil {
		e = json.Unmarshal(b, &rec)
	}
	return rec, e
}
func (r *keenRouter) legacyMetadata() (M, M, error) {
	cfg := readJSON(r.path(legacySettings))
	name := gs(cfg, "native_policy")
	if !regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`).MatchString(name) {
		return nil, nil, E("Неизвестная политика в старой интеграции")
	}
	txt, e := r.cli("show ip policy")
	if e != nil {
		return nil, nil, e
	}
	meta, e := legacyNativeMetadata(txt, name)
	if e != nil {
		return nil, nil, e
	}
	if gs(meta, "description") != "Headscale" {
		return nil, nil, E("Изменилось назначение существующей политики", 409)
	}
	return cfg, meta, nil
}
func (r *keenRouter) legacyControl(action string) error {
	if r.root != "/" {
		return nil
	}
	_, e := r.exec([]string{legacyInit, action}, 30*time.Second, true, "")
	if e != nil {
		return e
	}
	if action == "stop" {
		deadline := time.Now().Add(10 * time.Second)
		for {
			b, _ := os.ReadFile("/tmp/tailscale-policy.pid")
			pid, e := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 31)
			if e != nil {
				return nil
			}
			cmd, _ := os.ReadFile(filepath.Join("/proc", strconv.FormatUint(pid, 10), "cmdline"))
			args := bytes.Split(cmd, []byte{0})
			if !slices.ContainsFunc(args, func(a []byte) bool { return string(a) == legacyPolicy || string(a) == "legacy-policy-daemon" }) {
				return nil
			}
			if time.Now().After(deadline) {
				return E("Старая интеграция не завершилась", 409)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return nil
}
func (r *keenRouter) legacyReady(start time.Time, meta M) error {
	if r.root != "/" {
		return nil
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		b, _ := os.ReadFile("/tmp/tailscale-policy.pid")
		pid, e := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 31)
		if e == nil {
			cmd, _ := os.ReadFile(filepath.Join("/proc", strconv.FormatUint(pid, 10), "cmdline"))
			has := slices.ContainsFunc(bytes.Split(cmd, []byte{0}), func(a []byte) bool { return string(a) == "legacy-policy-daemon" })
			st, e := os.Stat("/tmp/tailscale-policy.status")
			recentErr, _ := os.Stat("/tmp/tailscale-policy.last-error")
			v := readJSON("/tmp/tailscale-policy.status")
			if has && e == nil && !st.ModTime().Before(start) && (recentErr == nil || recentErr.ModTime().Before(start)) && fmt.Sprint(v["native_table"]) == fmt.Sprint(meta["table4"]) && v["native_mark"] == float64(meta["mark"].(uint64)) {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return E("Не подтверждён запуск прежней политики через Go", 503)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
func (r *keenRouter) legacyRestore(rec *legacyTxn) error {
	dir := filepath.Join(r.s.state, "native-legacy-backup")
	for i, f := range rec.Files {
		if f.Path != legacyInit && (filepath.Dir(f.Path) != "/opt/etc/ndm/netfilter.d" || !strings.HasSuffix(f.Path, ".sh")) {
			return E("Повреждён список файлов восстановления")
		}
		current, e := os.ReadFile(r.path(f.Path))
		if e != nil {
			return e
		}
		sum := nativeDigest(string(current))
		if sum != f.After && sum != f.Before {
			return E("Администратор изменил интеграцию. Автоматический откат остановлен", 409)
		}
		old, e := os.ReadFile(filepath.Join(dir, strconv.Itoa(i)))
		if e != nil || nativeDigest(string(old)) != f.Before {
			return E("Повреждена копия предыдущей интеграции", 409)
		}
	}
	if e := r.legacyControl("stop"); e != nil {
		return e
	}
	for i, f := range rec.Files {
		old, e := os.ReadFile(filepath.Join(dir, strconv.Itoa(i)))
		if e != nil {
			return e
		}
		if e = nativeAtomic(r.path(f.Path), old, os.FileMode(f.Mode)); e != nil {
			return e
		}
	}
	if e := r.legacyControl("start"); e != nil {
		return e
	}
	rec.State = "rolled_back"
	return writeJSON(filepath.Join(r.s.state, "native-legacy.json"), rec)
}
func (r *keenRouter) importLegacy() (M, error) {
	dir := filepath.Join(r.s.state, "native-legacy-backup")
	journal := filepath.Join(r.s.state, "native-legacy.json")
	rec, e := r.legacyRecord()
	if e != nil {
		return nil, e
	}
	if rec.State == "pending" {
		if e = r.legacyRestore(&rec); e != nil {
			return nil, e
		}
	}
	if rec.State == "done" {
		for _, f := range rec.Files {
			current, e := os.ReadFile(r.path(f.Path))
			if e != nil || nativeDigest(string(current)) != f.After {
				return M{"state": "unrecognized_preserved"}, nil
			}
		}
		return M{"state": "already_compatible"}, nil
	}
	if rec.State != "" && rec.State != "rolled_back" {
		return nil, E("Неверное состояние миграции KGTS")
	}
	files := map[string][]byte{}
	for _, key := range []string{legacyPolicy, legacyInit} {
		st, e := os.Lstat(r.path(key))
		if os.IsNotExist(e) {
			return M{"state": "not_applicable"}, nil
		}
		if e != nil {
			return nil, e
		}
		if !st.Mode().IsRegular() || st.Size() > 65536 {
			return M{"state": "unrecognized_preserved"}, nil
		}
		files[key], e = os.ReadFile(r.path(key))
		if e != nil {
			return nil, e
		}
	}
	ph, ih := nativeDigest(string(files[legacyPolicy])), nativeDigest(string(files[legacyInit]))
	if !slices.Contains([]string{legacyOriginalPolicy, legacyFixedPolicy}, ph) || !slices.Contains([]string{legacyOriginalInit, legacyFixedInit}, ih) {
		return M{"state": "unrecognized_preserved"}, nil
	}
	// A Python update can have stopped between its two atomic replacements.
	// Verify both sides and backups before adopting its partially-updated pair.
	oldJournal := filepath.Join(r.s.state, "legacy-policy-migration.json")
	prior := readJSON(oldJournal)
	if gs(prior, "state") == "pending" {
		for k, current := range map[string]string{"policy": ph, "init": ih} {
			old := gs(gm(prior, "before"), k)
			fixed := gs(gm(prior, "after"), k)
			b, e := os.ReadFile(filepath.Join(r.s.state, "legacy-policy-backup", k))
			if e != nil || nativeDigest(string(b)) != old || (current != old && current != fixed) {
				return nil, E("Прерванная миграция KGTS требует проверки резервных копий", 409)
			}
		}
	}
	excl, e := legacyExcluded(string(files[legacyPolicy]))
	if e != nil {
		return nil, e
	}
	_, meta, e := r.legacyMetadata()
	if e != nil {
		return nil, e
	}
	original, replacement := map[string][]byte{legacyInit: files[legacyInit]}, map[string][]byte{legacyInit: []byte(legacyNativeInit)}
	hooks, e := filepath.Glob(r.path("/opt/etc/ndm/netfilter.d/*.sh"))
	if e != nil {
		return nil, e
	}
	for _, path := range hooks {
		st, e := os.Stat(path)
		if e != nil {
			return nil, e
		}
		if st.Size() > 1<<20 {
			return nil, E("Слишком большой hook для проверки совместимости")
		}
		b, e := os.ReadFile(path)
		if e != nil {
			return nil, e
		}
		if !bytes.Contains(b, []byte(legacyPolicy)) {
			continue
		}
		st, e = os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() {
			return M{"state": "unrecognized_preserved"}, nil
		}
		// Only the known three-line shim may be replaced. Other administrators'
		// netfilter actions must survive even if they reference this helper.
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) != 3 || lines[0] != "#!/bin/sh" || !legacyHookLine.MatchString(lines[1]) || lines[2] != "exit 0" {
			return M{"state": "unrecognized_preserved"}, nil
		}
		key := "/opt/etc/ndm/netfilter.d/" + filepath.Base(path)
		original[key] = b
		replacement[key] = []byte(legacyNativeHook)
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	paths := []string{legacyInit}
	for k := range original {
		if k != legacyInit {
			paths = append(paths, k)
		}
	}
	sort.Strings(paths[1:])
	rec = legacyTxn{State: "pending", Excluded: excl}
	for i, k := range paths {
		st, e := os.Lstat(r.path(k))
		if e != nil || !st.Mode().IsRegular() {
			return nil, E("Изменился файл старой политики", 409)
		}
		rec.Files = append(rec.Files, legacyFile{k, nativeDigest(string(original[k])), nativeDigest(string(replacement[k])), uint32(st.Mode().Perm())})
		if e = nativeAtomic(filepath.Join(dir, strconv.Itoa(i)), original[k], 0600); e != nil {
			return nil, e
		}
	}
	if e = writeJSON(journal, &rec); e != nil {
		return nil, e
	}
	do := func() error {
		if e := r.legacyControl("stop"); e != nil {
			return e
		}
		for _, f := range rec.Files {
			b, e := os.ReadFile(r.path(f.Path))
			if e != nil || nativeDigest(string(b)) != f.Before {
				return E("Интеграция изменилась во время установки", 409)
			}
			if e = nativeAtomic(r.path(f.Path), replacement[f.Path], os.FileMode(f.Mode)); e != nil {
				return e
			}
		}
		start := time.Now()
		if e := r.legacyControl("start"); e != nil {
			return e
		}
		if e := r.legacyReady(start, meta); e != nil {
			return e
		}
		if gs(prior, "state") == "pending" {
			prior["state"] = "superseded_by_native"
			if e := writeJSON(oldJournal, prior); e != nil {
				return e
			}
		}
		rec.State = "done"
		return writeJSON(journal, &rec)
	}
	if e = do(); e != nil {
		return nil, errors.Join(e, r.legacyRestore(&rec))
	}
	return M{"state": "migrated", "rci_dependency_removed": true, "restart_fixed": true}, nil
}
func (r *keenRouter) legacyMigrate() M {
	result, e := r.importLegacy()
	if e != nil {
		return M{"state": "needs_review", "error": errMsg(e)}
	}
	return result
}
func legacyLock(path string) (*os.File, error) {
	f, e := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		if errors.Is(e, syscall.EWOULDBLOCK) {
			return nil, nil
		}
		return nil, e
	}
	return f, nil
}
func (r *keenRouter) legacySync() error {
	lock, e := legacyLock(r.path("/tmp/tailscale-policy.lock"))
	if e != nil || lock == nil {
		return e
	}
	defer lock.Close()
	rec, e := r.legacyRecord()
	if e != nil {
		return e
	}
	if rec.State != "done" && rec.State != "pending" {
		return E("KGTS не передан в управление панели", 409)
	}
	cfg, meta, e := r.legacyMetadata()
	if e != nil {
		return e
	}
	tun, lan := gs(cfg, "tun_interface"), gs(cfg, "lan_interface")
	net, ok := nativePrefix(gs(cfg, "lan_subnet"))
	n, nt := nativeInteger(cfg["specific_table"], 1, 2147483647)
	if !nativeTunRE.MatchString(tun) || !legacyInterfaceRE.MatchString(lan) || lan == tun || !ok || !net.Addr().Is4() || net.Bits() == 0 || !nt || slices.Contains([]int{52, 253, 254, 255}, n) {
		return E("Неверная конфигурация интеграции KGTS", 409)
	}
	table := strconv.Itoa(n)
	native := fmt.Sprint(meta["table4"])
	if native == table || slices.Contains([]string{"52", "253", "254", "255"}, native) {
		return E("Пересечение таблиц маршрутизации KGTS", 409)
	}
	excludes := []netip.Prefix{net}
	for _, v := range rec.Excluded {
		p, ok := nativePrefix(v)
		if !ok || !p.Addr().Is4() || p.Bits() == 0 {
			return E("Неверный префикс KGTS")
		}
		excludes = append(excludes, p)
	}
	// These invocations are only reachable after the source hash and policy
	// metadata were verified. Always pin rules to the original configured table.
	out, e := r.command(true, "ip", "rule", "show")
	if e != nil {
		return e
	}
	lines := strings.Split(out.Stdout, "\n")
	ensure := func(pr int, match []string, t string) error {
		args := append(slices.Clone(match), "lookup", t)
		for _, l := range lines {
			w := strings.Fields(l)
			if len(w) == 0 || w[0] != strconv.Itoa(pr)+":" {
				continue
			}
			w = w[1:]
			if len(w) >= 2 && slices.Equal(w[:2], []string{"from", "all"}) {
				w = w[2:]
			}
			if slices.Equal(w, args) {
				return nil
			}
		}
		_, e := r.command(true, append([]string{"ip", "rule", "add", "pref", strconv.Itoa(pr)}, args...)...)
		return e
	}
	if e = ensure(5, []string{"fwmark", "0x80000/0xff0000"}, "main"); e != nil {
		return e
	}
	for _, p := range excludes {
		if e = ensure(7, []string{"to", p.String()}, "main"); e != nil {
			return e
		}
	}
	src, e := r.command(true, "ip", "route", "show", "table", "52")
	if e != nil {
		return e
	}
	current, e := r.command(true, "ip", "route", "show", "table", table)
	if e != nil {
		return e
	}
	want, live := map[string]bool{}, map[string]bool{}
	for _, row := range keenRoutes(src.Stdout) {
		if row.kind == "unicast" && row.device == tun && row.prefix.Addr().Is4() && row.prefix.Bits() > 0 && !slices.ContainsFunc(excludes, func(n netip.Prefix) bool { return row.prefix.Overlaps(n) }) {
			want[row.prefix.String()] = true
		}
	}
	for _, l := range strings.Split(current.Stdout, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		p, ok := nativePrefix(f[0])
		if !ok || nativeWord(f, "dev") != tun {
			return E("В таблице KGTS есть посторонний маршрут", 409)
		}
		live[p.String()] = true
	}
	for p := range want {
		if !live[p] {
			if _, e = r.command(true, "ip", "route", "replace", p, "dev", tun, "table", table); e != nil {
				return e
			}
		}
	}
	for p := range live {
		if !want[p] {
			if _, e = r.command(true, "ip", "route", "del", p, "dev", tun, "table", table); e != nil {
				return e
			}
		}
	}
	for _, p := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		if e = ensure(8, []string{"to", p}, table); e != nil {
			return e
		}
	}
	if e = ensure(5200, nil, "main"); e != nil {
		return e
	}
	hasDefault := func(text string) bool {
		for _, l := range strings.Split(text, "\n") {
			f := strings.Fields(l)
			if len(f) > 0 && f[0] == "default" && nativeWord(f, "dev") == tun {
				return true
			}
		}
		return false
	}
	route, e := r.command(true, "ip", "route", "show", "table", native)
	if e != nil {
		return e
	}
	exit := hasDefault(src.Stdout)
	if exit != hasDefault(route.Stdout) {
		act := "del"
		if exit {
			act = "replace"
		}
		if _, e = r.command(true, "ip", "route", act, "default", "dev", tun, "table", native); e != nil {
			return e
		}
	}
	for _, ch := range []struct {
		table, name, parent string
		rules               [][]string
	}{
		{"filter", "KGTS_INPUT", "INPUT", [][]string{{"-i", tun, "-j", "ACCEPT"}}},
		{"filter", "KGTS_FORWARD", "FORWARD", [][]string{{"-i", tun, "-o", lan, "-d", net.String(), "-j", "ACCEPT"}, {"-i", lan, "-s", net.String(), "-o", tun, "-j", "ACCEPT"}, {"-i", tun, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"}}},
		{"nat", "KGTS_NAT", "POSTROUTING", [][]string{{"-s", net.String(), "-o", tun, "-j", "MASQUERADE"}, {"-o", lan, "-d", net.String(), "-s", "100.64.0.0/10", "-j", "MASQUERADE"}}},
	} {
		ipt := func(check bool, args ...string) (*RunResult, error) {
			return r.command(check, append([]string{"iptables", "-w", "-t", ch.table}, args...)...)
		}
		existing, e := ipt(false, "-S", ch.name)
		if e != nil {
			return e
		}
		if existing.Code != 0 {
			if _, e = ipt(true, "-N", ch.name); e != nil {
				return e
			}
		}
		var installed int
		for _, l := range strings.Split(existing.Stdout, "\n") {
			if strings.HasPrefix(l, "-A ") {
				installed++
			}
		}
		exact := installed == len(ch.rules)
		for _, rule := range ch.rules {
			p, e := ipt(false, append([]string{"-C", ch.name}, rule...)...)
			if e != nil {
				return e
			}
			exact = exact && p.Code == 0
		}
		if !exact {
			if _, e = ipt(true, "-F", ch.name); e != nil {
				return e
			}
			for _, rule := range ch.rules {
				if _, e = ipt(true, append([]string{"-A", ch.name}, rule...)...); e != nil {
					return e
				}
			}
		}
		res, e := ipt(false, "-C", ch.parent, "-j", ch.name)
		if e != nil {
			return e
		}
		if res.Code != 0 {
			rules, e := ipt(true, "-S", ch.parent)
			if e != nil {
				return e
			}
			if _, e = ipt(true, "-I", ch.parent, strconv.Itoa(afterPolicyGuards(ch.parent, rules.Stdout)), "-j", ch.name); e != nil {
				return e
			}
		}
	}
	if e = os.WriteFile(r.path("/proc/sys/net/ipv4/ip_forward"), []byte("1\n"), 0600); e != nil {
		return e
	}
	return writeJSON(r.path("/tmp/tailscale-policy.status"), M{"time": time.Now().Unix(), "routes": len(want), "native_table": meta["table4"], "native_mark": meta["mark"], "exit_default": exit})
}
func (r *keenRouter) legacyDaemon() error {
	lock, e := legacyLock(r.path("/tmp/tailscale-policy.daemon.lock"))
	if e != nil || lock == nil {
		return e
	}
	defer lock.Close()
	pid := r.path("/tmp/tailscale-policy.pid")
	if e = nativeAtomic(pid, []byte(strconv.Itoa(os.Getpid())+"\n"), 0600); e != nil {
		return e
	}
	for {
		if e = r.legacySync(); e != nil {
			if w := nativeAtomic(r.path("/tmp/tailscale-policy.last-error"), []byte(time.Now().Format(time.RFC3339)+" "+scrub(e.Error())+"\n"), 0600); w != nil {
				return w
			}
		}
		time.Sleep(15 * time.Second)
	}
}
