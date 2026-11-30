package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const tunInit = "/opt/etc/init.d/S06tailscaled"

var nativeTunRE = regexp.MustCompile(`^opkgtun(?:[0-9]|1[0-5])$`)
var ansiSequence = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
var cliFailure = regexp.MustCompile(`(?im)^\s*(?:(?:[\w:.-]+\s+)?error\[|command failed\b|(?:no such|invalid) command\b)`)
var nativePolicyHeader = regexp.MustCompile(`^ip policy ([A-Za-z0-9_-]{1,32})$`)
var nativeDescription = regexp.MustCompile(`^[\pL\pN_ .()-]{1,50}$`)
var cliMissing = regexp.MustCompile(`(?i)error\[7405602\]: argument parse error|(?:no such|unknown) interface`)
var initTunFlag = regexp.MustCompile(`(?:^|[^\w-])--tun(?:=|[ \t]+)["']?([^\s"';\\]+)`)
var nativeGlobals = regexp.MustCompile(`(?m)^[ \t]+ip global(?:[ \t]+([^\r\n]*))?$`)
var publicUplink = regexp.MustCompile(`(?m)^[ \t]+security-level public[ \t]*$`)

type keenRouter struct {
	s        *Service
	root     string
	exec     func([]string, time.Duration, bool, string) (*RunResult, error)
	tunOwner func(string) (string, error)
}

func routerAt(s *Service, root string) *keenRouter {
	return &keenRouter{s, root, run, verifiedRunningTUN}
}
func (r *keenRouter) path(name string) string {
	return filepath.Join(r.root, strings.TrimPrefix(name, "/"))
}
func (r *keenRouter) name() string { return "OpkgTun" + strings.TrimPrefix(r.s.tun, "opkgtun") }
func (r *keenRouter) command(check bool, args ...string) (*RunResult, error) {
	return r.exec(args, 20*time.Second, check, "")
}

// iproute2 can report an empty, not-yet-created policy table as ENOENT.
// Preserve the distinction from permission, parser, and transport failures.
func (r *keenRouter) routeTable(args ...string) (*RunResult, error) {
	out, err := r.command(false, args...)
	if err != nil {
		return nil, err
	}
	if out.Code == 0 {
		return out, nil
	}
	if out.Code == 2 && strings.Contains(out.Stderr+out.Stdout, "FIB table does not exist") {
		return &RunResult{}, nil
	}
	return nil, E("Не удалось прочитать таблицу маршрутизации", 502)
}
func (r *keenRouter) cli(cmd string) (string, error) {
	p, err := r.command(false, "ndmc", "-c", cmd)
	if err != nil {
		return "", err
	}
	t := ansiSequence.ReplaceAllString(p.Stdout, "")
	if p.Code != 0 || cliFailure.MatchString(t+"\n"+p.Stderr) {
		return "", E("Keenetic отклонил команду: "+cmd, 502)
	}
	if (cmd == "show running-config" || cmd == "more startup-config") && normNative(t) == "" {
		return "", E("Keenetic вернул пустую конфигурацию: "+cmd, 502)
	}
	return t, nil
}
func normNative(t string) string {
	var lines []string
	for _, ln := range strings.Split(ansiSequence.ReplaceAllString(t, ""), "\n") {
		s := strings.TrimSpace(ln)
		if s != "" && !strings.HasPrefix(s, "!") && !strings.HasPrefix(s, "#") {
			lines = append(lines, strings.TrimRight(ln, " \t\r"))
		}
	}
	return strings.Join(lines, "\n")
}
func nativeBlocks(t string) map[string]string {
	result := map[string]string{}
	section := ""
	for _, line := range strings.Split(ansiSequence.ReplaceAllString(t, ""), "\n") {
		l := strings.TrimRight(line, "\r")
		f := strings.Fields(l)
		switch {
		case strings.HasPrefix(l, "interface ") && len(f) == 2:
			section = f[1]
			result[section] = l
		case section != "" && (strings.HasPrefix(l, " ") || strings.TrimSpace(l) == "!"):
			result[section] += "\n" + l
		default:
			section = ""
		}
	}
	return result
}
func nativeDigest(t string) string { d := sha256.Sum256([]byte(t)); return hex.EncodeToString(d[:]) }
func outsideNative(t, name string) []string {
	out := []string{}
	skip := false
	for _, l := range strings.Split(normNative(t), "\n") {
		if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
			skip = l == "interface "+name
		}
		if !skip {
			out = append(out, l)
		}
	}
	return out
}
func equalOutsideNative(before, after, name string, permitDenies bool) bool {
	a, b := outsideNative(before, name), outsideNative(after, name)
	if slices.Equal(a, b) {
		return true
	}
	if !permitDenies {
		return false
	}
	deny := "    no permit global " + name
	section := ""
	allowed := map[string]bool{}
	for _, ln := range a {
		if strings.TrimLeft(ln, " \t") == ln {
			section = ln
			if nativePolicyHeader.MatchString(ln) {
				allowed[ln] = true
			}
		} else if ln == deny {
			delete(allowed, section)
		}
	}
	var retained []string
	for _, ln := range b {
		if strings.TrimLeft(ln, " \t") == ln {
			section = ln
		} else if ln == deny && allowed[section] {
			delete(allowed, section)
			continue
		}
		retained = append(retained, ln)
	}
	return slices.Equal(a, retained)
}
func nativeInteger(v any, min, max int) (int, bool) {
	switch n := v.(type) {
	case float64:
		if n >= float64(min) && n <= float64(max) && n == float64(int(n)) {
			return int(n), true
		}
	case int:
		if n >= min && n <= max {
			return n, true
		}
	}
	return 0, false
}
func literalTun(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	flags := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		for _, m := range initTunFlag.FindAllStringSubmatch(l, -1) {
			flags[m[1]] = true
		}
	}
	if len(flags) == 1 {
		for f := range flags {
			if nativeTunRE.MatchString(f) {
				return f, nil
			}
		}
	}
	return "", E("Не удалось однозначно определить TUN существующей службы S06tailscaled", 409)
}
func verifiedRunningTUN(root string) (string, error) {
	proc := filepath.Join(root, "proc")
	dirs, err := os.ReadDir(proc)
	if err != nil {
		return "", err
	}
	found := ""
	for _, entry := range dirs {
		if _, err := strconv.ParseUint(entry.Name(), 10, 32); err != nil {
			continue
		}
		pid := filepath.Join(proc, entry.Name())
		comm, err := os.ReadFile(filepath.Join(pid, "comm"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(string(comm)) != "tailscaled" {
			continue
		}
		args, err := os.ReadFile(filepath.Join(pid, "cmdline"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		exe, err := os.Readlink(filepath.Join(pid, "exe"))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		// Entware /opt is frequently a mount alias. Compare resolved paths, never argv[0].
		actual, err := filepath.EvalSymlinks(strings.TrimSuffix(exe, " (deleted)"))
		if err != nil {
			return "", err
		}
		expected, err := filepath.EvalSymlinks(filepath.Join(root, "opt/bin/tailscaled"))
		if err != nil || actual != expected {
			return "", E("Существующий клиент использует неподдерживаемую схему запуска", 409)
		}
		if found != "" {
			return "", E("Найдено несколько tailscaled", 409)
		}
		found, err = literalTun(filepath.Join(root, tunInit))
		if err != nil {
			return "", err
		}
		flags := map[string]bool{}
		argv := strings.Split(string(args), "\x00")
		for i, arg := range argv {
			if strings.HasPrefix(arg, "--tun=") {
				flags[strings.TrimPrefix(arg, "--tun=")] = true
			} else if arg == "--tun" && i+1 < len(argv) {
				flags[argv[i+1]] = true
			}
		}
		if len(flags) != 1 || !flags[found] {
			return "", E("TUN действующего клиента отличается от службы S06tailscaled", 409)
		}
	}
	return found, nil
}
func availableNativeTUN(root string) (string, error) {
	config := readJSON(filepath.Join(root, "opt/etc/tailscale-panel/config.json"))
	preferred := gs(config, "tun")
	if preferred != "" && !nativeTunRE.MatchString(preferred) {
		return "", E("Неподдерживаемый TUN")
	}
	live, err := verifiedRunningTUN(root)
	if err != nil {
		return "", err
	}
	if live == "" {
		if _, err = os.Stat(filepath.Join(root, tunInit)); err == nil {
			live, err = literalTun(filepath.Join(root, tunInit))
			if err != nil {
				return "", err
			}
		} else if !os.IsNotExist(err) {
			return "", err
		} else {
			for _, f := range []string{"opt/bin/tailscale", "opt/bin/tailscaled", "opt/sbin/tailscale", "opt/sbin/tailscaled"} {
				if _, err = os.Stat(filepath.Join(root, f)); err == nil {
					return "", E("Клиент найден без поддерживаемой службы S06tailscaled", 409)
				}
			}
		}
	}
	if live != "" {
		if preferred != "" && preferred != live {
			return "", E("TUN панели отличается от действующего", 409)
		}
		return live, nil
	}
	r := routerAt(&Service{}, root)
	cfg, err := r.cli("show running-config")
	if err != nil {
		return "", err
	}
	blocks := nativeBlocks(cfg)
	if len(blocks) == 0 {
		return "", E("Не удалось прочитать интерфейсы KeeneticOS", 502)
	}
	for i := 0; i < 16; i++ {
		t := "opkgtun" + strconv.Itoa(i)
		if preferred != "" && preferred != t {
			continue
		}
		if _, err := os.Stat(r.path("/sys/class/net/" + t)); os.IsNotExist(err) && blocks["OpkgTun"+strconv.Itoa(i)] == "" {
			return t, nil
		}
	}
	return "", E("Свободный OpkgTun не найден", 409)
}
func (r *keenRouter) owner() M {
	o := readJSON(filepath.Join(r.s.state, "integration.json"))
	if gs(o, "name") == r.name() && gs(o, "tun") == r.s.tun {
		return o
	}
	return M{}
}
func nativeWord(fields []string, key string) string {
	for i, f := range fields {
		if f == key && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}
func (r *keenRouter) priorityOK(cfg string) bool {
	pub := false
	for name, stanza := range nativeBlocks(cfg) {
		if name == r.name() {
			continue
		}
		m := nativeGlobals.FindStringSubmatch(stanza)
		if m == nil {
			continue
		}
		priority, e := strconv.Atoi(strings.TrimSpace(m[1]))
		if e != nil || priority < 2 || priority > 65534 {
			return false
		}
		if !strings.HasPrefix(name, "OpkgTun") && publicUplink.MatchString(stanza) {
			pub = true
		}
	}
	if !pub {
		return false
	}
	res, e := r.command(true, "ip", "-4", "route", "show", "table", "main", "default")
	if e != nil {
		return false
	}
	detected := false
	for _, l := range strings.Split(res.Stdout, "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && f[0] == "default" {
			dev := nativeWord(f, "dev")
			if dev == "" || strings.HasPrefix(dev, "opkgtun") {
				return false
			}
			detected = true
		}
	}
	return detected
}
func (r *keenRouter) defaults() (M, error) {
	cfg, e := r.cli("show running-config")
	if e != nil {
		return nil, e
	}
	return M{"description": "Tailscale", "save": true, "global": nativeBlocks(cfg)[r.name()] == "" && r.priorityOK(cfg)}, nil
}
func (r *keenRouter) mainRoutes() (string, error) {
	var route []string
	for _, f := range []string{"-4", "-6"} {
		out, e := r.command(false, "ip", f, "route", "show", "table", "main", "default")
		if e != nil {
			return "", e
		}
		if out.Code != 0 {
			if f == "-4" {
				return "", E("Не удалось проверить основной маршрут", 502)
			}
			route = append(route, "-6 unavailable")
			continue
		}
		for _, l := range strings.Split(out.Stdout, "\n") {
			w := strings.Fields(l)
			if len(w) == 0 || w[0] != "default" {
				continue
			}
			row := []string{f}
			for i, k := range w[:len(w)-1] {
				if k == "dev" || k == "via" || k == "metric" || k == "nexthop" {
					row = append(row, k, w[i+1])
				}
			}
			route = append(route, strings.Join(row, " "))
		}
	}
	sort.Strings(route)
	return strings.Join(slices.Compact(route), "\n"), nil
}
func (r *keenRouter) handoff() (bool, error) {
	_, e := os.Stat(r.path("/sys/class/net/" + r.s.tun))
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	owner, e := r.tunOwner(r.root)
	if e != nil {
		return false, e
	}
	if owner != r.s.tun {
		return false, E("Принадлежность занятого TUN службе Tailscale не подтверждена", 409)
	}
	return true, nil
}
func (r *keenRouter) checkName() error {
	p, e := r.command(false, "ndmc", "-c", "show interface "+r.name())
	if e != nil {
		return e
	}
	out := ansiSequence.ReplaceAllString(p.Stdout+"\n"+p.Stderr, "")
	if (p.Code == 0 || p.Code == 123) && cliMissing.MatchString(out) {
		return nil
	}
	return E("Keenetic не подтвердил доступность имени "+r.name(), 409)
}
func nativeExpected(settings M) []string {
	fields := []string{`description "` + gs(settings, "description") + `"`, "security-level public", fmt.Sprint("ip mtu ", settings["mtu"]), "ip tcp adjust-mss pmtu"}
	if gb(settings, "global") {
		fields = append(fields, "ip global 1")
	}
	return append(fields, "up")
}
func nativeMissing(block string, settings M, recovering bool) ([]string, error) {
	expected := nativeExpected(settings)
	seen := map[string]bool{}
	lines := strings.Split(normNative(block), "\n")
	for _, l := range lines[1:] {
		v := strings.TrimSpace(l)
		if v == "description "+gs(settings, "description") {
			v = expected[0]
		}
		seen[v] = true
		if strings.HasPrefix(v, "ip global") && (!gb(settings, "global") || v != "ip global 1") {
			return nil, E("Приоритет подключения отличается от запрошенного", 409)
		}
		if recovering && v != "down" && !slices.Contains(expected, v) {
			return nil, E("Прерванное подключение изменено в Keenetic", 409)
		}
	}
	var missing []string
	for _, s := range expected {
		if !seen[s] {
			missing = append(missing, s)
		}
	}
	return missing, nil
}
func (r *keenRouter) plan(fields M) (M, error) {
	for k := range fields {
		if !slices.Contains([]string{"description", "mtu", "global", "save"}, k) {
			return nil, E("Неизвестный параметр подключения")
		}
	}
	cfg, e := r.cli("show running-config")
	if e != nil {
		return nil, e
	}
	name := r.name()
	block := nativeBlocks(cfg)[name]
	pending := gm(r.owner(), "pending")
	if block != "" && pending == nil {
		return M{"commands": []string{}, "changes": []M{}, "noop": true, "native_revision": nativeDigest(normNative(cfg)), "message": "Подключение " + name + " уже существует; его настройки сохранены"}, nil
	}
	if block == "" {
		if e = r.checkName(); e != nil {
			return nil, e
		}
	} else {
		fields = pending
	}
	desc := "Tailscale"
	mtu := 1280
	save := true
	canGlobal := r.priorityOK(cfg)
	global := canGlobal
	var ok bool
	if v, exists := fields["description"]; exists {
		desc, ok = v.(string)
		if !ok || !nativeDescription.MatchString(desc) {
			return nil, E("Недопустимое имя подключения")
		}
	}
	if v, exists := fields["mtu"]; exists {
		mtu, ok = nativeInteger(v, 1280, 1500)
		if !ok {
			return nil, E("MTU должен быть в диапазоне 1280–1500")
		}
	}
	if v, exists := fields["global"]; exists {
		global, ok = v.(bool)
		if !ok {
			return nil, E("Неверный переключатель global")
		}
	}
	if v, exists := fields["save"]; exists {
		save, ok = v.(bool)
		if !ok {
			return nil, E("Неверный переключатель save")
		}
	}
	if global && !canGlobal {
		return nil, E("Нельзя безопасно добавить подключение последним в приоритеты", 409)
	}
	startup, e := r.cli("more startup-config")
	if e != nil {
		return nil, e
	}
	saved := nativeBlocks(startup)[name]
	if block == "" && saved != "" {
		return nil, E("Имя уже занято в сохранённой конфигурации", 409)
	}
	if save && !equalOutsideNative(startup, cfg, name, block != "" && global) {
		return nil, E("В роутере есть другие несохранённые изменения", 409)
	}
	settings := M{"description": desc, "mtu": mtu, "save": save, "global": global}
	missing, e := nativeMissing(block, settings, block != "")
	if e != nil {
		return nil, e
	}
	cmd := "interface " + name
	ops := []string{}
	handoff := false
	if block == "" {
		ops = append(ops, cmd)
		handoff, e = r.handoff()
		if e != nil {
			return nil, e
		}
	}
	for _, m := range missing {
		ops = append(ops, cmd+" "+m)
	}
	if save && (block == "" || len(missing) > 0 || normNative(block) != normNative(saved)) {
		ops = append(ops, "system configuration save")
	}
	msg := "Подключение будет зарегистрировано без участия в приоритетах интернета."
	if global {
		msg = "Подключение появится в «Приоритетах подключений» с низшим приоритетом 1."
	}
	if handoff {
		msg = "Tailscale кратковременно отключится на время регистрации занятого TUN. " + msg
	}
	return M{"commands": ops, "changes": []M{{"name": "Подключение Keenetic", "before": "Отсутствует", "after": name + " / " + desc}}, "native_revision": nativeDigest(normNative(cfg)), "settings": settings, "handoff": handoff, "noop": false, "message": msg}, nil
}
func (r *keenRouter) clientState() (M, error) {
	out, e := r.exec([]string{"/opt/bin/tailscale", "status", "--json"}, 5*time.Second, false, "")
	if e != nil {
		return nil, e
	}
	var data M
	if json.Unmarshal([]byte(out.Stdout), &data) != nil || !slices.Contains([]string{"Running", "NeedsLogin", "NeedsMachineAuth", "Stopped"}, gs(data, "BackendState")) {
		return nil, E("Tailscale не подтвердил состояние клиента", 503)
	}
	own := gm(data, "Self")
	return M{"state": data["BackendState"], "id": own["ID"], "online": gb(own, "Online")}, nil
}
func (r *keenRouter) restartClient(before M) error {
	active, e := r.tunOwner(r.root)
	if e != nil {
		return e
	}
	if active != "" && active != r.s.tun {
		return E("Служба Tailscale теперь использует другое устройство", 409)
	}
	if active == "" {
		if _, e = r.exec([]string{tunInit, "start"}, 65*time.Second, true, ""); e != nil {
			return e
		}
	}
	end := time.Now().Add(65 * time.Second)
	for {
		cur, e := r.clientState()
		if e == nil && cur["state"] == before["state"] && (!truthy(before["id"]) || before["id"] == cur["id"]) && (!gb(before, "online") || gb(cur, "online")) {
			t, e := r.tunOwner(r.root)
			if e == nil && t == r.s.tun {
				return nil
			}
		}
		if !time.Now().Before(end) {
			return E("После запуска Tailscale не подтвердил прежнее состояние и узел", 503)
		}
		time.Sleep(time.Second)
	}
}
func (r *keenRouter) create(fields M, revision string) (res any, err error) {
	plan, e := r.plan(fields)
	if e != nil {
		return nil, e
	}
	if revision != "" && gs(plan, "native_revision") != revision {
		return nil, E("Конфигурация Keenetic изменилась", 409)
	}
	if gb(plan, "noop") {
		return plan, nil
	}
	name := r.name()
	settings := gm(plan, "settings")
	cfg, e := r.cli("show running-config")
	if e != nil {
		return nil, e
	}
	if nativeDigest(normNative(cfg)) != gs(plan, "native_revision") {
		return nil, E("Конфигурация Keenetic изменилась", 409)
	}
	startup, e := r.cli("more startup-config")
	if e != nil {
		return nil, e
	}
	isNew := nativeBlocks(cfg)[name] == ""
	if isNew {
		if nativeBlocks(startup)[name] != "" {
			return nil, E("Сохранённое подключение изменилось", 409)
		}
		if e = writeJSON(filepath.Join(r.s.state, "backups/native-before-create.json"), M{"running": cfg, "startup": startup, "interface": name}); e != nil {
			return nil, e
		}
	}
	path := filepath.Join(r.s.state, "integration.json")
	prev := readJSON(path)
	owner := M{"name": name, "tun": r.s.tun, "created": true, "description": settings["description"]}
	created, saving, startAttempt, restored := false, false, false, false
	var before M
	var routes string
	if gb(settings, "global") {
		routes, e = r.mainRoutes()
		if e != nil {
			return nil, e
		}
	}
	defer func() {
		if err == nil {
			return
		}
		if created && !saving {
			recoverErr := func() error {
				current, e := r.cli("show running-config")
				if e != nil {
					return e
				}
				b := nativeBlocks(current)[name]
				if b != "" {
					if _, e = nativeMissing(b, settings, true); e != nil {
						return e
					}
					active, e := r.tunOwner(r.root)
					if e != nil {
						return e
					}
					if active != "" && (active != r.s.tun || !startAttempt) {
						return E("После создания интерфейс занял другой клиент; автоматический откат остановлен", 409)
					}
					if active == r.s.tun {
						restored = false
						if _, e = r.exec([]string{tunInit, "stop"}, 65*time.Second, true, ""); e != nil {
							return e
						}
						if t, e := r.tunOwner(r.root); e != nil || t != "" {
							return E("Tailscale не освободил интерфейс для отката", 409)
						}
					} else if before != nil {
						restored = false
					}
					if _, e = r.cli("no interface " + name); e != nil {
						return e
					}
					current, e = r.cli("show running-config")
					if e != nil || nativeBlocks(current)[name] != "" {
						return E("Keenetic не подтвердил откат "+name, 502)
					}
				}
				if len(prev) > 0 {
					return writeJSON(path, prev)
				}
				e = os.Remove(path)
				if os.IsNotExist(e) {
					return nil
				}
				return e
			}()
			if recoverErr != nil {
				err = errors.Join(err, recoverErr)
			}
		}
		if before != nil && !restored {
			if e := r.restartClient(before); e != nil {
				err = errors.Join(err, e)
			}
		}
	}()
	if isNew {
		busy, e := r.handoff()
		if e != nil {
			return nil, e
		}
		if busy {
			if !gb(plan, "handoff") {
				return nil, E("Состояние TUN изменилось", 409)
			}
			before, e = r.clientState()
			if e != nil {
				return nil, e
			}
			if _, e = r.exec([]string{tunInit, "stop"}, 65*time.Second, true, ""); e != nil {
				return nil, e
			}
			active, e := r.tunOwner(r.root)
			if e != nil {
				return nil, e
			}
			if _, e = os.Stat(r.path("/sys/class/net/" + r.s.tun)); !os.IsNotExist(e) || active != "" {
				return nil, E("Клиент не освободил Linux-интерфейс", 409)
			}
		}
	}
	for _, cmd := range strList(plan["commands"]) {
		if cmd == "system configuration save" {
			break
		}
		if _, e = r.cli(cmd); e != nil {
			return nil, e
		}
		if isNew && cmd == "interface "+name {
			created = true
			pending := M{"name": name, "tun": r.s.tun, "created": true, "description": settings["description"], "pending": settings}
			if e = writeJSON(path, pending); e != nil {
				return nil, e
			}
		}
	}
	current, e := r.cli("show running-config")
	if e != nil {
		return nil, e
	}
	final := nativeBlocks(current)[name]
	miss, e := nativeMissing(final, settings, true)
	if e != nil {
		return nil, e
	}
	if final == "" || len(miss) != 0 {
		return nil, E("Keenetic не подтвердил настройки "+name, 502)
	}
	info, e := r.cli("show interface " + name)
	if e != nil {
		return nil, e
	}
	if !regexp.MustCompile(`(?m)^[ \t]*(?:id|interface-name):[ \t]*`+regexp.QuoteMeta(name)+`[ \t]*$`).MatchString(info) || !regexp.MustCompile(`(?m)^[ \t]*type:[ \t]*OpkgTun[ \t]*$`).MatchString(info) {
		return nil, E("Keenetic не подтвердил тип подключения OpkgTun", 502)
	}
	if before != nil {
		startAttempt = true
		if e = r.restartClient(before); e != nil {
			return nil, e
		}
		restored = true
	}
	if gb(settings, "global") {
		now, e := r.mainRoutes()
		if e != nil {
			return nil, e
		}
		if now != routes {
			return nil, E("После добавления подключения изменился основной маршрут интернета", 409)
		}
	}
	if gb(settings, "save") {
		current, e = r.cli("show running-config")
		if e != nil {
			return nil, e
		}
		disk, e := r.cli("more startup-config")
		if e != nil {
			return nil, e
		}
		if normNative(nativeBlocks(current)[name]) != normNative(final) || !equalOutsideNative(startup, current, name, gb(settings, "global")) || normNative(disk) != normNative(startup) {
			return nil, E("Есть другие несохранённые изменения Keenetic. Сохранение остановлено.", 409)
		}
		if normNative(final) != normNative(nativeBlocks(startup)[name]) {
			saving = true
			if _, e = r.cli("system configuration save"); e != nil {
				return nil, e
			}
			confirmed := false
			for _, delay := range []time.Duration{0, 300, 700, 1000, 2000, 3000} {
				time.Sleep(delay * time.Millisecond)
				disk, e = r.cli("more startup-config")
				if e != nil {
					return nil, e
				}
				if normNative(nativeBlocks(disk)[name]) == normNative(final) {
					confirmed = true
					break
				}
			}
			if !confirmed {
				return nil, E("Keenetic пока не подтвердил сохранение "+name, 502)
			}
		}
	}
	if e = writeJSON(path, owner); e != nil {
		return nil, e
	}
	return r.status(), nil
}
func nativeSubmatches(re *regexp.Regexp, t, fallback string) string {
	if m := re.FindStringSubmatch(t); m != nil {
		return m[1]
	}
	return fallback
}
func (r *keenRouter) status() M {
	name := r.name()
	cfg, e := r.cli("show running-config")
	if e != nil {
		return M{"available": false, "error": e.Error(), "name": "OpkgTun", "exists": false, "policies": []M{}}
	}
	b := nativeBlocks(cfg)[name]
	out, _ := r.command(false, "ndmc", "-c", "show interface "+name)
	info := ""
	if out != nil {
		info = out.Stdout
	}
	return M{"available": true, "name": name, "tun": r.s.tun, "exists": b != "", "priority_available": b == "" && r.priorityOK(cfg), "description": nativeSubmatches(regexp.MustCompile(`(?m)^[ \t]+description[ \t]+(.+)$`), b, "Tailscale"), "connected": regexp.MustCompile(`\bconnected:\s+yes\b`).MatchString(info), "global": nativeGlobals.MatchString(b), "mtu": nativeSubmatches(regexp.MustCompile(`\bip mtu (\d+)`), b, "1280"), "config": b, "managed": b != "" && gb(r.owner(), "created"), "policies": r.policies(cfg)}
}
func nativePolicyBindings(cfg, name string) map[string][]string {
	out := map[string][]string{}
	section := ""
	for _, l := range strings.Split(cfg, "\n") {
		if m := nativePolicyHeader.FindStringSubmatch(l); m != nil {
			section = m[1]
			out[section] = []string{}
			continue
		}
		if l == "" || strings.TrimSpace(l) == "!" {
			continue
		}
		if strings.TrimLeft(l, " \t") == l {
			section = ""
			continue
		}
		const prefix = "permit global "
		if section != "" && strings.HasPrefix(strings.TrimSpace(l), prefix) {
			out[section] = append(out[section], strings.TrimPrefix(strings.TrimSpace(l), prefix))
		}
	}
	return out
}
func (r *keenRouter) policies(cfg string) []M {
	list := []M{}
	bindings := nativePolicyBindings(cfg, r.name())
	tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := client.Get("http://127.0.0.1:79/rci/show/ip/policy")
	if e != nil {
		return list
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return list
	}
	var meta M
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&meta) != nil {
		return list
	}
	for id, v := range meta {
		p, ok := v.(M)
		if !ok {
			continue
		}
		linked := slices.Contains(bindings[id], r.name())
		var metric any = 1000
		for _, item := range gl(gm(p, "route4"), "route") {
			row, _ := item.(M)
			if gs(row, "interface") == r.name() {
				linked = true
				if gs(row, "destination") == "0.0.0.0/0" && row["metric"] != nil {
					metric = row["metric"]
				}
			}
		}
		if linked {
			label := gs(p, "description")
			if label == "" {
				label = id
			}
			list = append(list, M{"id": id, "name": label, "table": p["table4"], "metric": metric})
		}
	}
	sort.Slice(list, func(i, j int) bool { return gs(list[i], "id") < gs(list[j], "id") })
	return list
}
func nativeMaps(v any) []M {
	if a, ok := v.([]M); ok {
		return a
	}
	var l []M
	if a, ok := v.([]any); ok {
		for _, i := range a {
			if m, ok := i.(M); ok {
				l = append(l, m)
			}
		}
	}
	return l
}
func (r *keenRouter) syncPolicies(rows []M, hasExit bool) error {
	for _, p := range rows {
		n, ok := nativeInteger(p["table"], 1, 2147483647)
		if !ok || slices.Contains([]int{52, 253, 254, 255}, n) {
			continue
		}
		table := strconv.Itoa(n)
		out, e := r.routeTable("ip", "-4", "route", "show", "table", table, "default")
		if e != nil {
			return e
		}
		if hasExit {
			if strings.TrimSpace(out.Stdout) != "" {
				continue
			}
			metric, ok := nativeInteger(p["metric"], 0, 2147483647)
			if !ok {
				metric = 1000
			}
			_, e = r.command(true, "ip", "-4", "route", "replace", "default", "dev", r.s.tun, "table", table, "metric", strconv.Itoa(metric))
		} else {
			for _, ln := range strings.Split(out.Stdout, "\n") {
				if nativeWord(strings.Fields(ln), "dev") == r.s.tun {
					_, e = r.command(true, "ip", "-4", "route", "del", "default", "dev", r.s.tun, "table", table)
					break
				}
			}
		}
		if e != nil {
			return e
		}
	}
	return nil
}
