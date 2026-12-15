package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var tunRE = regexp.MustCompile(`^opkgtun(?:[0-9]|1[0-5])$`)

var versionRE = regexp.MustCompile(`^(\d{1,4}\.\d{1,4}\.\d{1,4})(?:\b|[-+])`)

func versionOf(v string) string {
	if m := versionRE.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return ""
}

func firstLine(s string) string {
	for i, c := range s {
		if c == '\n' {
			return s[:i]
		}
	}
	return s
}

// A reinstalled binary may keep the same version string. Report a stale
// process only when both executable identities can actually be checked.
func staleExecutable(process, installed string) bool {
	running, err := os.Stat(process)
	if err != nil || !running.Mode().IsRegular() {
		return false
	}
	file, err := os.Stat(installed)
	return err == nil && file.Mode().IsRegular() && !os.SameFile(running, file)
}

func (s *Service) inspect() M {
	var checks []M
	add := func(key, label string, ok bool, good, bad string) {
		state, detail := "ok", good
		if !ok {
			state, detail = "warn", bad
		}
		checks = append(checks, M{"id": key, "label": label, "state": state, "detail": detail})
	}
	snap, err := s.ts.snapshot(false)
	if err != nil {
		snap = M{"backend_state": "Unavailable", "online": false, "peers": []M{}, "prefs": M{}, "health": []any{}, "version": ""}
	}
	backend := gs(snap, "backend_state")
	switch backend {
	case "Running", "Stopped", "NeedsLogin", "NeedsMachineAuth", "Starting", "Unavailable", "NoState":
	default:
		backend = "Unknown"
	}
	healthList := gl(snap, "health")
	add("connected", "Подключение Tailscale", backend == "Running" && gb(snap, "online"),
		"Клиент подключён к сети", "Клиент отключён, не вошёл в сеть или ожидает соединения")
	add("client_health", "Предупреждения клиента", len(healthList) == 0,
		"Tailscale не сообщает о проблемах", "Откройте системный монитор: клиент сообщает о проблемах")
	versions := M{"panel": Version, "running": versionOf(gs(snap, "version"))}
	for key, args := range map[string][]string{
		"cli":         {s.ts.bin, "version"},
		"daemon_file": {filepath.Join(filepath.Dir(s.ts.bin), "tailscaled"), "--version"},
	} {
		versions[key] = ""
		if r, err := run(args, 10*time.Second, false, ""); err == nil && r.Code == 0 && r.Stdout != "" {
			versions[key] = versionOf(firstLine(r.Stdout))
		}
	}
	same := gs(versions, "cli") != "" && gs(versions, "cli") == gs(versions, "daemon_file") && gs(versions, "cli") == gs(versions, "running")
	if staleExecutable("/proc/self/exe", filepath.Join(appPath, serverFile)) {
		add("panel_binary", "Файл панели", false, "", "Панель работает из прежнего файла. Проверьте запуск службы S98.")
	}
	stale := false
	if same {
		if p, err := run([]string{"pidof", "tailscaled"}, 2*time.Second, false, ""); err == nil && p.Code == 0 {
			if id, err := strconv.Atoi(strings.TrimSpace(p.Stdout)); err == nil && id > 1 {
				stale = staleExecutable(filepath.Join("/proc", strconv.Itoa(id), "exe"), filepath.Join(filepath.Dir(s.ts.bin), "tailscaled"))
			}
		}
	}
	if stale {
		add("versions", "Версии клиента и демона", false, "", "Служба tailscaled работает из прежнего файла. Проверьте запуск службы S06.")
	} else {
		add("versions", "Версии клиента и демона", same,
			"CLI, файл демона и работающий клиент совпадают",
			"Версии различаются или компонент недоступен; проверьте обновление клиента")
	}
	tunOK := false
	if tunRE.MatchString(s.tun) {
		if st, err := os.Stat(filepath.Join("/sys/class/net", s.tun)); err == nil && st.IsDir() {
			tunOK = true
		}
	}
	add("tun", "Сетевой интерфейс", tunOK, "Интерфейс клиента существует", "Интерфейс клиента пока не создан")
	if tunOK {
		if missing, checked := inspectNetfilter(snap, s.tun); checked {
			add("netfilter", "Правила Tailscale", len(missing) == 0,
				"Проверенные цепочки и правила Tailscale на месте",
				"Отсутствуют цепочки или переходы Tailscale. Повторите проверку после завершения настройки сети. "+strings.Join(missing, ", "))
		}
	}
	cur := readJSON(filepath.Join(s.state, "auth.json"))
	configured := gs(cur, "password_hash") != ""
	add("account", "Учётная запись панели", configured,
		"Настроена отдельная учётная запись", "Первоначальная настройка ещё не завершена")
	secure := true
	accountFile := filepath.Join(s.state, "auth.json")
	if _, err := os.Stat(accountFile); err != nil && !configured {
		accountFile = filepath.Join(s.state, "account-state.json")
	}
	for _, p := range []string{s.state, accountFile, filepath.Join(s.state, "config.json")} {
		st, err := os.Lstat(p)
		if err != nil || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm()&0o077 != 0 {
			secure = false
		}
	}
	add("permissions", "Доступ к файлам настроек", secure,
		"Каталог и учётные данные доступны только владельцу", "Проверьте права каталога и файлов через SSH")
	var free uint64
	var fs syscall.Statfs_t
	if syscall.Statfs(s.state, &fs) == nil {
		free = uint64(fs.Bavail) * uint64(fs.Bsize)
	}
	add("space", "Место для обновлений", free >= 240*1024*1024,
		"Достаточно места для безопасного обновления клиента",
		"Для обновления клиента нужно 240 МиБ свободного места")
	resources := M{"free_bytes": free, "panel_rss_bytes": nil, "panel_threads": nil}
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		if m := regexp.MustCompile(`(?m)^VmRSS:\s+(\d+) kB$`).FindSubmatch(b); m != nil {
			if n, err := strconv.ParseInt(string(m[1]), 10, 64); err == nil {
				resources["panel_rss_bytes"] = n * 1024
			}
		}
		if m := regexp.MustCompile(`(?m)^Threads:\s+(\d+)$`).FindSubmatch(b); m != nil {
			if n, err := strconv.ParseInt(string(m[1]), 10, 64); err == nil {
				resources["panel_threads"] = n
			}
		}
	}
	peers := peersOf(snap)
	online := 0
	for _, p := range peers {
		if gb(p, "Online") {
			online++
		}
	}
	subnets := 0
	for _, x := range strList(gm(snap, "prefs")["AdvertiseRoutes"]) {
		if !isDefaultRoute(x) {
			subnets++
		}
	}
	return M{
		"schema": 1, "created_at": time.Now().Unix(), "checks": checks,
		"versions": versions, "backend_state": backend,
		"network": M{"peers": len(peers), "online_peers": online, "advertised_subnets": subnets,
			"health_warning_count": len(healthList)},
		"resources": resources,
		"privacy":   "Без адресов, имён устройств, сервера управления, заметок, журналов и ключей",
	}
}
