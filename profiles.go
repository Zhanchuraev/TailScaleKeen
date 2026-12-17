package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	profileApproval      = "Дождитесь одобрения на сервере."
	profileRepeat        = "Повторить вход для этого профиля с сохранением его настроек?"
	profileUnavailable   = "Обновите клиент Tailscale для работы с профилями."
	profileUnreadable    = "Не удалось получить список профилей. Проверьте службу Tailscale."
	profileChanged       = "Список профилей или настройки изменились. Обновите список."
	profileBusy          = "Идёт передача файлов или смена сети. Повторите позже."
	profileWait          = "Проверьте выбранный профиль и состояние клиента перед повтором."
	profileLogin         = "Подтвердите вход в выбранную сеть."
	profileNameError     = "Введите уникальное имя профиля из 1–32 латинских букв, цифр, точек, дефисов или подчёркиваний."
	profileSwitchWarning = "Связь через Tailscale прервётся. Убедитесь, что у вас есть доступ к панели через локальную сеть или другой канал. Загрузятся настройки выбранного профиля."
	profileAddWarning    = "Связь через Tailscale прервётся. Убедитесь, что у вас есть доступ к панели через локальную сеть или другой канал. Новая сеть начнёт работу без приёма и объявления маршрутов, DNS и Exit Node."
)

var (
	profileID   = regexp.MustCompile(`^[0-9a-f]{4,32}$`)
	profileName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
)

// Only expose the fields printed by switch --list --json. Never copy a
// complete profile, private prefs, node keys or registration URLs to disk.
type loginProfile struct {
	ID       string `json:"id"`
	Nickname string `json:"nickname"`
	Tailnet  string `json:"tailnet"`
	Account  string `json:"account"`
	Selected bool   `json:"selected"`
	Saved    M      `json:"saved,omitempty"`
}

func parseProfiles(raw string) ([]loginProfile, error) {
	var rows []loginProfile
	if len(raw) > 256<<10 || json.Unmarshal([]byte(raw), &rows) != nil || rows == nil || len(rows) > 256 {
		return nil, E(profileUnreadable, 502)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	selected := false
	for i, p := range rows {
		rows[i].Saved = nil
		if !profileID.MatchString(p.ID) || (i > 0 && rows[i-1].ID == p.ID) || (p.Selected && selected) || len(p.Account)+len(p.Nickname)+len(p.Tailnet) > 2048 {
			return nil, E(profileUnreadable, 502)
		}
		selected = selected || p.Selected
	}
	return rows, nil
}

func (s *Service) listProfiles() ([]loginProfile, error) {
	out, err := s.ts.run(6*time.Second, false, "switch", "--list", "--json")
	if err != nil {
		return nil, E(profileUnreadable, 503)
	}
	if out.Code != 0 {
		msg := strings.ToLower(out.Stderr + " " + out.Stdout)
		if strings.Contains(msg, "flag provided but not defined") || strings.Contains(msg, "unknown flag") || strings.Contains(msg, "unknown subcommand") || strings.Contains(msg, "unknown command") || strings.Contains(msg, "unrecognized flag") {
			return nil, E(profileUnavailable, 409)
		}
		return nil, E(profileUnreadable, 503)
	}
	return parseProfiles(out.Stdout)
}

func selectedID(rows []loginProfile) string {
	for _, p := range rows {
		if p.Selected {
			return p.ID
		}
	}
	return ""
}

func (p loginProfile) fingerprint() string {
	return policyRevision(M{"id": p.ID, "account": p.Account, "tailnet": p.Tailnet})
}

func (s *Service) profileBlocked() string {
	if fileExists(filepath.Join(s.state, listOwnerFile)) {
		return "Перед сменой сети отключите правила публикации с отдельными политиками."
	}
	if _, e := os.Lstat(filepath.Join(s.state, "lan-access-pending.json")); !os.IsNotExist(e) {
		return "Завершите изменение правил LAN перед сменой сети."
	}
	lan, err := netState(filepath.Join(s.state, "lan-access.json"))
	if err != nil || lan != nil && gs(lan, "mode") != "off" {
		return "Активны правила доступа из LAN. Перед сменой сети проверьте и отключите их в разделе «Доступ устройств»."
	}
	exit, err := netState(filepath.Join(s.state, "egress.json"))
	if err != nil || exit != nil && gs(exit, "target") != "system" {
		return "Перед сменой сети верните системный выход для клиентов Exit Node."
	}
	return ""
}

func profileSettings(snap M) M {
	p, self := gm(snap, "prefs"), gm(snap, "self")
	host := gs(p, "Hostname")
	if host == "" {
		host = gs(self, "HostName")
	}
	routes := []string{}
	for _, cidr := range strList(p["AdvertiseRoutes"]) {
		if !isDefaultRoute(cidr) {
			routes = append(routes, cidr)
		}
	}
	sort.Strings(routes)
	exit := gs(p, "ExitNodeID")
	if exit == "" && gs(p, "ExitNodeIP") != "invalid IP" {
		exit = gs(p, "ExitNodeIP")
	}
	server, _ := validateServer(gs(p, "ControlURL"))
	return M{"server": server, "hostname": host, "backend_state": snap["backend_state"], "online": gb(snap, "online"),
		"key_expiry": gs(self, "KeyExpiry"), "accept_dns": gb(p, "CorpDNS"), "accept_routes": gb(p, "RouteAll"),
		"exit_node": exit, "advertise_routes": routes, "advertise_exit_node": gb(snap, "exit_advertised")}
}

type profileCatalog struct {
	rows               []loginProfile
	saved              M
	revision, previous string
}

func (s *Service) profileCatalog(snap M) (*profileCatalog, error) {
	rows, err := s.listProfiles()
	if err != nil {
		return nil, err
	}
	state, err := netState(filepath.Join(s.state, "profile-settings.json"))
	if err != nil {
		return nil, E("Не удалось прочитать сохранённые настройки профилей.", 500)
	}
	c := &profileCatalog{rows: rows, saved: M{}}
	for i, p := range rows {
		key := p.fingerprint()
		if key == gs(state, "previous") && !p.Selected {
			c.previous = p.ID
		}
		if saved := gm(gm(state, "settings"), key); saved != nil {
			c.saved[key] = saved
			c.rows[i].Saved = saved
		}
	}
	c.revision = policyRevision(M{"profiles": rows, "realm": lanPeerRealm(snap), "prefs": snap["prefs"]})
	return c, nil
}

func (s *Service) loginCapable() bool {
	r, e := s.ts.run(4*time.Second, false, "login", "--help")
	return e == nil && strings.Contains(r.Stdout+r.Stderr, "--nickname")
}

func (s *Service) profileInfo() (M, error) {
	if !s.profileGate.TryRLock() {
		return nil, E(profileBusy, 409)
	}
	defer s.profileGate.RUnlock()
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	cat, err := s.profileCatalog(snap)
	if err != nil {
		if err.Error() == profileUnavailable {
			return M{"supported": false, "profiles": []loginProfile{}, "reason": profileUnavailable}, nil
		}
		return nil, err
	}
	return M{"supported": true, "can_add": s.loginCapable(), "profiles": cat.rows, "revision": cat.revision,
		"blocked": s.profileBlocked(), "active": profileSettings(snap), "previous_id": cat.previous}, nil
}

func (s *Service) planProfile(params, snap, preview, r M) error {
	if !s.profileGate.TryRLock() {
		return E(profileBusy, 409)
	}
	defer s.profileGate.RUnlock()
	action := gs(r, "action")
	if action != "remember_profile" {
		if msg := s.profileBlocked(); msg != "" {
			return E(msg, 409)
		}
	}
	c, err := s.profileCatalog(snap)
	if err != nil {
		return err
	}
	if gs(params, "revision") != c.revision {
		return E(profileChanged, 409)
	}
	r["profile_revision"] = c.revision
	current := selectedID(c.rows)
	if action == "add_profile" {
		login := M{}
		for k, v := range params {
			if k != "revision" && k != "nickname" {
				login[k] = v
			}
		}
		if !s.loginCapable() {
			return E(profileUnavailable, 409)
		}
		nickname := gs(params, "nickname")
		if !profileName.MatchString(nickname) {
			return E(profileNameError)
		}
		for _, p := range c.rows {
			if strings.EqualFold(p.Nickname, nickname) || strings.EqualFold(p.ID, nickname) {
				return E(profileNameError)
			}
		}
		if err = prepareConnection(login, snap, preview, r); err != nil {
			return err
		}
		gm(r, "params")["nickname"] = nickname
		cmds := preview["commands"].([][]string)
		cmds[0] = append(cmds[0], "--nickname="+nickname)
		preview["message"] = profileAddWarning
		preview["changes"] = append(preview["changes"].([]M), M{"name": "Профиль подключения", "before": current, "after": nickname})
		return nil
	}
	id := gs(params, "id")
	if len(params) != 2 || !profileID.MatchString(id) {
		return E(profileChanged, 409)
	}
	for _, p := range c.rows {
		if p.ID != id {
			continue
		}
		if action == "login_profile" {
			if !p.Selected || gs(snap, "backend_state") != "NeedsLogin" {
				return E(profileChanged, 409)
			}
			preview["message"] = profileRepeat
		} else if action == "remember_profile" {
			if !p.Selected || idOf(gm(snap, "self")) == "" || gs(snap, "backend_state") != "Running" {
				return E("Сначала подключите выбранный профиль.", 409)
			}
			preview["message"] = "Панель запомнит текущие настройки для сравнения. Ключи не сохраняются. Подключение не изменится."
		} else {
			if p.Selected {
				return E(profileChanged, 409)
			}
			preview["commands"] = [][]string{{"tailscale", "switch", id}}
			preview["message"] = profileSwitchWarning
		}
		preview["changes"] = []M{{"name": "Профиль подключения", "before": current, "after": strings.TrimSpace(p.Nickname + " " + p.Tailnet + " [" + id + "]")}}
		return nil
	}
	return E(profileChanged, 409)
}

// Preserve only settings explicitly saved by the operator. Track the previous
// identity separately to offer a return path even if the new login times out.
func (s *Service) saveProfileState(c *profileCatalog, snap M, remember bool) error {
	previous := ""
	current := selectedID(c.rows)
	for _, p := range c.rows {
		if p.Selected {
			if remember {
				saved := profileSettings(snap)
				saved["saved_at"] = time.Now().Unix()
				c.saved[p.fingerprint()] = saved
			} else {
				previous = p.fingerprint()
			}
		} else if p.ID == c.previous && (remember || current == "") {
			previous = p.fingerprint()
		}
	}
	if err := writeJSON(filepath.Join(s.state, "profile-settings.json"), M{"settings": c.saved, "previous": previous}); err != nil {
		return E("Не удалось сохранить настройки профиля.", 500)
	}
	return nil
}

func (s *Service) applyProfile(r M, log func(string)) (any, error) {
	if !s.profileGate.TryLock() {
		return nil, E(profileBusy, 409)
	}
	defer s.profileGate.Unlock()
	p, action := gm(r, "params"), gs(r, "action")
	if action != "remember_profile" {
		if reason := s.profileBlocked(); reason != "" {
			return nil, E(reason, 409)
		}
	}
	if action != "remember_profile" {
		if err := s.cancelExit(); err != nil {
			return nil, err
		}
		s.jobs.clearLogin()
	}
	if action == "connect" {
		return s.connect(p, log)
	}
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	c, err := s.profileCatalog(snap)
	if err != nil {
		return nil, err
	}
	if c.revision != gs(r, "profile_revision") {
		return nil, E(profileChanged, 409)
	}
	if action == "login_profile" {
		if selectedID(c.rows) != gs(p, "id") || gs(snap, "backend_state") != "NeedsLogin" {
			return nil, E(profileChanged, 409)
		}
		return s.relogin(snap, gs(p, "id"))
	}
	remember := action == "remember_profile"
	if remember && (gs(snap, "backend_state") != "Running" || selectedID(c.rows) != gs(p, "id")) {
		return nil, E(profileChanged, 409)
	}
	if err = s.saveProfileState(c, snap, remember); err != nil {
		return nil, err
	}
	if remember {
		return M{"message": "Настройки сохранены для сравнения."}, nil
	}

	// A plan from the old network must not outlive the account switch.
	s.plansMu.Lock()
	clear(s.plans)
	s.plansMu.Unlock()
	defer s.ts.invalidate()
	if action == "add_profile" {
		res, err := s.connect(p, log)
		if err != nil {
			return nil, err
		}
		if result, ok := res.(M); ok && gb(result, "needs_login") {
			return result, nil
		}
		rows, e := s.listProfiles()
		if e != nil || selectedID(rows) == "" {
			return nil, E(profileWait, 409)
		}
		for _, prior := range c.rows {
			if prior.ID == selectedID(rows) {
				return M{"message": "Tailscale обновил существующий профиль."}, nil
			}
		}
		return M{"message": "Профиль добавлен и подключён."}, nil
	}
	id := gs(p, "id")
	log("Проверка выбранной сети")
	// The CLI can exit successfully in NeedsLogin, or switch the active ID
	// before returning an error. Read back the selected ID and actual state.
	_, _ = s.ts.run(25*time.Second, false, "switch", id)
	rows, e := s.listProfiles()
	if e != nil || selectedID(rows) != id {
		return nil, E(profileWait, 409)
	}
	cur, e := s.ts.snapshot(true)
	if e != nil {
		return nil, E(profileWait, 409)
	}
	return verifySwitched(c.rows, rows, id, cur)
}

func verifySwitched(before, after []loginProfile, id string, cur M) (M, error) {
	match := ""
	for _, p := range before {
		if p.ID == id && !p.Selected {
			match = p.fingerprint()
		}
	}
	for _, p := range after {
		if p.Selected && p.ID == id && p.fingerprint() == match {
			if gs(cur, "backend_state") == "NeedsMachineAuth" {
				return M{"message": profileApproval, "needs_login": true, "needs_approval": true}, nil
			}
			if gs(cur, "backend_state") == "NeedsLogin" {
				msg := profileLogin
				if gs(cur, "auth_url") == "" {
					msg = "В профилях выберите «Повторить вход»."
				}
				return M{"message": msg, "needs_login": true, "auth_url": gs(cur, "auth_url")}, nil
			}
			if gs(cur, "backend_state") != "Running" || !gb(cur, "online") || idOf(gm(cur, "self")) == "" || gs(gm(cur, "prefs"), "ControlURL") == "" {
				break
			}
			for _, prior := range before {
				if prior.ID == id && gs(prior.Saved, "server") != "" && gs(prior.Saved, "server") != strings.TrimRight(gs(gm(cur, "prefs"), "ControlURL"), "/") {
					return nil, E(profileWait, 409)
				}
			}
			return M{"message": "Выбранный профиль подключён."}, nil
		}
	}
	return nil, E(profileWait, 409)
}

// Request an interactive URL for the active identity without invoking login,
// which would first replace it with an empty profile.
func (s *Service) relogin(snap M, id string) (M, error) {
	defer s.ts.invalidate()
	if gs(snap, "auth_url") == "" {
		if err := localControl("POST", "login-interactive", 204, nil); err != nil {
			return nil, err
		}
	}
	for i := 0; i < 6; i++ {
		if i > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		state, e := s.ts.snapshot(true)
		if e != nil {
			return nil, E(profileWait, 409)
		}
		if gs(state, "auth_url") == "" && gs(state, "backend_state") == "NeedsLogin" {
			continue
		}
		rows, e := s.listProfiles()
		if e != nil || selectedID(rows) != id || gs(gm(snap, "prefs"), "ControlURL") != gs(gm(state, "prefs"), "ControlURL") {
			return nil, E(profileWait, 409)
		}
		if gs(state, "backend_state") == "NeedsMachineAuth" {
			return M{"message": profileApproval, "needs_login": true, "needs_approval": true}, nil
		}
		if gs(state, "backend_state") == "Running" && gb(state, "online") && idOf(gm(state, "self")) != "" {
			return M{"message": "Выбранный профиль подключён."}, nil
		}
		if url := gs(state, "auth_url"); strings.HasPrefix(url, "https://") {
			return M{"message": profileLogin, "needs_login": true, "auth_url": url}, nil
		}
	}
	return nil, E(profileWait, 409)
}
