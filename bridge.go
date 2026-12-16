package main

import (
	"strings"
	"time"
	"unicode/utf8"
)

var actionLabels = map[string]string{
	hookFix:         "Исправить обработчик",
	hookRestore:     "Восстановить из копии",
	"device_egress": "Выход для устройств",
	"app_connector": "App Connector",
	"site_route":    "Маршруты сайтов",
	"public_routes": "Раздавать маршруты",
	"exit_failover": "Резервный выход",
	"router_reboot": "Перезагрузка роутера",
	"wake":          "Пробуждение по сети",
	"routing":       "Маршруты площадки",
	"login_profile": "Вход в профиль", "switch_profile": "Смена профиля", "add_profile": "Добавление профиля", "remember_profile": "Сохранение настроек профиля",
	"serve":            "Порты и сервисы",
	"restore_official": "Возврат официального клиента",
	"settings":         "Настройки клиента", "restore": "Восстановление копии", "egress": "Выход для клиентов Exit node",
	"lan_access": "Доступ локальных устройств", "native_create": "Подключение Keenetic", "connect": "Подключение к сети",
	"disconnect": "Отключение клиента", "resume": "Возобновление", "restart": "Перезапуск", "logout": "Выход из сети",
	"update_client": "Обновление клиента", "update_panel": "Обновление TailscaleKeen",
	"awg": "Транспорт Tailscale", "install_awg": "Установка клиента с поддержкой AWG",
	"update_awg": "Обновление Tailscale-AWG",
}

var routerReads = make(chan struct{}, 2)

func (s *Service) readOperation(op string, p M) (any, error) {
	select {
	case routerReads <- struct{}{}:
		defer func() { <-routerReads }()
	case <-time.After(20 * time.Second):
		return nil, E("Роутер занят. Повторите запрос.", 503)
	}
	switch op {
	case "app-connector":
		return s.appConnector().inspect()
	case "public-routes":
		snap, err := s.ts.snapshot(true)
		if err != nil {
			return nil, err
		}
		return s.publicView(snap)
	case "site-routes":
		view, _, err := s.sites().inspect()
		return view, err
	case "device-egress":
		view, _, err := s.devicesExit().inspect()
		return view, err
	case "wake":
		return s.wake().list()
	case "routing":
		return s.routingPage(p)
	case "profiles":
		return s.profileInfo()
	case "serve":
		return s.serveInfo()
	case "awg":
		return s.awgInfo(), nil
	case "awg-export":
		return s.exportAWG()
	case "lan-segments", "lan-devices", "egress":
		return networkOp(s, op, p)
	case "native":
		return routerOp(s, op, p)
	case "panel-updates", "updates", "uninstall-plan":
		return lifecycleOp(s, op, p)
	default:
		return nil, E("Действие не найдено", 404)
	}
}

func (s *Service) checkLANSettings(p, snap M) error {
	if err := s.protectPublic(p, snap); err != nil {
		return err
	}
	lan := s.lanCurrent()
	if gs(lan, "mode") == "off" || lanDenyOnly(lan) {
		return nil
	}
	if p["accept_routes"] == false {
		return E("Сначала отключите политику доступа из LAN", 409)
	}
	exit, changed := p["exit_node"]
	if !changed {
		exit = gm(snap, "prefs")["ExitNodeID"]
	}
	keepDisabled := changed && p["allow_lan"] == nil && exitSelected(snap) != "" && !gb(gm(snap, "prefs"), "ExitNodeAllowLANAccess")
	if truthy(exit) && (p["allow_lan"] == false || keepDisabled) && !truthy(p["advertise_exit"]) {
		return E(lanExitAccessRequired, 409)
	}
	return nil
}

func (s *Service) plan(fields M) (M, error) {
	action := gs(fields, "action")
	params := M{}
	if v, exists := fields["params"]; exists {
		var ok bool
		if params, ok = v.(M); !ok || params == nil {
			return nil, E("Параметры должны быть объектом")
		}
	}
	if _, ok := actionLabels[action]; !ok {
		return nil, E("Недопустимое действие")
	}
	if s.awgPending() {
		return nil, E(awgWait, 409)
	}
	if s.updateActive() {
		return nil, E("Панель обновляется. Дождитесь завершения и войдите снова.", 409)
	}
	if err := s.checkReboot(action, false); err != nil {
		return nil, err
	}
	id := randHex(16)
	preview := M{"id": id, "action": action, "changes": []M{}, "commands": [][]string{}, "expires_in": 180}
	record := M{"action": action, "params": params}
	if action == "exit_failover" && params["enabled"] == false {
		if err := s.planExit(params, nil, record, preview); err != nil {
			return nil, err
		}
	} else if action == "app_connector" {
		if err := s.appConnector().prepare(params, preview); err != nil {
			return nil, err
		}
	} else if action == "site_route" {
		if _, err := s.sites().prepare(params, preview); err != nil {
			return nil, err
		}
	} else if action == "device_egress" {
		change, err := s.devicesExit().prepare(params, preview)
		if err != nil {
			return nil, err
		}
		record["device_config"] = change.original
	} else if action == hookFix || action == hookRestore {
		if err := s.hooks.prepare(action, params, preview); err != nil {
			return nil, err
		}
	} else if action == "router_reboot" {
		if len(params) != 0 {
			return nil, E("Это действие не принимает параметров")
		}
		preview["message"] = "На время перезагрузки роутера пропадёт доступ к интернету, локальной сети и VPN. Связь с панелью прервётся."
		preview["commands"] = [][]string{{"ndmc", "-c", routerRebootCommand}}
	} else if action == "update_panel" {
		if len(params) != 0 {
			return nil, E("Это действие не принимает параметров")
		}
		info, err := s.releaseInfo(true)
		if err != nil {
			return nil, err
		}
		if !gb(info, "available") {
			return nil, E("Установлена актуальная версия панели")
		}
		version := gs(info, "latest")
		if !releaseVersionRE.MatchString(version) {
			return nil, E("Неверная версия релиза")
		}
		tx := randHex(12)
		record["version"] = version
		record["transaction"] = tx
		preview["version"] = version
		preview["transaction"] = tx
		preview["changes"] = []M{{"name": "TailscaleKeen", "before": Version, "after": version}}
		preview["message"] = "Код панели будет загружен из официального репозитория проекта и проверен. Панель перезапустится; войдите снова. Клиент Tailscale и его настройки сохранятся."
	} else {
		snap, err := s.ts.snapshot(true)
		if err != nil {
			return nil, err
		}
		record["prefs_revision"] = policyRevision(gm(snap, "prefs"))
		record["realm"] = lanPeerRealm(snap)
		switch action {
		case "public_routes":
			if err := s.planPublic(params, snap, record, preview); err != nil {
				return nil, err
			}
		case "exit_failover":
			if err := s.planExit(params, snap, record, preview); err != nil {
				return nil, err
			}
		case "wake":
			if err = s.wake().plan(params, preview); err != nil {
				return nil, err
			}
		case "serve":
			if err = s.planServe(params, snap, record, preview); err != nil {
				return nil, err
			}
		case "update_awg":
			if len(params) != 0 {
				return nil, E("Это действие не принимает параметров")
			}
			if err = s.planAWGUpdate(snap, record, preview); err != nil {
				return nil, err
			}
		case "restore_official":
			if len(params) != 0 {
				return nil, E("Это действие не принимает параметров")
			}
			if err = s.planOfficialRestore(snap, record, preview); err != nil {
				return nil, err
			}
		case "install_awg":
			from, e := s.awgInstallFrom(snap)
			if e != nil {
				return nil, e
			}
			if e = checkAWGAck(from, params); e != nil {
				return nil, e
			}
			preview["changes"] = []M{{"name": "Клиент Tailscale", "before": gs(snap, "version"), "after": "Tailscale + AWG " + awgTag}}
			record["awg_node"], record["awg_base"] = idOf(gm(snap, "self")), gs(snap, "version")
			preview["message"] = awgInstallWarning
			if from != "" {
				preview["message"] = awgRollbackWarning
			}
		case "awg":
			if err = s.planAWG(params, snap, record, preview); err != nil {
				return nil, err
			}
		case "routing":
			if err = s.planRouting(params, snap, preview); err != nil {
				return nil, err
			}
		case "settings", "restore":
			settings := params
			if action == "restore" {
				if len(params) != 1 {
					return nil, E("Выберите резервную копию")
				}
				b, err := s.getBackup(gs(params, "backup"))
				if err != nil {
					return nil, err
				}
				settings = gm(b, "settings")
				record["backup_revision"] = policyRevision(settings)
			}
			if err := s.checkLANSettings(settings, snap); err != nil {
				return nil, err
			}
			args, changes, err := setArgs(settings, snap)
			if err != nil {
				return nil, err
			}
			preview["changes"] = changes
			if len(args) > 0 {
				preview["commands"] = [][]string{append([]string{"tailscale", "set"}, args...)}
			}
			preview["message"] = "Изменятся только выбранные параметры. Остальные настройки сохранятся."
			if changesExit(args) {
				c := readJSON(s.exitPath())
				record["exit_revision"] = policyRevision(c)
				if gb(c, "enabled") {
					preview["message"] = "Ручная смена выхода отключит резервирование."
				}
			}
		case "native_create", "lan_access", "egress":
			var value any
			if action == "native_create" {
				value, err = routerOp(s, "native-plan", params)
			} else {
				if action == "lan_access" && fields["lan_revision"] != nil && fields["lan_revision"] != lanRevision(s.lanCurrent()) {
					return nil, E("Правила доступа изменились после открытия страницы. Обновите список.", 409)
				}
				op := "lan-plan"
				if action == "egress" {
					op = "egress-plan"
				}
				value, err = networkOp(s, op, params)
			}
			if err != nil {
				return nil, err
			}
			v, ok := value.(M)
			if !ok {
				return nil, E("Некорректный предварительный просмотр", 500)
			}
			if action == "lan_access" && fields["lan_revision"] != nil && fields["lan_revision"] != v["revision"] {
				return nil, E("Правила доступа изменились после открытия страницы. Обновите список.", 409)
			}
			for _, k := range []string{"changes", "commands", "message"} {
				if val, ok := v[k]; ok {
					preview[k] = val
				}
			}
			if action == "native_create" {
				record["revision"] = v["native_revision"]
			} else {
				record["revision"] = v["revision"]
			}
		case "remember_profile", "switch_profile", "add_profile", "login_profile":
			if err = s.planProfile(params, snap, preview, record); err != nil {
				return nil, err
			}
		case "connect":
			if reason := s.profileBlocked(); reason != "" {
				return nil, E(reason, 409)
			}
			if err = prepareConnection(params, snap, preview, record); err != nil {
				return nil, err
			}
		default:
			if len(params) != 0 {
				return nil, E("Это действие не принимает параметров")
			}
			if action == "update_client" && currentAWG(s) != "" {
				return nil, E("Используйте отдельный канал обновлений Tailscale-AWG.", 409)
			}
			messages := map[string]string{"disconnect": "Временно отключить Tailscale, сохранив ключи и настройки", "resume": "Возобновить подключение с существующими настройками", "restart": "Перезапустить клиент без удаления устройства", "logout": "Выйти из сети. Для следующего подключения потребуется вход", "update_client": "Установить последний стабильный клиент с проверкой SHA256 и сохранением идентичности"}
			preview["message"] = messages[action]
			preview["changes"] = []M{{"name": "Действие", "before": snap["backend_state"], "after": messages[action]}}
		}
	}
	if err := s.rememberPlan(id, &Plan{record: record, expires: time.Now().Add(180 * time.Second)}); err != nil {
		return nil, err
	}
	return preview, nil
}

func prepareConnection(p, snap, preview, record M) error {
	for k := range p {
		if k != "server" && k != "hostname" && k != "auth_key" {
			return E("Неизвестный параметр подключения")
		}
		if _, ok := p[k].(string); !ok {
			return E("Неверный параметр подключения")
		}
	}
	prefs := gm(snap, "prefs")
	server := "https://controlplane.tailscale.com"
	if _, ok := p["server"]; ok {
		server = gs(p, "server")
	}
	server, err := validateServer(server)
	if err != nil {
		return err
	}
	name := gs(prefs, "Hostname")
	if name == "" {
		name = "keenetic"
	}
	if _, ok := p["hostname"]; ok {
		name = gs(p, "hostname")
	}
	if !hostnameRE.MatchString(name) {
		return E("Неверное имя узла")
	}
	key := gs(p, "auth_key")
	if utf8.RuneCountInString(key) > 2048 || strings.ContainsAny(key, "\x00\r\n") {
		return E("Неверный ключ регистрации")
	}
	record["params"] = M{"server": server, "hostname": name, "auth_key": key}
	changes := []M{{"name": "Сервер управления", "before": prefs["ControlURL"], "after": server}, {"name": "Имя узла", "before": prefs["Hostname"], "after": name}}
	if server != strings.TrimRight(gs(prefs, "ControlURL"), "/") && gs(prefs, "ExitNodeID") != "" {
		changes = append(changes, M{"name": "Exit node прежней сети", "before": prefs["ExitNodeID"], "after": "Отключён при смене сети"})
	}
	preview["changes"] = changes
	auth := "(вход через браузер)"
	if key != "" {
		auth = "--auth-key=file:[protected]"
	}
	args := append([]string{"tailscale"}, loginArgs(server, name, "", prefs)...)
	preview["commands"] = [][]string{append(args, auth)}
	preview["message"] = "Вход может заменить настройки этой учётной записи и прервать связь. Приём маршрутов, объявления, DNS, SSH и Exit Node отключатся."
	return nil
}

func (s *Service) validatePlan(r M) error {
	action := gs(r, "action")
	if s.awgPending() {
		return E(awgWait, 409)
	}
	if s.updateActive() {
		return E("Обновление панели уже выполняется", 409)
	}
	if err := s.checkReboot(action, false); err != nil {
		return err
	}
	if rev := gs(r, "exit_revision"); rev != "" && rev != policyRevision(readJSON(s.exitPath())) {
		return E(exitChanged, 409)
	}
	if action == "exit_failover" && gm(r, "params")["enabled"] == false {
		return nil
	}
	if action == hookFix || action == hookRestore {
		return s.hooks.inspect().validate(action, gm(r, "params"))
	}
	// Device policies recheck their own revision under the job lock. Restoring
	// a client to its segment must work even when tailscaled is down.
	if action != "update_panel" && action != "router_reboot" && action != "device_egress" && action != "site_route" && action != "app_connector" {
		snap, err := s.ts.snapshot(true)
		if err != nil {
			return err
		}
		if (gs(r, "realm") != "" && gs(r, "realm") != lanPeerRealm(snap)) || policyRevision(gm(snap, "prefs")) != gs(r, "prefs_revision") {
			return E("Настройки изменились перед выполнением. Сформируйте новый план.", 409)
		}
	}
	return nil
}

func (s *Service) apply(id string) (M, error) {
	if !planIDRE.MatchString(id) {
		return nil, E("Не найден предварительный просмотр", 404)
	}
	s.plansMu.Lock()
	p := s.plans[id]
	delete(s.plans, id)
	s.plansMu.Unlock()
	if p == nil || !p.expires.After(time.Now()) {
		return nil, E("Предварительный просмотр истёк. Проверьте изменения ещё раз.", 409)
	}
	r := p.record
	action := gs(r, "action")
	if err := s.validatePlan(r); err != nil {
		return nil, err
	}
	return s.jobs.startTracked(actionLabels[action], gs(r, "transaction"), gs(r, "version"), func(log func(string)) (any, error) {
		defer s.ts.invalidate()
		if err := s.validatePlan(r); err != nil {
			return nil, err
		}
		s.event("action_started", M{"action": action})
		result, err := s.executePlan(r, log)
		if err == nil {
			s.event("action_done", M{"action": action})
		}
		return result, err
	})
}

func (s *Service) executePlan(r M, log func(string)) (any, error) {
	p := gm(r, "params")
	action := gs(r, "action")
	log(actionLabels[action])
	switch action {
	case hookFix, hookRestore:
		return s.hooks.apply(action, p)
	case "app_connector":
		return s.appConnector().apply(r)
	case "public_routes":
		return s.applyPublic(r)
	case "site_route":
		return s.sites().apply(r)
	case "device_egress":
		return s.devicesExit().apply(r)
	case "exit_failover":
		return s.applyExit(r)
	case "router_reboot":
		return s.rebootRouter()
	case "wake":
		return s.wake().apply(p)
	case "serve":
		return s.applyServe(r, log)
	case "restore_official":
		return installClientPair(s, false, false, r)
	case "update_awg", "install_awg":
		return installClientPair(s, false, true, r)
	case "awg":
		if !awgClientInstalled(s) {
			return nil, E(awgChanged, 409)
		}
		return s.awgOperations().apply(r, log)
	case "update_panel":
		return lifecycleOp(s, "panel-update-apply", M{"version": r["version"], "transaction": r["transaction"]})
	case "update_client":
		if currentAWG(s) != "" {
			return nil, E(awgChannelError, 409)
		}
		return lifecycleOp(s, "client-update-apply", M{})
	case "lan_access", "egress":
		kind := "lan"
		if action == "egress" {
			kind = "egress"
		}
		plan, err := networkOp(s, kind+"-plan", p)
		if err != nil {
			return nil, err
		}
		v, ok := plan.(M)
		if !ok || gs(v, "revision") == "" || gs(v, "revision") != gs(r, "revision") {
			return nil, E("Настройки изменились после просмотра. Сформируйте новый план.", 409)
		}
		return networkOp(s, kind+"-apply", p)
	case "native_create":
		return routerOp(s, "native-apply", M{"fields": p, "revision": gs(r, "revision")})
	case "connect", "remember_profile", "switch_profile", "add_profile", "login_profile":
		return s.applyProfile(r, log)
	case "disconnect", "logout":
		cmd := "down"
		msg := "Клиент отключён, настройки сохранены"
		if action == "logout" {
			if err := s.cancelExit(); err != nil {
				return nil, err
			}
			cmd = "logout"
			msg = "Выполнен выход из сети"
		}
		_, err := s.ts.run(35*time.Second, true, cmd)
		return M{"message": msg}, err
	case "resume":
		err := localPatch(M{"WantRunning": true})
		return M{"message": "Подключение возобновлено"}, err
	case "settings", "restore", "restart", "routing":
		policies, err := routerOp(s, "policy-list", M{})
		if err != nil {
			return nil, err
		}
		var snap M
		changes := []M{}
		if action == "restart" {
			if _, err = run([]string{"/opt/etc/init.d/S06tailscaled", "restart"}, 100*time.Second, true, ""); err != nil {
				return nil, err
			}
			snap, err = s.waitRunning()
		} else {
			if action == "restore" {
				b, err := s.getBackup(gs(p, "backup"))
				if err != nil {
					return nil, err
				}
				p = gm(b, "settings")
				if policyRevision(p) != gs(r, "backup_revision") {
					return nil, E("Резервная копия изменилась", 409)
				}
			}
			snap, err = s.ts.snapshot(true)
			if err != nil {
				return nil, err
			}
			if action == "routing" {
				p, err = s.routingSettings(p, snap)
				if err != nil {
					return nil, err
				}
			}
			if err = s.checkLANSettings(p, snap); err != nil {
				return nil, err
			}
			args, delta, err := setArgs(p, snap)
			if err != nil {
				return nil, err
			}
			changes = delta
			before := snap
			if len(args) > 0 {
				if truthy(p["exit_node"]) && gs(s.lanCurrent(), "mode") != "off" {
					if _, err = networkOp(s, "lan-recover", M{}); err != nil {
						return nil, err
					}
				}
				if changesExit(args) {
					if err = s.cancelExit(); err != nil {
						return nil, err
					}
				}
				if _, err = s.ts.run(40*time.Second, true, append([]string{"set"}, args...)...); err != nil {
					return nil, err
				}
			}
			snap, err = s.ts.snapshot(true)
			if err != nil {
				return nil, err
			}
			if changesExit(args) && exitSelected(snap) != "" && exitSelected(snap) != exitSelected(before) && lanPeerRealm(snap) == lanPeerRealm(before) {
				s.requestExitCheck(snap)
			}
			if action == "routing" {
				if err = confirmRouting(before, snap, p); err != nil {
					return nil, err
				}
			}
		}
		if err != nil {
			return nil, err
		}
		if _, err = routerOp(s, "policy-sync", M{"policies": policies, "has_exit": gs(gm(snap, "prefs"), "ExitNodeID") != ""}); err != nil {
			return nil, err
		}
		if action == "restart" {
			return M{"message": "Клиент перезапущен"}, nil
		}
		return M{"changes": changes, "snapshot": snap}, nil
	}
	return nil, E("Недопустимое действие")
}
