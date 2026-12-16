package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

//go:embed THIRD_PARTY.md
var thirdPartyNotices string

const panelState = "/opt/etc/tailscale-panel"

// Read stdin before taking the shared lock so an idle CLI cannot block the
// web editor, maintenance or network hooks. Keep the same plan and transaction
// checks as an edit submitted from the web UI.
func (s *Service) lanCLI(input io.Reader, apply bool) (any, error) {
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || len(raw) > limit {
		return nil, E("Не удалось прочитать правила LAN или превышен размер 64 КиБ")
	}
	var req M
	if json.Unmarshal(raw, &req) != nil || gm(req, "params") == nil {
		return nil, E("Ожидается JSON с объектом params")
	}
	for k := range req {
		if k != "params" && k != "revision" {
			return nil, E("Допускаются только поля params и revision")
		}
	}
	revision := gs(req, "revision")
	if _, supplied := req["revision"]; (apply || supplied) && revision == "" {
		return nil, E("Укажите revision из результата lan-access-plan")
	}
	var result any
	err = withOpLock(s.state, func() error {
		if s.updateActive() {
			return E("Сначала дождитесь завершения обновления панели", 409)
		}
		if !apply {
			var e error
			result, e = networkOp(s, "lan-plan", gm(req, "params"))
			return e
		}
		details := M{"action": "lan_access", "source": "cli"}
		s.event("action_started", details)
		var e error
		result, e = s.executePlan(M{"action": "lan_access", "params": req["params"], "revision": revision}, func(string) {})
		if e != nil {
			s.event("action_failed", details)
		} else {
			s.event("action_done", details)
		}
		return e
	})
	return result, err
}

// NDM can fire both hooks while maintenance is reconciling the same rules.
// Bound the wait and keep the original failure visible to NDM. The legacy
// wrappers discard stderr, so record the stage, never command output.
func runNetworkHook(state, name string, wait time.Duration, output io.Writer) error {
	op := "lan-sync"
	if name == "egress-sync" {
		op = "egress-sync"
	} else if name != "lan-access-sync" {
		return E("Неизвестный сетевой обработчик")
	}
	var result any
	var s *Service
	stage := "lock"
	err := withOpLockWait(state, wait, func() error {
		s = NewService(state)
		if s.updateActive() {
			stage = "update"
			return E("Сначала дождитесь завершения обновления панели", 409)
		}
		stage = "sync"
		var err error
		result, err = networkOp(s, op, M{})
		return err
	})
	if err != nil {
		if stage == "sync" && exitChainMissing(err) {
			stage = "missing_chain"
		}
		if s == nil {
			if os.IsNotExist(err) {
				return err
			}
			s = NewService(state)
		}
		s.event("network_hook_failed", M{"hook": name, "stage": stage})
		return err
	}
	return json.NewEncoder(output).Encode(result)
}

// The installer holds .operation.lock until the new server passes its HTTP
// health check. Do not make starting that server depend on acquiring it.
func syncStartupLAN(state, hook string) error {
	st, err := os.Lstat(hook)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 || st.Size() != int64(len(lanHookScript)) {
		return nil
	}
	body, err := os.ReadFile(hook)
	if err != nil || string(body) != lanHookScript {
		return err
	}
	return runNetworkHook(state, "lan-access-sync", 10*time.Second, io.Discard)
}

func manageCLI(args []string) error {
	if len(args) == 0 {
		return E("Требуется команда")
	}
	name := args[0]
	if name == "licenses" && len(args) == 1 {
		fmt.Print(thirdPartyNotices)
		return nil
	}
	switch name {
	case "panel-service", "legacy-policy-service":
		policy := name == "legacy-policy-service"
		action := "status"
		if len(args) == 2 && args[1] != "" {
			action = args[1]
		} else if len(args) > 2 || policy {
			return E("Usage: {start|stop|restart|status}")
		}
		return controlService(policy, action)
	}
	if name != "doctor" && name != "status" && os.Geteuid() != 0 {
		return E("Выполните команду от root через SSH", 403)
	}
	if (name != "egress" && len(args) != 1) || (name == "egress" && (len(args) < 2 || len(args) > 3 || len(args) == 3 && args[2] != "--dry-run")) {
		return E("Неверные аргументы команды")
	}
	if name == "start" || name == "stop" || name == "status" || name == "restart" {
		return controlService(false, name)
	}
	if name == "files-status" {
		td := newTaildropAPI()
		ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
		defer cancel()
		files, err := td.inbox(ctx)
		if err != nil {
			return err
		}
		targets, dir, err := td.recipients(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(M{"received": len(files), "targets": len(targets), "path": dir})
	}
	if name == "lan-access-sync" || name == "egress-sync" {
		return runNetworkHook(panelState, name, 2*time.Second, os.Stdout)
	}
	s := NewService(panelState)
	if name == "policy-hook-status" {
		return json.NewEncoder(os.Stdout).Encode(s.hooks.inspect().public())
	}
	if name == "public-routes-status" {
		snap, e := s.ts.snapshot(true)
		if e != nil {
			return e
		}
		v, e := s.publicView(snap)
		if e != nil {
			return e
		}
		imp := gm(v, "xkeen_import")
		return json.NewEncoder(os.Stdout).Encode(M{"services": len(strList(v["services"])), "exclusions": len(strList(v["exclusions"])), "limit": v["limit"], "service_ready": v["service_ready"], "catalog": len(nativeMaps(v["catalog"])), "xkeen": v["xkeen"], "xkeen_auto": v["xkeen_auto"], "imported": len(strList(v["xkeen_saved"])), "xkeen_available": imp["available"], "xkeen_ready": imp["ready"], "candidates": len(strList(imp["entries"])), "skipped": imp["skipped"], "apex": imp["apex"], "enabled": v["enabled"], "accept": v["accept"], "pending": v["pending"], "entries": len(strList(v["entries"])), "owned": len(strList(v["owned"]))})
	}
	if name == "site-routes-status" {
		v, _, err := s.sites().inspect()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(v.summary())
	}
	if name == "app-connector-status" {
		v, err := s.appConnector().inspect()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(v.summary())
	}
	if name == "device-egress-status" {
		view, _, err := s.devicesExit().inspect()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(view.summary())
	}
	if name == "router-clients-status" {
		rows, err := s.routerClients()
		if err != nil {
			return err
		}
		online, registered := 0, 0
		for _, row := range rows {
			if row.Online {
				online++
			}
			if row.Registered {
				registered++
			}
		}
		return json.NewEncoder(os.Stdout).Encode(M{"total": len(rows), "online": online, "registered": registered})
	}
	if name == "wake-status" {
		targets, err := s.wake().list()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(wakeSummary(targets))
	}
	if name == "routing-status" {
		snap, err := s.ts.snapshot(true)
		if err != nil {
			return err
		}
		view, err := s.routingState(M{}, snap)
		if err != nil {
			return err
		}
		rendered, err := renderRoutingView(view)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(M{"complete": view.Complete, "online": view.Online, "forwarding": view.Forwarding, "prefixes": len(view.Groups), "segments": len(view.LAN), "html_bytes": len(rendered)})
	}
	if name == "serve-status" {
		view, err := s.serveInfo()
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(view)
	}
	if name == "awg-status" {
		return json.NewEncoder(os.Stdout).Encode(s.awgInfo())
	}
	if name == "lan-access-plan" || name == "lan-access-apply" {
		result, err := s.lanCLI(os.Stdin, name == "lan-access-apply")
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if name == "legacy-policy-sync" || name == "legacy-policy-daemon" {
		_, err := routerOp(s, name, M{})
		return err
	}
	if name == "doctor" {
		d, err := s.dashboard()
		if err != nil {
			return err
		}
		d["native"], err = routerOp(s, "native", M{})
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(d)
	}
	return withOpLock(s.state, func() error {
		if s.updateActive() {
			return E("Сначала дождитесь завершения обновления панели", 409)
		}
		var result any
		var err error
		switch name {
		case "restore-official-client":
			if fileExists(s.state + "/lan-access-pending.json") {
				return E("Дождитесь завершения настройки доступа из локальной сети", 409)
			}
			result, err = installClientPair(s, false, false, M{"action": "repair_official"})
		case "reset-password":
			err = NewAccounts(s.state).reset()
			if err == nil {
				fmt.Println("Создайте новую учётную запись в панели.")
			}
			return err
		case "egress":
			op := "egress-apply"
			if len(args) == 3 {
				op = "egress-plan"
			}
			result, err = networkOp(s, op, M{"target": args[1]})
		case "integration-sync":
			_, err = routerOp(s, "integration-sync", M{})
		default:
			return E("Неизвестная команда")
		}
		if err != nil {
			return err
		}
		if result != nil {
			return json.NewEncoder(os.Stdout).Encode(result)
		}
		return nil
	})
}
