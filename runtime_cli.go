package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

//go:embed THIRD_PARTY.md
var thirdPartyNotices string

const panelState = "/opt/etc/tailscale-panel"

func manageCLI(args []string) error {
	if len(args) == 0 {
		return E("Требуется команда")
	}
	name := args[0]
	if name == "licenses" && len(args) == 1 {
		fmt.Print(thirdPartyNotices)
		return nil
	}
	if name != "doctor" && name != "status" && os.Geteuid() != 0 {
		return E("Выполните команду от root через SSH", 403)
	}
	if (name != "egress" && len(args) != 1) || (name == "egress" && (len(args) < 2 || len(args) > 3 || len(args) == 3 && args[2] != "--dry-run")) {
		return E("Неверные аргументы команды")
	}
	if name == "start" || name == "stop" || name == "status" || name == "restart" {
		r, err := run([]string{"/opt/etc/init.d/S98tailscale-panel", name}, 250*time.Second, false, "")
		if err != nil {
			return err
		}
		fmt.Print(r.Stdout)
		if r.Code != 0 {
			return E("Служба не ответила", 503)
		}
		return nil
	}
	s := NewService(panelState)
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
		case "lan-access-sync":
			_, err = networkOp(s, "lan-sync", M{})
		case "egress-sync":
			_, err = networkOp(s, "egress-sync", M{})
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
