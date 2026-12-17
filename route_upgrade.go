package main

import (
	"os"
	"path/filepath"
)

// Read-only compatibility check. Active integrations must be turned off in
// the previous version, so that its own cleanup and ownership checks run.
const legacyReason = "Перед обновлением отключите прежнюю раздачу сервисов и импорт маршрутов, снимите выбор источника у устройств и выберите обычный выход или политику Keenetic. Затем повторите обновление."

func legacyAuto(c M) bool {
	return gb(c, "xkeen") || gb(c, "xkeen_auto") || len(strList(c["services"])) > 0
}
func checkManualUpgrade(state string) error {
	if _, err := os.Lstat(filepath.Join(state, "xkeen-sites.json")); !os.IsNotExist(err) {
		return E(legacyReason, 409)
	}
	c := readJSON(filepath.Join(state, "lan-access.json"))
	if len(gm(c, "xkeen_sources")) > 0 {
		return E(legacyReason, 409)
	}
	for _, name := range []string{"egress.json", "egress-runtime.json"} {
		switch gs(readJSON(filepath.Join(state, name)), "target") {
		case "xkeen", "xkeen-rules":
			return E(legacyReason, 409)
		}
	}
	files, err := filepath.Glob(filepath.Join(state, "routes-*.json"))
	if err != nil {
		return err
	}
	for _, f := range files {
		c := readJSON(f)
		if len(c) == 0 || c["pending"] != nil {
			return E(publicUnknown, 409)
		}
		if legacyAuto(c) {
			return E(legacyReason, 409)
		}
	}
	return nil
}
