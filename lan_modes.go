package main

import "slices"

const lanInvalidModes = "Проверьте режим доступа и выбранные подсети каждого устройства"

// Older policies stored two independent lists. Only infer their display
// mode; never reinterpret an empty permission list as an explicit block.
func lanDeviceMode(c M, row string) string {
	if mode := gs(gm(c, "device_modes"), row); mode != "" {
		return mode
	}
	if len(strList(gm(c, "peer_grants")[row])) > 0 {
		if len(strList(lanGrants(c)[row])) > 0 {
			return "mixed"
		}
		return "peers"
	}
	return "manual"
}

func lanHasAll(c M) bool {
	for _, mode := range gm(c, "device_modes") {
		if mode == "all" {
			return true
		}
	}
	return false
}

func lanDynamic(c M) bool {
	return len(gm(c, "peer_grants")) > 0 || lanHasAll(c) || len(gm(c, "public_sources")) > 0
}

func lanDenyOnly(c M) bool {
	rows := strList(c["devices"])
	if gs(c, "mode") != "selected" || len(rows) == 0 {
		return false
	}
	for _, row := range rows {
		if gs(gm(c, "device_modes"), row) != "deny" {
			return false
		}
	}
	return true
}

func lanModeName(c M, row string) string {
	if !slices.Contains(strList(c["devices"]), row) {
		return ""
	}
	switch lanDeviceMode(c, row) {
	case "all":
		return "Все подсети Tailscale"
	case "peers":
		return "Выбранные устройства Tailscale"
	case "deny":
		return "Запретить доступ"
	case "mixed":
		return "Устройства и ручные подсети"
	}
	return "Подсети вручную"
}

// Reject contradictory sources rather than guessing which input takes
// precedence. Stale editors must not silently erase a block or a wildcard.
func lanModes(c M, raw any) error {
	modes, ok := raw.(M)
	rows := strList(c["devices"])
	if !ok || gs(c, "mode") != "selected" || c["bridges"] == nil || c["grants"] == nil || len(modes) != len(rows) {
		return E(lanInvalidModes)
	}
	result := M{}
	for _, row := range rows {
		mode := gs(modes, row)
		fixed := len(strList(lanGrants(c)[row])) > 0
		peers := len(strList(gm(c, "peer_grants")[row])) > 0
		switch mode {
		case "manual":
			if peers {
				return E(lanInvalidModes)
			}
		case "peers":
			if fixed || !peers {
				return E(lanInvalidModes)
			}
		case "mixed":
			if !fixed || !peers {
				return E(lanInvalidModes)
			}
		case "all", "deny":
			if fixed || peers {
				return E(lanInvalidModes)
			}
		default:
			return E(lanInvalidModes)
		}
		result[row] = mode
	}
	c["device_modes"] = result
	return nil
}
