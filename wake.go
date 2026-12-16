package main

import (
	"net"
	"regexp"
	"strings"
)

const (
	wakeUnavailable = "Не удалось проверить клиентов и сегменты Keenetic. Wake-on-LAN недоступен."
	wakeChanged     = "Сведения об устройстве или сегменте изменились. Обновите список устройств."
	wakeOnline      = "Устройство уже в сети. Пакет не отправлен."
	wakeConfirm     = "Роутер отправит один пакет Wake-on-LAN в выбранный сегмент. Проверьте MAC сетевой карты."
	wakeSent        = "Пакет отправлен. Включение устройства пока не подтверждено."
	wakeFailed      = "Не удалось отправить пакет. Проверьте сегмент LAN и права панели на Wake-on-LAN."
)

type wakeRuntime struct {
	n      *networkRuntime
	lookup func(string) (*net.Interface, error)
	send   func(wakeTarget, []byte) error
}

func (s *Service) wake() wakeRuntime {
	return wakeRuntime{
		n:      &networkRuntime{Service: s, exec: run, hookRoot: "/"},
		lookup: net.InterfaceByName,
		send:   sendWake,
	}
}

var wakeHostSection = regexp.MustCompile("(?m)^[ \t]*host:[ \t]*\r?$")

// Only an absent interface permits manual selection. An unsupported or
// incomplete binding in the hotspot table must never become "any LAN".
func wakeNDMBridge(section string) string {
	hasInterface := false
	bridge := ""
	for _, line := range strings.Split(section, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch key {
		case "interface":
			if hasInterface || strings.TrimSpace(value) != "" {
				return "unsupported"
			}
			hasInterface = true
		case "id":
			id, ok := strings.CutPrefix(strings.TrimSpace(value), "Bridge")
			if !hasInterface || bridge != "" || !ok || !lanBridgeRE.MatchString("br"+id) {
				return "unsupported"
			}
			bridge = "br" + id
		}
	}
	if hasInterface && bridge == "" {
		return "unsupported"
	}
	return bridge
}

func wakeHotspot(text string) []wakeHost {
	var rows []wakeHost
	for _, section := range wakeHostSection.Split(text, -1)[1:] {
		mac := strings.ToLower(lanField(section, "mac"))
		if !lanMAC.MatchString(mac) {
			return nil
		}
		h := wakeHost{
			mac: mac, ip: lanField(section, "ip"), registered: lanField(section, "registered"),
			active: lanField(section, "active"),
		}
		h.bridge = wakeNDMBridge(section)
		// Nested interface.name identifies the segment, not the client.
		top, _, _ := strings.Cut(section, "interface:")
		h.name = lanLabel(lanField(top, "name"))
		if h.name == "" {
			h.name = lanLabel(lanField(top, "hostname"))
		}
		rows = append(rows, h)
	}
	return rows
}

func (w wakeRuntime) list() ([]wakeTarget, error) {
	errRead := E(wakeUnavailable, 503)
	text, err := w.n.output(true, "ndmc", "-c", "show ip hotspot")
	hosts := wakeHotspot(text)
	if err != nil || len(hosts) == 0 {
		return nil, errRead
	}
	rows, err := w.n.addresses()
	if err != nil {
		return nil, errRead
	}
	bridges := map[string]wakeBridge{}
	var neighbors, saved []wakeHost
	for _, row := range rows {
		if !lanBridgeRE.MatchString(row.dev) {
			continue
		}
		br, ok := bridges[row.dev]
		if !ok {
			if len(bridges) >= 16 {
				return nil, errRead
			}
			iface, err := w.lookup(row.dev)
			if err != nil || iface == nil || iface.Name != row.dev {
				return nil, errRead
			}
			br.iface = *iface
			if wakeBridgeReady(*iface) {
				arp, err := w.n.neighbors(row.dev)
				if err != nil {
					return nil, errRead
				}
				for ip, mac := range arp {
					neighbors = append(neighbors, wakeHost{mac: mac, ip: ip, bridge: row.dev})
				}
			}
		}
		br.subnets = append(br.subnets, row.addr)
		bridges[row.dev] = br
	}
	if len(bridges) == 0 {
		return nil, errRead
	}
	policy := w.n.lanCurrent()
	if gs(policy, "mode") == "selected" {
		for _, row := range strList(policy["devices"]) {
			if fields := strings.Fields(row); len(fields) == 2 {
				saved = append(saved, wakeHost{ip: fields[0], mac: fields[1], bridge: lanDevBridge(policy, row)})
			}
		}
	}
	return wakeTargets(hosts, saved, neighbors, bridges), nil
}

// Plans contain only the choice ID. Neither the MAC nor the destination
// interface is ever accepted from the browser, even on a confirmed apply.
func (w wakeRuntime) resolve(p M) (wakeTarget, error) {
	id := gs(p, "target")
	if len(p) != 1 || len(id) != 64 {
		return wakeTarget{}, E("Выберите устройство из списка Wake-on-LAN")
	}
	targets, err := w.list()
	if err != nil {
		return wakeTarget{}, err
	}
	for _, t := range targets {
		if t.ID == id {
			if t.State == "online" {
				return wakeTarget{}, E(wakeOnline, 409)
			}
			return t, nil
		}
	}
	return wakeTarget{}, E(wakeChanged, 409)
}

func (w wakeRuntime) plan(p, preview M) error {
	t, err := w.resolve(p)
	if err != nil {
		return err
	}
	preview["message"] = wakeConfirm
	preview["device"] = t
	return nil
}

func (w wakeRuntime) apply(p M) (M, error) {
	t, err := w.resolve(p)
	if err != nil {
		return nil, err
	}
	packet, ok := wakePacket(t.MAC)
	if !ok || w.send(t, packet) != nil {
		return nil, E(wakeFailed, 502)
	}
	return M{"message": wakeSent, "target": t.ID, "identity": t.Identity}, nil
}
