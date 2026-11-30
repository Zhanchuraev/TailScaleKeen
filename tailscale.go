package main

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

var prefKeys = []string{
	"ControlURL", "RouteAll", "CorpDNS", "ExitNodeID", "ExitNodeIP",
	"ExitNodeAllowLANAccess", "Hostname", "AdvertiseRoutes", "AdvertiseTags",
	"ShieldsUp", "RunSSH", "RunWebClient", "NoSNAT", "NoStatefulFiltering",
	"NetfilterMode", "WantRunning",
}

var peerKeys = []string{
	"ID", "HostName", "DNSName", "OS", "TailscaleIPs", "Online", "LastSeen",
	"Active", "RxBytes", "TxBytes", "CurAddr", "Relay", "ExitNode",
	"ExitNodeOption", "PrimaryRoutes", "AllowedIPs", "Tags",
}

var selfKeys = []string{
	"ID", "HostName", "DNSName", "OS", "TailscaleIPs", "RxBytes", "TxBytes", "ExitNodeOption",
}

var hostnameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)

type Tailscale struct {
	mu     sync.Mutex
	bin    string
	cache  M
	cached time.Time
}

func NewTailscale() *Tailscale { return &Tailscale{bin: "/opt/bin/tailscale"} }

func (t *Tailscale) run(timeout time.Duration, check bool, args ...string) (*RunResult, error) {
	return run(append([]string{t.bin}, args...), timeout, check, "")
}

func pick(src M, keys []string) M {
	out := M{}
	for _, k := range keys {
		out[k] = src[k] // отсутствующий ключ -> null, как None в Python
	}
	return out
}

func (t *Tailscale) invalidate() {
	t.mu.Lock()
	t.cache = nil
	t.mu.Unlock()
}

// snapshot возвращает M с полями version, backend_state, online, self, peers ([]M), ...
func (t *Tailscale) snapshot(fresh bool) (M, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !fresh && t.cache != nil && time.Since(t.cached) < 3*time.Second {
		return t.cache, nil
	}
	fail := func(err error) (M, error) {
		return nil, E("Tailscale недоступен: "+scrub(errMsg(err)), 503)
	}
	r1, err := t.run(20*time.Second, true, "status", "--json")
	if err != nil {
		return fail(err)
	}
	r2, err := t.run(20*time.Second, true, "debug", "prefs")
	if err != nil {
		return fail(err)
	}
	var s, p M
	if err := json.Unmarshal([]byte(r1.Stdout), &s); err != nil {
		return fail(err)
	}
	if err := json.Unmarshal([]byte(r2.Stdout), &p); err != nil {
		return fail(err)
	}
	if s == nil || p == nil {
		return fail(E("пустой ответ"))
	}
	prefs := pick(p, prefKeys)
	own := gm(s, "Self")
	if own == nil {
		own = M{}
	}
	var peers []M
	for _, v := range gm(s, "Peer") {
		if pm, ok := v.(M); ok {
			peers = append(peers, pick(pm, peerKeys))
		}
	}
	sort.SliceStable(peers, func(i, j int) bool {
		oi, oj := gb(peers[i], "Online"), gb(peers[j], "Online")
		if oi != oj {
			return oi
		}
		return strings.ToLower(gs(peers[i], "HostName")) < strings.ToLower(gs(peers[j], "HostName"))
	})
	if peers == nil {
		peers = []M{}
	}
	routes := strList(prefs["AdvertiseRoutes"])
	exitAdv := contains(routes, "0.0.0.0/0") && contains(routes, "::/0")
	state := gs(s, "BackendState")
	if state == "" {
		state = "Unknown"
	}
	health := gl(s, "Health")
	if health == nil {
		health = []any{}
	}
	tailnet := gm(s, "CurrentTailnet")
	if tailnet == nil {
		tailnet = M{}
	}
	r := M{
		"version":         gs(s, "Version"),
		"backend_state":   state,
		"online":          gb(own, "Online"),
		"self":            pick(own, selfKeys),
		"peers":           peers,
		"health":          health,
		"prefs":           prefs,
		"auth_url":        gs(s, "AuthURL"),
		"tailnet":         tailnet,
		"exit_advertised": exitAdv,
		"updated_at":      time.Now().Unix(),
	}
	t.cache = r
	t.cached = time.Now()
	return r, nil
}

func peersOf(s M) []M {
	p, _ := s["peers"].([]M)
	return p
}

func netfilterName(v any) string {
	f, ok := v.(float64)
	if !ok {
		return ""
	}
	switch int(f) {
	case 0:
		return "off"
	case 1:
		return "nodivert"
	case 2:
		return "on"
	}
	return ""
}

func sortedKeys(m M) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

type boolPref struct {
	pref, flag string
	inverse    bool
}

var boolPrefs = map[string]boolPref{
	"accept_dns":    {"CorpDNS", "accept-dns", false},
	"accept_routes": {"RouteAll", "accept-routes", false},
	"allow_lan":     {"ExitNodeAllowLANAccess", "exit-node-allow-lan-access", false},
	"shields_up":    {"ShieldsUp", "shields-up", false},
	"ssh":           {"RunSSH", "ssh", false},
	"webclient":     {"RunWebClient", "webclient", false},
	"snat":          {"NoSNAT", "snat-subnet-routes", true},
	"stateful":      {"NoStatefulFiltering", "stateful-filtering", true},
}

var allowedFields = map[string]bool{
	"hostname": true, "exit_node": true, "advertise_exit": true, "routes": true, "netfilter": true,
}

func isDefaultRoute(x string) bool { return x == "0.0.0.0/0" || x == "::/0" }

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// setArgs строит аргументы `tailscale set` и список изменений.
func setArgs(in M, s M) ([]string, []M, error) {
	p := gm(s, "prefs")
	if in == nil {
		return nil, nil, E("Неизвестный параметр настройки")
	}
	for k := range in {
		if _, ok := boolPrefs[k]; !ok && !allowedFields[k] {
			return nil, nil, E("Неизвестный параметр настройки")
		}
	}
	fields := M{}
	for k, v := range in {
		fields[k] = v
	}
	exitAdv := gb(s, "exit_advertised")
	if v, ok := fields["advertise_exit"].(bool); ok && v {
		if truthy(fields["exit_node"]) {
			return nil, nil, E("Нельзя одновременно использовать и объявлять Exit node")
		}
		if truthy(p["ExitNodeID"]) {
			fields["exit_node"] = ""
			fields["allow_lan"] = false
		}
	} else if truthy(fields["exit_node"]) && exitAdv {
		fields["advertise_exit"] = false
	}
	if truthy(fields["allow_lan"]) {
		cur, has := fields["exit_node"]
		if !has {
			cur = p["ExitNodeID"]
		}
		if !truthy(cur) {
			return nil, nil, E("Доступ к LAN настраивается при выбранном Exit node")
		}
	}
	var args []string
	var changes []M
	for _, key := range sortedKeys(fields) {
		value := fields[key]
		if bp, ok := boolPrefs[key]; ok {
			b, isBool := value.(bool)
			if !isBool {
				return nil, nil, E("Ожидается переключатель: " + key)
			}
			old := gb(p, bp.pref)
			if bp.inverse {
				old = !old
			}
			if old != b {
				args = append(args, "--"+bp.flag+"="+boolStr(b))
				changes = append(changes, M{"name": key, "before": old, "after": b})
			}
			continue
		}
		switch key {
		case "hostname":
			h, ok := value.(string)
			if !ok || !hostnameRE.MatchString(h) {
				return nil, nil, E("Имя узла: латиница, цифры, точка и дефис, до 63 знаков")
			}
			if h != gs(p, "Hostname") {
				args = append(args, "--hostname="+h)
				changes = append(changes, M{"name": "Имя узла", "before": p["Hostname"], "after": h})
			}
		case "netfilter":
			v, ok := value.(string)
			if !ok || (v != "on" && v != "nodivert" && v != "off") {
				return nil, nil, E("Неверный режим netfilter")
			}
			old := netfilterName(p["NetfilterMode"])
			if old != v {
				args = append(args, "--netfilter-mode="+v)
				changes = append(changes, M{"name": "Netfilter", "before": old, "after": v})
			}
		case "exit_node":
			v, ok := value.(string)
			if !ok {
				return nil, nil, E("Неверный Exit node")
			}
			var node M
			if v != "" {
				for _, n := range peersOf(s) {
					ips := strList(n["TailscaleIPs"])
					if (gs(n, "ID") == v || contains(ips, v)) && gb(n, "ExitNodeOption") {
						node = n
						break
					}
				}
				if node == nil {
					return nil, nil, E("Узел не объявлен как доступный Exit node")
				}
				if !gb(node, "Online") {
					return nil, nil, E("Выходной узел сейчас не в сети")
				}
			}
			wantedID := ""
			if node != nil {
				wantedID = gs(node, "ID")
			}
			if wantedID != gs(p, "ExitNodeID") {
				address := ""
				if node != nil {
					ips := strList(node["TailscaleIPs"])
					for _, ip := range ips {
						if !strings.Contains(ip, ":") {
							address = ip
							break
						}
					}
					if address == "" && len(ips) > 0 {
						address = ips[0]
					}
				}
				args = append(args, "--exit-node="+address)
				after := "Не используется"
				if node != nil {
					after = gs(node, "HostName")
				}
				before := gs(p, "ExitNodeID")
				if before == "" {
					before = "Не используется"
				}
				changes = append(changes, M{"name": "Exit node", "before": before, "after": after})
				_, hasLAN := fields["allow_lan"]
				if node != nil && !hasLAN {
					args = append(args, "--exit-node-allow-lan-access=true")
				}
				if node == nil && gb(p, "ExitNodeAllowLANAccess") && !hasLAN {
					args = append(args, "--exit-node-allow-lan-access=false")
				}
			}
		case "advertise_exit":
			b, ok := value.(bool)
			if !ok {
				return nil, nil, E("Неверный переключатель Exit node")
			}
			if b != exitAdv {
				args = append(args, "--advertise-exit-node="+boolStr(b))
				changes = append(changes, M{"name": "Раздавать интернет через этот роутер", "before": exitAdv, "after": b})
			}
		case "routes":
			list, ok := value.([]any)
			if !ok || len(list) > 64 {
				return nil, nil, E("Ожидается список из не более 64 подсетей")
			}
			bad := E("Подсети должны быть в виде 192.168.10.0/24 или fd00::/64")
			set := map[string]bool{}
			for _, it := range list {
				str, ok := it.(string)
				if !ok {
					return nil, nil, bad
				}
				pf, err := netip.ParsePrefix(strings.TrimSpace(str))
				if err != nil || pf != pf.Masked() {
					return nil, nil, bad
				}
				if pf.Bits() == 0 {
					return nil, nil, E("Для маршрута по умолчанию используйте переключатель Exit node")
				}
				set[pf.String()] = true
			}
			nets := make([]string, 0, len(set))
			for n := range set {
				nets = append(nets, n)
			}
			sort.Strings(nets)
			var old, preserved []string
			for _, x := range strList(p["AdvertiseRoutes"]) {
				if isDefaultRoute(x) {
					preserved = append(preserved, x)
				} else {
					old = append(old, x)
				}
			}
			sort.Strings(old)
			if strings.Join(nets, ",") != strings.Join(old, ",") {
				all := append(append([]string{}, nets...), preserved...)
				args = append(args, "--advertise-routes="+strings.Join(all, ","))
				if nets == nil {
					nets = []string{}
				}
				if old == nil {
					old = []string{}
				}
				changes = append(changes, M{"name": "Объявляемые подсети", "before": old, "after": nets})
			}
		}
	}
	_, a := fields["advertise_exit"]
	_, r := fields["routes"]
	if a && r {
		return nil, nil, E("Сохраните подсети и режим Exit node отдельными действиями")
	}
	if changes == nil {
		changes = []M{}
	}
	return args, changes, nil
}
