package main

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"
)

var prefKeys = []string{
	"ControlURL", "RouteAll", "CorpDNS", "ExitNodeID", "ExitNodeIP",
	"ExitNodeAllowLANAccess", "ExitNodeExpression", "Hostname", "AdvertiseRoutes", "AdvertiseTags",
	"ShieldsUp", "RunSSH", "RunWebClient", "NoSNAT", "NoStatefulFiltering",
	"NetfilterMode", "NetfilterKind", "WantRunning", "AdvertiseServices", "AppConnector",
}

var peerKeys = []string{
	"ID", "HostName", "DNSName", "OS", "TailscaleIPs", "Online", "LastSeen",
	"Active", "RxBytes", "TxBytes", "CurAddr", "PeerRelay", "Relay", "ExitNode",
	"ExitNodeOption", "Expired", "PrimaryRoutes", "AllowedIPs", "Tags",
}

var selfKeys = []string{
	"PrimaryRoutes",
	"ID", "HostName", "DNSName", "OS", "TailscaleIPs", "RxBytes", "TxBytes", "ExitNodeOption", "Tags", "KeyExpiry", "Expired",
}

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
	if role := gm(p, "AppConnector"); role != nil {
		prefs["AppConnector"] = pick(role, []string{"Advertise"})
	} else {
		delete(prefs, "AppConnector")
	}
	_, awgCapable := p["AmneziaWG"]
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
		"cert_domains":    strList(s["CertDomains"]),
		"service_hosts":   gl(gm(own, "CapMap"), "service-host"),
		"awg_capable":     awgCapable,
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
	if status := gm(s, "ExitNodeStatus"); status != nil {
		r["exit_status"] = pick(status, []string{"ID", "Online"})
	}
	r["monitor_epoch"] = monitorEpoch(r)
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

func isDefaultRoute(x string) bool { return x == "0.0.0.0/0" || x == "::/0" }
