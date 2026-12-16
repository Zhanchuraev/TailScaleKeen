package main

import (
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	appConnectorUnavailable = "Не удалось проверить роль App Connector. Проверьте состояние Tailscale."
	appConnectorInvalid     = "Неверные параметры App Connector."
	appConnectorChanged     = "Профиль или настройки App Connector изменились. Обновите список."
	appConnectorBlocked     = "Невозможно изменить роль App Connector. Проверьте требования и обновите список."
	appConnectorUnverified  = "Не удалось подтвердить изменение роли App Connector. Обновите список перед повтором."
	appConnectorEnable      = "Включить роль App Connector? Другие клиенты смогут направлять трафик выбранных сайтов через этот роутер. Проверьте публичный IP, теги и правила сети."
	appConnectorDisable     = "Отключить роль App Connector? Клиенты могут потерять доступ к сайтам. После отключения проверьте маршруты на контроллере."
)

var appConnectorFlag = regexp.MustCompile(`(?m)^[ \t]*--advertise-connector([,= \t\r]|$)`)
var appConnectorTag = regexp.MustCompile(`^tag:[A-Za-z][A-Za-z0-9-]*$`)

type appConnectorDomain struct {
	Name   string `json:"name"`
	Routes int    `json:"routes"`
}

type appConnectorView struct {
	Revision    string               `json:"revision"`
	Enabled     bool                 `json:"enabled"`
	Available   bool                 `json:"available"`
	Cloud       bool                 `json:"cloud"`
	Tagged      bool                 `json:"tagged"`
	Online      bool                 `json:"online"`
	Forwarding  bool                 `json:"forwarding"`
	CanEnable   bool                 `json:"can_enable"`
	CanDisable  bool                 `json:"can_disable"`
	RoutesKnown bool                 `json:"routes_known"`
	Domains     []appConnectorDomain `json:"domains"`
	Truncated   bool                 `json:"truncated"`
	realm       string
}

// Keep domain names and addresses out of CLI summaries, job output and logs.
func (v appConnectorView) summary() M {
	return M{"available": v.Available, "enabled": v.Enabled, "cloud": v.Cloud,
		"tagged": v.Tagged, "online": v.Online, "forwarding": v.Forwarding,
		"can_enable": v.CanEnable, "can_disable": v.CanDisable, "routes_known": v.RoutesKnown,
		"domains": len(v.Domains), "truncated": v.Truncated}
}

type appConnectorRuntime struct {
	snapshot   func(bool) (M, error)
	run        func(time.Duration, bool, ...string) (*RunResult, error)
	forwarding func() bool
}

func (s *Service) appConnector() appConnectorRuntime {
	return appConnectorRuntime{s.ts.snapshot, s.ts.run, func() bool {
		b, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
		return err == nil && strings.TrimSpace(string(b)) == "1"
	}}
}

func appConnectorRole(snap M) (bool, bool) {
	on, known := gm(gm(snap, "prefs"), "AppConnector")["Advertise"].(bool)
	return on, known
}

func (a appConnectorRuntime) state() (appConnectorView, error) {
	help, err := a.run(4*time.Second, false, "set", "--help")
	supported := err == nil && help != nil && appConnectorFlag.MatchString(help.Stdout+"\n"+help.Stderr)
	snap, err := a.snapshot(true)
	if err != nil {
		return appConnectorView{}, E(appConnectorUnavailable, 503)
	}
	self, prefs := gm(snap, "self"), gm(snap, "prefs")
	enabled, known := appConnectorRole(snap)
	// Match the official login server aliases only. A compatible CLI, MagicDNS
	// or subnet approval on a custom controller proves nothing about app policy.
	control := strings.TrimSuffix(strings.ToLower(gs(prefs, "ControlURL")), "/")
	v := appConnectorView{
		Enabled: enabled, Available: supported && known,
		Cloud:      control == "https://controlplane.tailscale.com" || control == "https://login.tailscale.com",
		Tagged:     slices.ContainsFunc(strList(self["Tags"]), appConnectorTag.MatchString),
		Online:     gs(snap, "backend_state") == "Running" && gb(snap, "online") && !gb(self, "Expired"),
		Forwarding: a.forwarding(), Domains: []appConnectorDomain{}, realm: lanPeerRealm(snap),
	}
	identified := v.Available && idOf(self) != ""
	v.CanEnable = identified && !v.Enabled && v.Cloud && v.Tagged && v.Online && v.Forwarding
	// Permit removing an existing role even on an offline or custom network.
	v.CanDisable = identified && v.Enabled
	v.Revision = policyRevision(M{"realm": v.realm, "prefs": prefs, "tags": self["Tags"],
		"version": snap["version"], "state": v.summary()})
	return v, nil
}

// appc-routes --map emits RouteInfo.Domains, not the list of approved routes.
// The -n flag includes unrelated manually configured subnets and exit routes.
func (v *appConnectorView) learned(raw string) {
	var domains map[string][]netip.Addr
	if len(raw) > 1<<20 || json.Unmarshal([]byte(raw), &domains) != nil {
		return
	}
	for _, addresses := range domains {
		for _, addr := range addresses {
			if !addr.IsValid() || addr.Zone() != "" {
				return
			}
		}
	}
	v.RoutesKnown = true
	for _, k := range slices.Sorted(maps.Keys(domains)) {
		name := clientDomain(k)
		_, ipErr := netip.ParseAddr(name)
		if !strings.Contains(name, ".") || ipErr == nil || secretRE.MatchString(name) {
			v.Truncated = true
			continue
		}
		if len(v.Domains) == 100 {
			v.Truncated = true
			break
		}
		v.Domains = append(v.Domains, appConnectorDomain{name, len(domains[k])})
	}
}

func (a appConnectorRuntime) inspect() (appConnectorView, error) {
	v, err := a.state()
	if err != nil || !v.CanDisable {
		return v, err
	}
	r, err := a.run(5*time.Second, false, "appc-routes", "--map")
	if err != nil || r == nil || r.Code != 0 {
		return v, nil
	}
	// Never attach learned names from another profile to a stale view.
	after, err := a.snapshot(true)
	on, _ := appConnectorRole(after)
	if err != nil || !on || lanPeerRealm(after) != v.realm {
		return appConnectorView{}, E(appConnectorChanged, 409)
	}
	v.learned(r.Stdout)
	return v, nil
}

func (a appConnectorRuntime) change(params M) (appConnectorView, error) {
	want, ok := params["enabled"].(bool)
	if len(params) != 2 || !ok || len(gs(params, "revision")) != 64 {
		return appConnectorView{}, E(appConnectorInvalid)
	}
	v, err := a.state()
	if err != nil {
		return v, err
	}
	if gs(params, "revision") != v.Revision {
		return v, E(appConnectorChanged, 409)
	}
	if (want && !v.CanEnable) || (!want && !v.CanDisable) {
		return v, E(appConnectorBlocked, 409)
	}
	return v, nil
}

func appConnectorArg(on bool) string { return "--advertise-connector=" + boolStr(on) }

func (a appConnectorRuntime) prepare(params, preview M) error {
	v, err := a.change(params)
	if err != nil {
		return err
	}
	want := gb(params, "enabled")
	preview["message"] = appConnectorDisable
	if want {
		preview["message"] = appConnectorEnable
	}
	preview["changes"] = []M{{"name": "App Connector", "before": v.Enabled, "after": want}}
	preview["commands"] = [][]string{{"tailscale", "set", appConnectorArg(want)}}
	return nil
}

func (a appConnectorRuntime) apply(record M) (M, error) {
	p := gm(record, "params")
	v, err := a.change(p)
	if err != nil {
		return nil, err
	}
	want := gb(p, "enabled")
	// A lost CLI reply does not imply failure. Read once before reporting,
	// without retrying the write or changing any labels, routes or DNS.
	_, _ = a.run(15*time.Second, false, "set", appConnectorArg(want))
	after, err := a.snapshot(true)
	enabled, known := appConnectorRole(after)
	if err != nil || !known || enabled != want || lanPeerRealm(after) != v.realm {
		return nil, E(appConnectorUnverified, 502)
	}
	return M{"ok": true, "enabled": enabled}, nil
}
