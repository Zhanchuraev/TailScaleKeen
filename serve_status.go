package main

import (
	"encoding/json"
	"net"
	"sort"
	"strings"
	"time"
)

// Serve and Services have independent port namespaces. A port protected by a
// foreground listener or Funnel stays protected even if no editable row exists.
type servePortID struct {
	service string
	port    int
}
type serveState struct {
	revision, dns, suffix          string
	enabled, services, tagged, tls bool
	rules                          []serveRule
	vips                           map[string]M
	locked                         map[servePortID]string
	warnings                       []string
}

func (st *serveState) host(svc string) string {
	if svc == "" {
		return st.dns
	}
	if st.suffix == "" {
		return ""
	}
	return strings.TrimPrefix(svc, "svc:") + "." + st.suffix
}

func (st *serveState) warn(message string) {
	if !contains(st.warnings, message) {
		st.warnings = append(st.warnings, message)
	}
}

func serveName(value string) string {
	s := strings.TrimSuffix(value, ".")
	if !serveDNSRE.MatchString(s) || strings.Contains(s, "..") || secretRE.MatchString(s) {
		return ""
	}
	return s
}

func (st *serveState) scanScope(c M, service string, foreground bool) {
	// Refuse to treat an unrecognized schema as an empty configuration.
	for _, field := range []string{"TCP", "Web", "AllowFunnel", "Services", "Foreground"} {
		if c[field] != nil && gm(c, field) == nil {
			st.enabled = false
			st.warn(serveReadOnly)
			return
		}
	}
	tcp := gm(c, "TCP")
	webs := map[int]M{}
	expected := st.host(service)
	for addr, allow := range gm(c, "AllowFunnel") {
		if allow != true {
			continue
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil || servePort(port) == 0 {
			st.enabled = false
			st.warn(serveReadOnly)
			continue
		}
		st.locked[servePortID{service, servePort(port)}] = servePublic
		st.warn(servePublic)
	}
	for addr, raw := range gm(c, "Web") {
		host, p, err := net.SplitHostPort(addr)
		if err != nil || servePort(p) == 0 {
			st.enabled = false
			st.warn(serveReadOnly)
			continue
		}
		id := servePortID{service, servePort(p)}
		server, _ := raw.(M)
		handlers := gm(server, "Handlers")
		if len(handlers) == 0 || len(server) != 1 || host != expected || webs[id.port] != nil || gm(tcp, p) == nil {
			if st.locked[id] == "" {
				st.locked[id] = serveReadOnly
			}
			st.warn(serveReadOnly)
		}
		webs[id.port] = handlers
	}
	for _, rawPort := range sortedKeys(tcp) {
		port := servePort(rawPort)
		if port == 0 {
			st.enabled = false
			st.warn(serveReadOnly)
			continue
		}
		id := servePortID{service, port}
		if foreground && st.locked[id] == "" {
			st.locked[id] = serveForeground
		}
		t := gm(tcp, rawPort)
		rule := serveRule{Service: service, Port: port}
		if gb(t, "HTTP") || gb(t, "HTTPS") {
			rule.Protocol = "http"
			if gb(t, "HTTPS") {
				rule.Protocol = "https"
			}
			if len(t) != 1 || len(webs[port]) == 0 {
				if st.locked[id] == "" {
					st.locked[id] = serveReadOnly
				}
				if len(webs[port]) == 0 {
					st.rules = append(st.rules, rule)
				}
			}
			for _, mount := range sortedKeys(webs[port]) {
				r := rule
				handler := gm(webs[port], mount)
				if validServePath(mount) {
					r.Path = mount
				} else {
					if st.locked[id] == "" {
						st.locked[id] = serveReadOnly
					}
				}
				r.Target = serveTarget(gs(handler, "Proxy"), true)
				if r.Target == "" || len(handler) != 1 {
					r.Reason = serveReadOnly
				}
				r.Address = r.endpoint(expected)
				st.rules = append(st.rules, r)
			}
		} else {
			rule.Protocol = "tcp"
			fields := 1
			if tls := gs(t, "TerminateTLS"); tls != "" {
				fields++
				rule.Protocol = "tls-terminated-tcp"
				if tls != expected {
					rule.Reason = serveReadOnly
				}
			}
			rule.Target = serveTarget(gs(t, "TCPForward"), false)
			if rule.Target == "" || len(t) != fields || len(webs[port]) != 0 {
				rule.Reason = serveReadOnly
			}
			rule.Address = rule.endpoint(expected)
			st.rules = append(st.rules, rule)
		}
	}
}

func parseServeState(config, snap M, help string) *serveState {
	self, prefs := gm(snap, "self"), gm(snap, "prefs")
	dns := serveName(gs(self, "DNSName"))
	suffix := serveName(gs(gm(snap, "tailnet"), "MagicDNSSuffix"))
	supported := strings.Contains(help, "--bg") && strings.Contains(help, "--set-path") && strings.Contains(help, "--http ") && strings.Contains(help, "--tcp")
	st := &serveState{
		dns: dns, suffix: suffix,
		rules: []serveRule{}, warnings: []string{},
		enabled:  supported && dns != "" && gs(snap, "backend_state") == "Running" && idOf(self) != "",
		services: strings.Contains(help, "--service") && strings.Contains(help, "advertise") && strings.Contains(help, "drain") && suffix != "",
		tagged:   len(strList(self["Tags"])) > 0,
		tls:      len(strList(snap["cert_domains"])) > 0,
		locked:   map[servePortID]string{}, vips: map[string]M{},
	}
	if !st.enabled {
		st.warn(serveUnavailable)
	}
	if gb(prefs, "ShieldsUp") {
		st.warn("Входящие подключения заблокированы настройкой Shields Up.")
	}
	advertised := strList(prefs["AdvertiseServices"])
	st.revision = policyRevision(M{
		"config": config, "id": idOf(self), "dns": dns, "suffix": suffix,
		"tags": self["Tags"], "tls": st.tls, "services": advertised,
		"version": snap["version"], "control": prefs["ControlURL"],
	})
	serviceMap := gm(config, "Services")
	for _, name := range sortedKeys(serviceMap) {
		if !serveServiceRE.MatchString(name) {
			st.warn(serveReadOnly)
			continue
		}
		cfg := gm(serviceMap, name)
		approved := false
		for _, item := range gl(snap, "service_hosts") {
			vip, _ := item.(M)
			if len(strList(vip[name])) > 0 {
				approved = true
				break
			}
		}
		editable := st.services && len(gm(cfg, "TCP")) > 0 && !gb(cfg, "Tun")
		st.vips[name] = M{"service": name, "advertised": contains(advertised, name), "approved": approved, "editable": editable}
		st.scanScope(cfg, name, false)
	}
	st.scanScope(config, "", false)
	fg := gm(config, "Foreground")
	for _, id := range sortedKeys(fg) {
		temp := gm(fg, id)
		st.scanScope(temp, "", true)
		if len(gm(temp, "Services")) > 0 {
			st.services = false
			st.warn(serveForeground)
		}
	}
	// Drain/advertise affect the whole service. Mark it read-only when any
	// endpoint cannot be represented, irrespective of JSON iteration order.
	for _, rule := range st.rules {
		if rule.Service != "" && (rule.Reason != "" || st.locked[servePortID{rule.Service, rule.Port}] != "") {
			st.vips[rule.Service]["editable"] = false
		}
	}
	if !st.enabled || !st.services {
		for _, v := range st.vips {
			v["editable"] = false
		}
	}
	for i := range st.rules {
		rule := &st.rules[i]
		lock := st.locked[servePortID{rule.Service, rule.Port}]
		if lock != "" {
			rule.Reason = lock
		}
		rule.Public = lock == servePublic
		if rule.Reason == "" && (!st.enabled || (rule.Service != "" && (!st.services || !gb(st.vips[rule.Service], "editable")))) {
			rule.Reason = serveReadOnly
		}
		rule.Editable = rule.Reason == ""
	}
	sort.SliceStable(st.rules, func(i, j int) bool {
		a, b := st.rules[i], st.rules[j]
		if a.Service != b.Service {
			return a.Service < b.Service
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		return a.Path < b.Path
	})
	return st
}

func (st *serveState) view() M {
	services := []M{}
	for _, v := range st.vips {
		services = append(services, v)
	}
	sort.Slice(services, func(i, j int) bool { return gs(services[i], "service") < gs(services[j], "service") })
	return M{"revision": st.revision, "dns_name": st.dns, "magic_dns_suffix": st.suffix,
		"supported": st.enabled, "services_supported": st.services, "tagged": st.tagged, "https_supported": st.tls,
		"rules": st.rules, "services": services, "warnings": st.warnings}
}

// Read what the installed CLI supports instead of guessing from a version string
// (Entware, custom and minimal builds may have different command sets).
func (s *Service) serveState(snap M) (*serveState, error) {
	help, err := s.ts.run(5*time.Second, false, "serve", "--help")
	if err != nil {
		return nil, err
	}
	usage := help.Stdout + help.Stderr
	if !strings.Contains(usage, "--bg") {
		return parseServeState(nil, snap, ""), nil
	}
	r, err := s.ts.run(8*time.Second, false, "serve", "status", "--json")
	if err != nil {
		return nil, err
	}
	var raw M
	// A daemon with no Serve configuration returns JSON null.
	if r.Code != 0 || len(r.Stdout) > 1<<20 || json.Unmarshal([]byte(r.Stdout), &raw) != nil {
		return nil, E("Не удалось прочитать конфигурацию Serve. Проверьте состояние Tailscale.", 502)
	}
	return parseServeState(raw, snap, usage), nil
}

func (s *Service) serveInfo() (M, error) {
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	st, err := s.serveState(snap)
	if err != nil {
		return nil, err
	}
	return st.view(), nil
}
