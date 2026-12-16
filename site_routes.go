package main

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Each group belongs to exactly one site. A name match alone never grants
// permission to change a group or to discard another policy's reference.
const (
	siteInvalid     = "Укажите доменное имя без маски, адреса IP, порта и пути."
	siteChanged     = "Маршруты сайтов или профиль изменились. Обновите список."
	siteUnavailable = "Не удалось проверить маршруты DNS в Keenetic."
	siteNotReady    = "Проверьте поддержку маршрутов DNS, выбранный Exit Node и доступ к своей LAN."
	siteConflict    = "Домен пересекается с существующей группой или маршрут изменён вручную."
	siteLimit       = "Достигнут предел в 32 маршрута сайтов."
	siteUnknown     = "Результат не подтверждён. Проверьте маршруты DNS в Keenetic перед повтором."
	siteRestored    = "Изменение не сохранено. Исходные маршруты сайтов восстановлены."
	siteAdd         = "Правило охватит домен и все поддомены в политике по умолчанию. Сайты с общим IP тоже могут сменить выход. При сбое доступ может пропасть."
	siteRemove      = "Сайт и его поддомены вернутся к обычной маршрутизации. Дождитесь обновления кэша DNS."
	siteMarker      = "description TailscaleKeen"
	siteHeader      = "object-group fqdn "
	sitePaused      = "Выкл."
	siteMax         = 32
)

type siteRule struct {
	Domain   string `json:"domain"`
	Editable bool   `json:"editable"`
	Paused   bool   `json:"paused"`
	IPv4     int    `json:"ipv4"`
	IPv6     int    `json:"ipv6"`
}
type siteView struct {
	Revision    string     `json:"revision"`
	Supported   bool       `json:"supported"`
	Ready       bool       `json:"ready"`
	Unsaved     bool       `json:"unsaved"`
	Selected    bool       `json:"exit_selected"`
	StatsKnown  bool       `json:"stats_known"`
	OtherGroups int        `json:"other_groups"`
	Tun         string     `json:"tun"`
	Rules       []siteRule `json:"rules"`
}

func (v siteView) summary() M {
	active := 0
	for _, r := range v.Rules {
		if r.Editable && !r.Paused {
			active++
		}
	}
	return M{"supported": v.Supported, "ready": v.Ready, "unsaved": v.Unsaved, "exit_selected": v.Selected, "rules": len(v.Rules), "active": active, "other_groups": v.OtherGroups}
}

type siteRuntime struct{ deviceRuntime }

func (s *Service) sites() siteRuntime { return siteRuntime{s.devicesExit()} }

var siteVersion = regexp.MustCompile(`(?m)^[ \t]*title:[ \t]*5\.[1-9][0-9]*(?:\.|[ \t\r]|$)`)
var siteConnected = regexp.MustCompile(`(?m)^[ \t]*connected:[ \t]+yes[ \t\r]*$`)

func siteID(domain string) string { return "TSK" + nativeDigest(domain)[:12] }
func siteDomain(s string) string {
	s = strings.TrimSpace(s)
	if strings.IndexFunc(s, func(r rune) bool { return r > 127 }) >= 0 {
		return ""
	}
	name := clientDomain(s)
	i := strings.LastIndexByte(name, '.')
	if i < 1 || strings.Trim(name[i+1:], "0123456789-") == "" {
		return ""
	}
	switch name[i+1:] {
	case "local", "localhost", "lan", "internal", "invalid", "arpa", "onion", "ts", "home":
		return ""
	}
	return name
}
func siteOverlap(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

// A phase describes only the exact states our own writes can produce.
// 0 absent, 1 empty, 2 marked, 3 paused, 4 active. -1 means foreign.
func siteShape(cfg, domain, tun string) (int, string) {
	id := siteID(domain)
	var rest strings.Builder
	phase := 0
	var group, route, inside, dns bool
	for line := range strings.SplitSeq(cfg, "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			inside = line == siteHeader+id
			dns = line == "dns-proxy"
			if inside {
				if group {
					return -1, ""
				}
				group = true
				phase = 1
				continue
			}
		} else if inside {
			switch {
			case phase == 1 && line == "    "+siteMarker:
				phase = 2
			case phase == 2 && line == "    include "+domain:
				phase = 3
			default:
				return -1, ""
			}
			continue
		} else if dns && line == "    route object-group "+id+" "+tun+" auto reject" {
			if route {
				return -1, ""
			}
			route = true
			continue
		}
		if strings.Contains(strings.ToLower(line), strings.ToLower(id)) {
			return -1, ""
		}
		rest.WriteString(line)
		rest.WriteByte('\n')
	}
	if route {
		if phase != 3 {
			return -1, ""
		}
		phase = 4
	}
	return phase, nativeDigest(rest.String())
}

type siteGroup struct {
	id      string
	marked  bool
	domains []string
}

func siteGroups(cfg string) []siteGroup {
	var groups []siteGroup
	var curr *siteGroup
	for line := range strings.SplitSeq(cfg, "\n") {
		if strings.TrimLeft(line, " \t") == line {
			curr = nil
			if strings.HasPrefix(line, siteHeader) {
				groups = append(groups, siteGroup{id: strings.TrimPrefix(line, siteHeader)})
				curr = &groups[len(groups)-1]
			}
		} else if curr != nil {
			row := strings.TrimSpace(line)
			if row == siteMarker {
				curr.marked = true
			}
			fields := strings.Fields(row)
			if len(fields) >= 2 && (fields[0] == "include" || fields[0] == "exclude") {
				raw := strings.TrimLeft(strings.Trim(fields[1], "\""), "*.")
				curr.domains = append(curr.domains, clientDomain(raw))
			}
		}
	}
	return groups
}
func (g siteGroup) overlaps(name string) bool {
	for _, other := range g.domains {
		if other == "" || siteOverlap(name, other) {
			return true
		}
	}
	return false
}

func (v *siteView) stats(raw string) bool {
	counts := map[string]map[string]int{}
	var group map[string]int
	for line := range strings.SplitSeq(raw, "\n") {
		k, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if k == "group-name" {
			if counts[val] != nil {
				return false
			}
			group = map[string]int{}
			counts[val] = group
		} else if group != nil && (k == "ipv4-addresses-count" || k == "ipv6-addresses-count") {
			n, err := strconv.Atoi(val)
			if _, seen := group[k]; err != nil || n < 0 || seen {
				return false
			}
			group[k] = n
		}
	}
	for i, r := range v.Rules {
		m := counts[siteID(r.Domain)]
		if len(m) != 2 {
			return false
		}
		v.Rules[i].IPv4 = m["ipv4-addresses-count"]
		v.Rules[i].IPv6 = m["ipv6-addresses-count"]
	}
	return true
}

func (d siteRuntime) inspect() (siteView, string, error) {
	v := siteView{Rules: []siteRule{}}
	cfg, disk, err := d.configPair()
	if err != nil {
		return v, "", E(siteUnavailable, 503)
	}
	v.Unsaved = cfg != disk
	version, e := d.cli("show version")
	if nativeTunRE.MatchString(d.s.tun) {
		v.Tun = d.name()
		v.Supported = e == nil && siteVersion.MatchString(version) && strings.Count("\n"+cfg+"\n", "\ndns-proxy\n") == 1
	}
	snap, err := d.snapshot(true)
	if err != nil {
		snap = nil
	}
	v.Selected = exitSelected(snap) != ""
	if v.Supported && v.Selected && exitReady(snap) && gb(exitPeer(snap, exitSelected(snap)), "Online") && gb(gm(snap, "prefs"), "ExitNodeAllowLANAccess") && nativeGlobals.MatchString(nativeBlocks(cfg)[v.Tun]) {
		owner, oerr := d.tunOwner(d.root)
		info, ierr := d.cli("show interface " + v.Tun)
		v.Ready = oerr == nil && owner == d.s.tun && ierr == nil && siteConnected.MatchString(info) && d.deviceDefault(52, true)
	}
	for _, g := range siteGroups(cfg) {
		found := false
		if g.marked && len(v.Rules) < siteMax {
			for _, name := range g.domains {
				if siteDomain(name) != "" && g.id == siteID(name) {
					phase, _ := siteShape(cfg, name, v.Tun)
					v.Rules = append(v.Rules, siteRule{Domain: name, Editable: phase == 3 || phase == 4, Paused: phase == 3})
					found = true
					break
				}
			}
		}
		if !found {
			v.OtherGroups++
		}
	}
	if len(v.Rules) > 0 {
		if raw, e := d.cli("show object-group fqdn stats"); e == nil {
			v.StatsKnown = v.stats(raw)
		}
	}
	v.Revision = policyRevision(M{"live": nativeDigest(cfg), "disk": nativeDigest(disk), "tun": v.Tun, "supported": v.Supported, "ready": v.Ready, "realm": lanPeerRealm(snap), "exit": exitSelected(snap)})
	return v, cfg, nil
}

type siteChange struct {
	domain, tun, outside, original string
	from, to                       int
}

func (d siteRuntime) prepare(params, preview M) (siteChange, error) {
	var c siteChange
	name := siteDomain(gs(params, "domain"))
	op := gs(params, "operation")
	if name == "" || len(params) != 3 || len(gs(params, "revision")) != 64 || (op != "add" && op != "pause" && op != "resume" && op != "remove") {
		return c, E(siteInvalid)
	}
	v, cfg, err := d.inspect()
	if err != nil {
		return c, err
	}
	if v.Unsaved {
		return c, E(devicePending, 409)
	}
	if v.Revision != gs(params, "revision") {
		return c, E(siteChanged, 409)
	}
	activate := op == "add" || op == "resume"
	if !v.Supported || activate && !v.Ready {
		return c, E(siteNotReady, 409)
	}
	phase, rest := siteShape(cfg, name, v.Tun)
	if op == "add" && len(v.Rules) >= siteMax {
		return c, E(siteLimit, 409)
	}
	target := 0
	switch op {
	case "add":
		if phase != 0 {
			return c, E(siteConflict, 409)
		}
		target = 4
	case "resume":
		if phase != 3 {
			return c, E(siteConflict, 409)
		}
		target = 4
	case "pause":
		if phase != 4 {
			return c, E(siteConflict, 409)
		}
		target = 3
	case "remove":
		if phase != 3 && phase != 4 {
			return c, E(siteConflict, 409)
		}
	}
	if activate {
		for _, g := range siteGroups(cfg) {
			if g.id != siteID(name) && g.overlaps(name) {
				return c, E(siteConflict, 409)
			}
		}
	}
	c = siteChange{name, v.Tun, rest, nativeDigest(cfg), phase, target}
	if preview != nil {
		labels := map[int]string{0: "—", 3: sitePaused, 4: v.Tun}
		preview["changes"] = []M{{"name": name, "before": labels[phase], "after": labels[target]}}
		preview["message"] = siteRemove
		if activate {
			preview["message"] = siteAdd
		}
	}
	return c, nil
}

type siteStep struct {
	phase int
	cmd   string
}

func (c siteChange) steps(from, to int) []siteStep {
	id := siteID(c.domain)
	group := siteHeader + id
	route := "dns-proxy route object-group " + id + " " + c.tun
	var steps []siteStep
	if from > to {
		if from == 4 {
			steps = append(steps, siteStep{3, "no " + route})
		}
		if to == 0 {
			steps = append(steps, siteStep{0, "no " + group})
		}
	} else if from < to {
		all := []siteStep{{1, group}, {2, group + " " + siteMarker}, {3, group + " include " + c.domain}, {4, route + " auto reject"}}
		steps = all[from:to]
	}
	return steps
}

// Read back each intermediate state, including startup-config. Only compensate
// an exact prefix of our own operation, and never retry an uncertain save.
func (c siteChange) current(d siteRuntime) int {
	live, disk, err := d.configPair()
	if err != nil || nativeDigest(disk) != c.original {
		return -1
	}
	phase, rest := siteShape(live, c.domain, c.tun)
	if rest != c.outside {
		return -1
	}
	return phase
}
func (c siteChange) revert(d siteRuntime, phase int) error {
	if phase < 0 || c.current(d) != phase {
		return E(siteUnknown, 502)
	}
	for _, step := range c.steps(phase, c.from) {
		_, _ = d.cli(step.cmd)
		if c.current(d) != step.phase {
			return E(siteUnknown, 502)
		}
	}
	live, disk, err := d.configPair()
	if err == nil && live == disk && nativeDigest(disk) == c.original {
		return E(siteRestored, 409)
	}
	return E(siteUnknown, 502)
}
func (d siteRuntime) apply(record M) (M, error) {
	c, err := d.prepare(gm(record, "params"), nil)
	if err != nil {
		return nil, err
	}
	phase := c.current(d)
	if phase != c.from {
		return nil, E(siteChanged, 409)
	}
	for _, step := range c.steps(phase, c.to) {
		_, err = d.cli(step.cmd)
		now := c.current(d)
		if now != phase && now != step.phase {
			return nil, E(siteUnknown, 502)
		}
		if err != nil || now != step.phase {
			return nil, c.revert(d, now)
		}
		phase = now
	}
	_, saveErr := d.cli("system configuration save")
	for _, ms := range []time.Duration{0, 250, 500, 1000, 2000, 3000} {
		time.Sleep(ms * time.Millisecond)
		live, disk, err := d.configPair()
		if err != nil {
			return nil, E(siteUnknown, 502)
		}
		got, rest := siteShape(live, c.domain, c.tun)
		if got != c.to || rest != c.outside {
			return nil, E(siteUnknown, 502)
		}
		if live == disk {
			return M{"saved": true, "reconciled": saveErr != nil}, nil
		}
		if nativeDigest(disk) != c.original {
			return nil, E(siteUnknown, 502)
		}
	}
	return nil, E(siteUnknown, 502)
}
