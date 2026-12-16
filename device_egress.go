package main

import (
	"cmp"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A client is assigned to an existing native policy. The router has one
// selected exit. Never change that selection, segment membership or firewall.
const (
	deviceChanged     = "Список клиентов или политики изменились. Обновите список."
	deviceInvalid     = "Проверьте устройство и выбранную политику."
	devicePending     = "В Keenetic есть несохранённые изменения. Проверьте их в веб-конфигураторе."
	deviceUnavailable = "Не удалось проверить политики устройств в Keenetic."
	deviceNotReady    = "Проверьте выбранный Exit Node, доступ к своей LAN и маршрут политики."
	deviceBlocked     = "Для устройства запрещён доступ в Tailscale."
	deviceUnknown     = "Результат не подтверждён. Проверьте политику устройства в Keenetic."
	deviceRestored    = "Изменение не сохранено. Прежняя политика восстановлена."
	deviceInherit     = "По политике сегмента"
	deviceWarning     = "Изменится политика одного устройства. Интернет на нём может прерваться. Если отключить Exit Node, прежняя политика сама не вернётся."
)

type devicePolicy struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Exit  bool   `json:"exit"`
	Ready bool   `json:"ready"`
}

type egressDevice struct {
	Name     string `json:"name"`
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Segment  string `json:"segment"`
	Online   bool   `json:"online"`
	PolicyID string `json:"policy_id"`
	Blocked  bool   `json:"blocked"`
}

type deviceView struct {
	Clients  []egressDevice `json:"clients"`
	Policies []devicePolicy `json:"policies"`
	Tun      string         `json:"tun"`
	Selected bool           `json:"exit_selected"`
	Unsaved  bool           `json:"unsaved"`
	Revision string         `json:"revision"`
}

type deviceRuntime struct {
	*keenRouter
	policiesRCI func() (M, error)
	snapshot    func(bool) (M, error)
}

func (s *Service) devicesExit() deviceRuntime {
	return deviceRuntime{routerAt(s, "/"), nativeExitPolicies, s.ts.snapshot}
}

// Only the one exact "host MAC policy ID" record may change. In particular
// "host MAC permit", schedules and unrelated assignments must stay intact.
func deviceBindings(config, omit string) (map[string]string, string, error) {
	ids := map[string]string{}
	var rest []string
	inside, found := false, false
	for line := range strings.SplitSeq(normNative(config), "\n") {
		if strings.TrimLeft(line, " \t") == line {
			inside = line == "ip hotspot"
			if inside && found {
				return nil, "", E(deviceUnavailable, 409)
			}
			found = found || inside
		} else if inside {
			words := strings.Fields(line)
			if len(words) >= 3 && words[0] == "host" && words[2] == "policy" {
				mac := strings.ToLower(words[1])
				if len(words) != 4 || !lanMAC.MatchString(mac) || !exitPolicyName.MatchString(words[3]) || ids[mac] != "" {
					return nil, "", E(deviceUnavailable, 409)
				}
				ids[mac] = words[3]
				if mac == omit {
					continue
				}
			}
		}
		rest = append(rest, line)
	}
	if !found {
		return nil, "", E(deviceUnavailable, 409)
	}
	return ids, nativeDigest(strings.Join(rest, "\n")), nil
}

// Table 52 alone is insufficient. Verify the default in this particular
// Keenetic policy table, including legacy installations maintained by S07.
func (d deviceRuntime) deviceDefault(table int, exit bool) bool {
	out, err := d.routeTable("ip", "-4", "route", "show", "table", strconv.Itoa(table), "default")
	if err != nil {
		return false
	}
	found := false
	for line := range strings.SplitSeq(out.Stdout, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "unicast" {
			f = f[1:]
		}
		dev := nativeWord(f, "dev")
		if len(f) == 0 || (f[0] != "default" && f[0] != "0.0.0.0/0") || dev == "" ||
			(dev == d.s.tun) != exit || slices.Contains(f, "linkdown") || slices.Contains(f, "nexthop") || slices.Contains(f, "dead") {
			return false
		}
		found = true
	}
	return found
}

func (d deviceRuntime) devicePolicies(cfg string, snap, meta M) []devicePolicy {
	bindings := nativePolicyBindings(normNative(cfg), d.name())
	rows := make([]devicePolicy, 0, len(bindings))
	canExit := exitReady(snap) && gb(exitPeer(snap, exitSelected(snap)), "Online") && gb(gm(snap, "prefs"), "ExitNodeAllowLANAccess")
	if canExit {
		owner, err := d.tunOwner(d.root)
		canExit = err == nil && owner == d.s.tun
	}
	names := map[string]int{}
	tables := map[int]int{}
	for _, v := range meta {
		p, _ := v.(M)
		if t, ok := nativeInteger(p["table4"], 1, 2147483647); ok {
			tables[t]++
		}
	}
	for _, id := range netSorted(bindings) {
		p := gm(meta, id)
		allowed := bindings[id]
		dedicated := len(allowed) == 1 && allowed[0] == d.name()
		table, ok := nativeInteger(p["table4"], 1, 2147483647)
		ok = ok && tables[table] == 1 && !slices.Contains([]int{52, 253, 254, 255}, table)
		// Mixed policies can also select WAN. Do not offer one as a dedicated
		// exit or silently switch a client back into such a policy.
		if dedicated {
			ok = ok && canExit
		} else {
			ok = ok && len(allowed) > 0
			for _, iface := range allowed {
				if strings.HasPrefix(iface, "OpkgTun") || len(strings.Fields(iface)) != 1 {
					ok = false
				}
			}
		}
		name := cmp.Or(routerClientLabel(gs(p, "description")), id)
		names[name]++
		rows = append(rows, devicePolicy{id, name, dedicated, ok && d.deviceDefault(table, dedicated)})
	}
	for i, p := range rows {
		if names[p.Name] > 1 {
			rows[i].Name += " (" + p.ID + ")"
		}
	}
	return rows
}

func (d deviceRuntime) configPair() (string, string, error) {
	live, err := d.cli("show running-config")
	if err != nil {
		return "", "", E(deviceUnavailable, 503)
	}
	disk, err := d.cli("more startup-config")
	if err != nil {
		return "", "", E(deviceUnavailable, 503)
	}
	return normNative(live), normNative(disk), nil
}

func (d deviceRuntime) inspect() (deviceView, string, error) {
	var view deviceView
	if !nativeTunRE.MatchString(d.s.tun) {
		return view, "", E(deviceUnavailable, 409)
	}
	cfg, disk, err := d.configPair()
	if err != nil {
		return view, "", err
	}
	assigned, _, err := deviceBindings(cfg, "")
	if err != nil {
		return view, "", err
	}
	meta, err := d.policiesRCI()
	if err != nil || meta == nil {
		return view, "", E(deviceUnavailable, 503)
	}
	text, err := d.cli("show ip hotspot")
	if err != nil {
		return view, "", E(routerClientsUnavailable, 503)
	}
	hosts, err := parseRouterClients(text)
	if err != nil {
		return view, "", err
	}
	// A broken or disconnected daemon must not block restoring the segment.
	snap, err := d.snapshot(true)
	if err != nil {
		snap = nil
	}
	view = deviceView{Tun: d.name(), Selected: exitSelected(snap) != "", Unsaved: cfg != disk,
		Clients: []egressDevice{}, Policies: d.devicePolicies(cfg, snap, meta)}
	blocked := map[string]bool{}
	lan, err := netState(filepath.Join(d.s.state, "lan-access.json"))
	if err != nil || (lan != nil && !slices.Contains([]string{"off", "selected", "all"}, gs(lan, "mode"))) ||
		(lan["device_modes"] != nil && gm(lan, "device_modes") == nil) {
		return view, "", E(deviceUnavailable, 409)
	}
	pending, err := netState(filepath.Join(d.s.state, "lan-access-pending.json"))
	if err != nil || pending != nil {
		return view, "", E(deviceUnavailable, 409)
	}
	for row, mode := range gm(lan, "device_modes") {
		fields := strings.Fields(row)
		if mode == "deny" && len(fields) == 2 {
			blocked[strings.ToLower(fields[1])] = true
		}
	}
	seen := map[string]bool{}
	for _, host := range hosts {
		if !host.Registered {
			continue
		}
		if seen[host.MAC] {
			return view, "", E(deviceUnavailable, 409)
		}
		seen[host.MAC] = true
		// Read the explicit binding from the configuration. The inventory may
		// report an inherited policy for a device without a personal override.
		view.Clients = append(view.Clients, egressDevice{host.Name, host.MAC, host.IP, host.Segment, host.Online, assigned[host.MAC], blocked[host.MAC]})
	}
	slices.SortFunc(view.Clients, func(a, b egressDevice) int { return strings.Compare(a.MAC, b.MAC) })
	// Link the selection to the current network and configuration. Liveness
	// of an unrelated device may change while the dialog is open.
	ids := make([]egressDevice, len(view.Clients))
	copy(ids, view.Clients)
	for i := range ids {
		ids[i].Online = false
	}
	view.Revision = policyRevision(M{"devices": ids, "policies": view.Policies, "tun": view.Tun,
		"realm": lanPeerRealm(snap), "exit": exitSelected(snap), "lan": policyRevision(lan)})
	return view, cfg, nil
}

func (v deviceView) summary() M {
	exits := map[string]bool{}
	for _, p := range v.Policies {
		if p.Exit {
			exits[p.ID] = true
		}
	}
	n := 0
	for _, c := range v.Clients {
		if exits[c.PolicyID] {
			n++
		}
	}
	return M{"clients": len(v.Clients), "policies": len(v.Policies), "exit_policies": len(exits), "assigned": n, "unsaved": v.Unsaved, "exit_selected": v.Selected}
}

type deviceSwitch struct {
	mac, from, to, original, outside string
}

func (d deviceRuntime) prepare(params, preview M) (deviceSwitch, error) {
	var change deviceSwitch
	mac := gs(params, "mac")
	id, ok := params["policy_id"].(string)
	rev := gs(params, "revision")
	if len(params) != 3 || validWakeMAC(mac) == nil || !ok || id != "" && !exitPolicyName.MatchString(id) || len(rev) != 64 {
		return change, E(deviceInvalid)
	}
	view, cfg, err := d.inspect()
	if err != nil {
		return change, err
	}
	if view.Unsaved {
		return change, E(devicePending, 409)
	}
	if rev != view.Revision {
		return change, E(deviceChanged, 409)
	}
	i := slices.IndexFunc(view.Clients, func(c egressDevice) bool { return c.MAC == mac })
	if i < 0 {
		return change, E(deviceChanged, 409)
	}
	host := view.Clients[i]
	policies := map[string]devicePolicy{"": {Name: deviceInherit, Ready: true}}
	for _, p := range view.Policies {
		policies[p.ID] = p
	}
	before, exists := policies[host.PolicyID]
	after, valid := policies[id]
	if !exists || !valid || id == host.PolicyID || !before.Exit && !after.Exit {
		return change, E(deviceInvalid, 409)
	}
	if after.Exit && host.Blocked {
		return change, E(deviceBlocked, 409)
	}
	if !after.Ready {
		return change, E(deviceNotReady, 409)
	}
	_, outside, err := deviceBindings(cfg, mac)
	if err != nil {
		return change, err
	}
	change = deviceSwitch{mac, host.PolicyID, id, nativeDigest(cfg), outside}
	if preview != nil {
		preview["message"] = deviceWarning
		preview["changes"] = []M{{"name": mac, "before": before.Name, "after": after.Name}}
	}
	return change, nil
}

func (c deviceSwitch) matches(text, id string) bool {
	ids, digest, err := deviceBindings(text, c.mac)
	return err == nil && ids[c.mac] == id && c.outside == digest
}

func (d deviceRuntime) assign(mac, id string) error {
	if validWakeMAC(mac) == nil || id != "" && !exitPolicyName.MatchString(id) {
		return E(deviceInvalid)
	}
	arg := "no policy"
	if id != "" {
		arg = "policy " + id
	}
	_, err := d.cli("ip hotspot host " + mac + " " + arg)
	if err != nil {
		return E(deviceUnknown, 502)
	}
	return nil
}

// Reverse only a pending change we still own. No second save on an
// uncertain result and no import of a full router configuration.
func (d deviceRuntime) revert(c deviceSwitch) error {
	live, disk, err := d.configPair()
	if err != nil || nativeDigest(disk) != c.original {
		return E(deviceUnknown, 502)
	}
	if c.matches(live, c.from) {
		return E(deviceRestored, 409)
	}
	if !c.matches(live, c.to) || d.assign(c.mac, c.from) != nil {
		return E(deviceUnknown, 502)
	}
	live, disk, err = d.configPair()
	if err == nil && c.matches(live, c.from) && nativeDigest(disk) == c.original {
		return E(deviceRestored, 409)
	}
	return E(deviceUnknown, 502)
}

func (d deviceRuntime) apply(record M) (M, error) {
	c, err := d.prepare(gm(record, "params"), nil)
	if err != nil {
		return nil, err
	}
	if c.original != gs(record, "device_config") {
		return nil, E(deviceChanged, 409)
	}
	live, disk, err := d.configPair()
	if err != nil || live != disk || nativeDigest(live) != c.original {
		return nil, E(deviceChanged, 409)
	}
	if d.assign(c.mac, c.to) != nil {
		return nil, d.revert(c)
	}
	live, disk, err = d.configPair()
	if err != nil || nativeDigest(disk) != c.original || !c.matches(live, c.to) {
		return nil, d.revert(c)
	}
	// A successful CLI reply is not proof of persistence. Conversely, a
	// missing reply may still have committed the exact requested binding.
	_, saveErr := d.cli("system configuration save")
	for _, ms := range []time.Duration{0, 250, 500, 1000, 2000, 3000} {
		time.Sleep(ms * time.Millisecond)
		live, disk, err = d.configPair()
		if err != nil || !c.matches(live, c.to) {
			return nil, E(deviceUnknown, 502)
		}
		if live == disk {
			return M{"saved": true, "reconciled": saveErr != nil}, nil
		}
		if nativeDigest(disk) != c.original {
			return nil, E(deviceUnknown, 502)
		}
	}
	// On an uncertain save don't undo a change that may still reach disk.
	return nil, E(deviceUnknown, 502)
}
