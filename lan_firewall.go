package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

type lanTable struct{ name, base, head, guard string }

var lanTables = []lanTable{{"mangle", "PREROUTING", "TSKL_PRE", "TSKL_PRE_ACCESS"}, {"filter", "FORWARD", "TSKL_FWD", "TSKL_FWD_ACCESS"}, {"nat", "POSTROUTING", "TSKL_NAT", ""}}

// Keep the Exit Node default route out of subnet lookups. The following
// unreachable rule stops a missing subnet route from falling through to WAN
// or to the general Tailscale rule. Priority 68 can be used for return traffic.
const lanSubnetLookup = " lookup 52 suppress_prefixlength 0"

type lanSource struct {
	bridge, address, mac string
	routes               []string
}

func lanSources(c M) []lanSource {
	out := []lanSource{}
	nets := strList(c["subnets"])
	if gs(c, "mode") == "all" {
		for _, b := range lanBridges(c) {
			addresses := strList(c["lan_sources"])
			if c["bridges"] != nil {
				addresses = strList(gm(c, "lan_sources_by_bridge")[b])
			}
			for _, a := range addresses {
				out = append(out, lanSource{b, a, "", nets})
			}
		}
	} else {
		g := lanGrants(c)
		for _, row := range netSorted(g) {
			p := strings.Fields(row)
			if len(p) == 2 {
				routes := append(slices.Clone(strList(g[row])), lanPeerDestinations(c, row)...)
				out = append(out, lanSource{lanDevBridge(c, row), p[0], p[1], netUnique(routes)})
			}
		}
	}
	return out
}

// Verify new access against the live routes. Existing permissions can be
// retained or revoked while a subnet router is temporarily unavailable.
func lanNewRoutes(wanted, prior M) []string {
	previous := lanSources(prior)
	required := map[string]bool{}
	for _, source := range lanSources(wanted) {
		address, _ := netPrefix(source.address)
		covered := map[string]bool{}
		for _, old := range previous {
			if old.bridge != source.bridge || (old.mac != "" && old.mac != source.mac) {
				continue
			}
			oldAddress, err := netPrefix(old.address)
			if err == nil && oldAddress.Bits() <= address.Bits() && oldAddress.Contains(address.Addr()) {
				for _, route := range old.routes {
					covered[route] = true
				}
			}
		}
		for _, route := range source.routes {
			if !covered[route] {
				required[route] = true
			}
		}
	}
	return netSorted(required)
}

func lanDesiredRules(c M, priority string) map[string]bool {
	rules := map[string]bool{}
	if gs(c, "mode") == "off" {
		return rules
	}
	if priority == "66" {
		for _, ip := range strList(c["zero_tier_sources"]) {
			rules["from "+ip+" lookup main"] = true
		}
		return rules
	}
	action := lanSubnetLookup
	if priority == "69" {
		action = " unreachable"
	}
	for _, row := range lanSources(c) {
		src := row.address
		if gs(c, "mode") == "all" {
			src = "all"
		}
		for _, dst := range row.routes {
			rules["from "+src+" to "+dst+" iif "+row.bridge+action] = true
		}
	}
	return rules
}

type lanChange struct {
	priority       string
	add, del, live []string
}

func (n *networkRuntime) ruleChanges(c, prior M) ([]lanChange, error) {
	text, e := n.output(true, "ip", "-4", "rule", "show")
	if e != nil {
		return nil, e
	}
	var changes []lanChange
	for _, prio := range []string{"66", "67", "69"} {
		desired, owned, live := lanDesiredRules(c, prio), lanDesiredRules(prior, prio), map[string]bool{}
		for _, line := range strings.Split(text, "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != prio+":" {
				continue
			}
			// A clean installation's own bypass mark also uses 69. It is
			// independent of the per-LAN destination guards and must survive
			// their replacement. Do not claim any other selector at this priority.
			if prio == "69" && slices.Equal(f, []string{"69:", "from", "all", "fwmark", "0x80000/0xff0000", "lookup", "main"}) {
				continue
			}
			i := slices.Index(f, "to")
			if i >= 0 && i+1 < len(f) {
				if x, e := netPrefix(f[i+1]); e == nil {
					f[i+1] = x.String()
				}
			}
			live[strings.Join(f[1:], " ")] = true
		}
		ch := lanChange{priority: prio, live: netSorted(live)}
		for _, r := range ch.live {
			if !desired[r] {
				legacy := prio == "67" && strings.HasSuffix(r, " lookup 52") && owned[r+" suppress_prefixlength 0"]
				if !owned[r] && !legacy {
					return nil, E("Приоритет маршрутизации " + prio + " уже занят")
				}
				ch.del = append(ch.del, r)
			}
		}
		for _, r := range netSorted(desired) {
			if !live[r] {
				ch.add = append(ch.add, r)
			}
		}
		changes = append(changes, ch)
	}
	return changes, nil
}
func (t lanTable) body(c M, tun string) []string {
	bridges := lanBridges(c)
	sources := lanSources(c)
	nets := lanActiveSubnets(c)
	scoped := c["bridges"] != nil
	v := []string{}
	if t.name == "filter" {
		// This jump precedes existing LAN forwarding rules. Block the MAC
		// even if a legacy policy routes this host into the tunnel first.
		for _, s := range sources {
			if s.mac != "" && lanDeviceMode(c, s.address+" "+s.mac) == "deny" {
				v = append(v, "-A "+t.head+" -i "+s.bridge+" -o "+tun+" -m mac --mac-source "+s.mac+" -j DROP")
			}
		}
	}
	if len(nets) == 0 {
		return v
	}
	if t.name == "nat" {
		for _, s := range sources {
			for _, dst := range s.routes {
				v = append(v, "-A "+t.head+" -o "+tun+" -s "+s.address+" -d "+dst+" -j MASQUERADE")
			}
		}
		return v
	}
	managed := lanManagedSubnets(c)
	for _, b := range bridges {
		for _, d := range managed {
			v = append(v, "-A "+t.head+" -i "+b+" -d "+d+" -j "+t.guard)
		}
	}
	// New wildcard-only destinations are scoped to their subscribers.
	// Do not take over an unrelated device's existing path to the same IP.
	// Higher-priority router policies may have already selected another
	// interface (e.g. ZeroTier). The wildcard must not filter that traffic.
	// The scoped lookup and unreachable rule still prevent WAN fallback.
	via := ""
	if t.name == "filter" {
		via = " -o " + tun
	}
	for _, s := range sources {
		row := s.address + " " + s.mac
		if s.mac != "" && (lanDeviceMode(c, row) == "all" || len(strList(gm(c, "public_sources")[row])) > 0) {
			for _, d := range s.routes {
				if !slices.Contains(managed, d) {
					v = append(v, "-A "+t.head+" -i "+s.bridge+via+" -s "+s.address+" -d "+d+" -j "+t.guard)
				}
			}
		}
	}
	if t.name == "filter" {
		if scoped {
			for _, d := range managed {
				v = append(v, "-A "+t.head+" -i br+ -o "+tun+" -d "+d+" -j DROP")
			}
		}
		for _, b := range bridges {
			v = append(v, "-A "+t.head+" -i "+tun+" -o "+b+" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT")
		}
	}
	for _, s := range sources {
		if len(s.routes) == 0 {
			continue
		}
		base := "-A " + t.guard
		if scoped {
			base += " -i " + s.bridge
		}
		base += " -s " + s.address
		if s.mac != "" {
			base += " -m mac --mac-source " + s.mac
		}
		end := " -j ACCEPT"
		if t.name == "filter" {
			end = " -o " + tun + end
		}
		all := slices.Equal(netUnique(s.routes), netUnique(nets))
		for _, match := range t.lanMatches(c, s) {
			prefix := base
			if match != "" {
				prefix += " " + match
			}
			if all {
				v = append(v, prefix+end)
				continue
			}
			for _, d := range s.routes {
				v = append(v, prefix+" -d "+d+end)
			}
		}
	}
	return append(v, "-A "+t.guard+" -j DROP")
}
func (n *networkRuntime) lanPayload(c, prior M) (string, error) {
	all := []string{}
	for _, t := range lanTables {
		listing, e := n.output(true, "iptables", "-t", t.name, "-S")
		if e != nil {
			return "", e
		}
		chains := []string{t.head}
		if t.guard != "" {
			chains = append(chains, t.guard)
		}
		exists := map[string]bool{}
		jumps := 0
		jump := []string{"-A", t.base, "-j", t.head}
		for _, line := range strings.Split(listing, "\n") {
			f := netWords(line)
			if len(f) < 2 {
				continue
			}
			if f[0] == "-N" && slices.Contains(chains, f[1]) {
				exists[f[1]] = true
			}
			if slices.Equal(f, jump) {
				jumps++
				continue
			}
			if slices.Contains(chains, netChainTarget(f)) && !slices.Contains(chains, f[1]) {
				return "", E("Обнаружена чужая ссылка на цепочку доступа")
			}
		}
		if gs(prior, "mode") == "off" && len(exists) > 0 {
			return "", E("Имя цепочки доступа уже используется")
		}
		on := gs(c, "mode") != "off"
		if !on && len(exists) == 0 {
			continue
		}
		all = append(all, "*"+t.name)
		if on {
			for _, ch := range chains {
				all = append(all, ":"+ch+" - [0:0]")
			}
		}
		for i := 0; i < jumps; i++ {
			all = append(all, "-D "+t.base+" -j "+t.head)
		}
		for _, ch := range chains {
			if exists[ch] {
				all = append(all, "-F "+ch)
			}
		}
		if on {
			all = append(all, "-I "+t.base+" 1 -j "+t.head)
			all = append(all, t.body(c, n.tun)...)
		} else {
			for _, ch := range chains {
				if exists[ch] {
					all = append(all, "-X "+ch)
				}
			}
		}
		all = append(all, "COMMIT")
	}
	if len(all) == 0 {
		return "", nil
	}
	return strings.Join(all, "\n") + "\n", nil
}
func (n *networkRuntime) restoreLAN(text string, validate bool) error {
	if text == "" {
		return nil
	}
	args := []string{"iptables-restore", "--noflush"}
	if validate {
		args = append(args, "--test")
	}
	_, e := n.exec(args, 45*time.Second, true, text)
	return e
}
func (n *networkRuntime) writeRule(action, priority, rule string) error {
	return n.writeCmd(append([]string{"ip", "-4", "rule", action, "pref", priority}, strings.Fields(rule)...)...)
}
func (n *networkRuntime) syncLAN(c, prior M, test bool) error {
	if gs(c, "mode") == "off" && gs(prior, "mode") == "off" {
		return nil
	}
	if lanTimed(c) {
		if err := n.ensureLANTime(); err != nil {
			return err
		}
	}
	changes, e := n.ruleChanges(c, prior)
	if e != nil {
		return e
	}
	body, e := n.lanPayload(c, prior)
	if e != nil {
		return e
	}
	if e = n.restoreLAN(body, true); e != nil || test {
		return e
	}
	if e = n.restoreLAN(body, false); e != nil {
		return e
	}
	for _, ch := range changes {
		for _, r := range ch.del {
			if e = n.writeRule("del", ch.priority, r); e != nil {
				return e
			}
		}
		for _, r := range ch.add {
			if e = n.writeRule("add", ch.priority, r); e != nil {
				return e
			}
		}
	}
	return nil
}
func (n *networkRuntime) setLANAccept(enabled bool) error {
	v := "false"
	if enabled {
		v = "true"
	}
	_, e := n.ts.run(20*time.Second, true, "set", "--accept-routes="+v)
	n.ts.invalidate()
	return e
}
func (n *networkRuntime) pendingLAN() error {
	path := n.path("lan-access-pending.json")
	txn, e := netState(path)
	if e != nil || txn == nil {
		return e
	}
	old, wanted := gm(txn, "prior"), gm(txn, "wanted")
	accepted, a := txn["accepted"].(bool)
	next, b := txn["new_accept"].(bool)
	had, c := txn["had_hook"].(bool)
	if old == nil || wanted == nil || !a || !b || !c {
		return E("Повреждён журнал изменения правил LAN")
	}
	current := n.lanCurrent()
	if netEqual(old, current) {
		if accepted != next && !accepted {
			if e = n.setLANAccept(false); e != nil {
				return e
			}
		}
		previous := wanted
		if gs(previous, "mode") == "off" {
			previous = old
		}
		// Do not strand a pending journal if the new firmware lacks xt_time.
		restored, _ := n.lanRecoveryPolicy(old)
		if e = n.syncLAN(restored, previous, false); e != nil {
			return e
		}
		if accepted != next && accepted {
			if e = n.setLANAccept(true); e != nil {
				return e
			}
		}
		// Disabling the policy may have removed the hook before the
		// settings were committed. Restore its exact pre-change state.
		if e = n.hook(lanHook, lanHookScript, had); e != nil {
			return e
		}
	} else if !netEqual(current, wanted) {
		return E("Сохранённая политика LAN отличается от незавершённой операции")
	}
	return netUnlink(path)
}
func (n *networkRuntime) checkLANRoutes(nets []string, selected ...map[string]bool) error {
	if len(nets) == 0 {
		return nil
	}
	var missing []string
	for i := 0; i < 12; i++ {
		dump, e := n.output(false, "ip", "-4", "route", "show", "table", "52")
		if e != nil {
			return e
		}
		live := map[string]bool{}
		for _, line := range strings.Split(dump, "\n") {
			words := strings.Fields(line)
			if len(words) > 0 && words[0] == "unicast" {
				words = words[1:]
			}
			if len(words) > 0 && netArg(words, "dev") == n.tun {
				if p, e := netPrefix(words[0]); e == nil {
					live[p.String()] = true
				}
			}
		}
		missing = nil
		for _, dst := range nets {
			if !live[dst] && !(len(selected) == 1 && selected[0][dst] && coveringListRoute(dst, live)) {
				missing = append(missing, dst)
			}
		}
		if len(missing) == 0 {
			return nil
		}
		if i < 11 {
			time.Sleep(time.Second)
		}
	}
	sort.Strings(missing)
	return E("Tailscale не выдал маршруты: " + strings.Join(missing, ", "))
}
func (n *networkRuntime) changeLAN(p M) (M, error) {
	if e := n.pendingLAN(); e != nil {
		return nil, e
	}
	old := n.lanCurrent()
	snap, e := n.ts.snapshot(true)
	if e != nil {
		return nil, e
	}
	c, e := n.lanWanted(p, snap, old)
	if e != nil {
		return nil, e
	}
	hook := filepath.Join(n.hookRoot, lanHook)
	raw, e := os.ReadFile(hook)
	hadHook := e == nil
	if e != nil && !os.IsNotExist(e) {
		return nil, e
	}
	if hadHook && string(raw) != lanHookScript {
		return nil, E("Путь сетевого обработчика уже занят")
	}
	accepted := gb(gm(snap, "prefs"), "RouteAll")
	restore, ok := old["restore_accept_routes"].(bool)
	if !ok || lanDenyOnly(old) {
		restore = accepted
	}
	on := gs(c, "mode") != "off"
	if on {
		c["restore_accept_routes"] = restore
	}
	if e = n.syncLAN(c, old, true); e != nil {
		return nil, e
	}
	next := (on && !lanDenyOnly(c)) || restore
	if e = writeJSON(n.path("lan-access-pending.json"), M{"prior": old, "wanted": c, "accepted": accepted, "new_accept": next, "had_hook": hadHook}); e != nil {
		return nil, e
	}
	e = func() error {
		if accepted && !next {
			if e := n.setLANAccept(false); e != nil {
				return e
			}
		}
		if e := n.syncLAN(c, old, false); e != nil {
			return e
		}
		if next && !accepted {
			if e := n.setLANAccept(true); e != nil {
				return e
			}
		}
		if on {
			if e := n.checkLANRoutes(lanNewRoutes(c, old), lanSelectedGrants(c)); e != nil {
				return e
			}
		}
		if e := n.hook(lanHook, lanHookScript, on); e != nil {
			return e
		}
		return writeJSON(n.path("lan-access.json"), c)
	}()
	if e != nil {
		return nil, errors.Join(e, n.pendingLAN())
	}
	if e = netUnlink(n.path("lan-access-pending.json")); e != nil {
		return nil, e
	}
	return M{"message": "Правила доступа сохранены", "lan_access": c}, nil
}
func (n *networkRuntime) reconcileLAN(recoverOnly bool) error {
	if e := n.pendingLAN(); e != nil {
		return e
	}
	c := n.lanCurrent()
	if gs(c, "mode") == "off" {
		return nil
	}
	render, warning := n.lanRecoveryPolicy(c)
	if lanDynamic(c) {
		current, err := n.refreshLANPeers(c, warning != nil)
		if current == nil {
			return errors.Join(err, warning)
		}
		render = current
		if warning != nil {
			render = lanWithoutTimedPermits(current)
		}
		if err != nil && warning == nil {
			return err
		}
		warning = errors.Join(warning, err)
	}
	return errors.Join(n.recoverLANRules(render, recoverOnly), warning)
}

func (n *networkRuntime) recoverLANRules(c M, recoverOnly bool) error {
	if recoverOnly {
		if e := n.hook(lanHook, lanHookScript, true); e != nil {
			return e
		}
		changes, e := n.ruleChanges(c, c)
		if e != nil {
			return e
		}
		ready := true
		for _, ch := range changes {
			if len(ch.add)+len(ch.del) > 0 {
				ready = false
			}
		}
		if ready {
			for _, t := range lanTables {
				out, e := n.output(true, "iptables", "-t", t.name, "-S", t.base)
				if e != nil {
					return e
				}
				first := ""
				for _, l := range strings.Split(out, "\n") {
					if strings.HasPrefix(l, "-A ") {
						first = l
						break
					}
				}
				if first != "-A "+t.base+" -j "+t.head {
					ready = false
					break
				}
			}
		}
		if ready && len(gm(c, "limits")) > 0 {
			text, err := n.output(true, "iptables", "-t", "filter", "-S", "TSKL_FWD_ACCESS")
			if err != nil {
				return err
			}
			ready = lanPermitsMatch(c, n.tun, text)
		}
		if ready {
			return nil
		}
	}
	return n.syncLAN(c, c, false)
}
func (n *networkRuntime) removeLAN() error {
	prior := n.lanCurrent()
	txn, e := netState(n.path("lan-access-pending.json"))
	if e != nil {
		return e
	}
	if txn != nil {
		old, wanted := gm(txn, "prior"), gm(txn, "wanted")
		if old == nil || wanted == nil || (!netEqual(prior, old) && !netEqual(prior, wanted)) {
			return E("Состояние LAN отличается от журнала изменения правил")
		}
		changes, e := n.ruleChanges(wanted, old)
		if e != nil {
			return e
		}
		if gs(old, "mode") != "off" {
			prior = old
		} else if gs(wanted, "mode") != "off" {
			prior = wanted
		}
		body, e := n.lanPayload(lanOff(), prior)
		if e != nil {
			return e
		}
		if e = n.restoreLAN(body, true); e != nil {
			return e
		}
		for _, ch := range changes {
			for _, r := range ch.live {
				if e = n.writeRule("del", ch.priority, r); e != nil {
					return e
				}
			}
		}
	}
	if e = n.syncLAN(lanOff(), prior, false); e != nil {
		return e
	}
	return n.hook(lanHook, lanHookScript, false)
}
