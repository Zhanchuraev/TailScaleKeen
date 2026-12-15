package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const integrationHook = "/opt/etc/ndm/netfilter.d/96-tailscale-panel.sh"

// Keep the original marker byte-for-byte so pre-1.11.1 installs and rollbacks recognize our hook.
const integrationHookText = "#!/bin/sh\n# TailScaleKeen managed integration\n/opt/bin/tailscalekeen integration-sync >/dev/null 2>&1\n"

func (r *keenRouter) installHook() error {
	path := r.path(integrationHook)
	b, err := os.ReadFile(path)
	if err == nil {
		if string(b) != integrationHookText {
			return E("Существующий netfilter hook принадлежит другой интеграции", 409)
		}
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() {
			return E("Неверный тип файла netfilter hook")
		}
		return os.Chmod(path, 0755)
	}
	if !os.IsNotExist(err) {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	_, e := f.WriteString(integrationHookText)
	return errors.Join(e, f.Sync(), f.Chmod(0755), f.Close())
}
func nativePrefix(s string) (netip.Prefix, bool) {
	p, e := netip.ParsePrefix(s)
	if e == nil {
		return p.Masked(), true
	}
	a, e := netip.ParseAddr(s)
	if e != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}

type keenRoute struct {
	prefix                netip.Prefix
	device, gateway, kind string
}

func keenRoutes(text string) []keenRoute {
	var routes []keenRoute
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		typ := "unicast"
		if slices.Contains([]string{"unreachable", "blackhole", "prohibit", "throw", "local", "broadcast", "multicast", "unicast"}, f[0]) {
			typ = f[0]
			f = f[1:]
		}
		if len(f) == 0 {
			continue
		}
		p, ok := nativePrefix(f[0])
		if ok {
			routes = append(routes, keenRoute{p, nativeWord(f, "dev"), nativeWord(f, "via"), typ})
		}
	}
	return routes
}
func (r *keenRouter) prefixes(snap M, family string) ([]string, error) {
	allowed := map[netip.Prefix]bool{}
	set := map[string]bool{}
	lan := readJSON(filepath.Join(r.s.state, "lan-access.json"))
	restrict := (gs(lan, "mode") == "selected" || gs(lan, "mode") == "all") && !lanDenyOnly(lan) && !gb(lan, "restore_accept_routes")
	peers := append([]M{gm(snap, "self")}, nativeMaps(snap["peers"])...)
	for _, p := range peers {
		values := strList(p["TailscaleIPs"])
		if gb(gm(snap, "prefs"), "RouteAll") && !restrict {
			values = append(slices.Clone(values), strList(p["PrimaryRoutes"])...)
			values = append(values, strList(p["AllowedIPs"])...)
		}
		for _, v := range values {
			if net, ok := nativePrefix(v); ok && net.Bits() > 0 {
				allowed[net] = true
			}
		}
	}
	// A failed read must not make a directly-connected LAN appear safe to route.
	direct, e := r.command(true, "ip", family, "route", "show", "table", "main")
	if e != nil {
		return nil, e
	}
	var connected []netip.Prefix
	for _, row := range keenRoutes(direct.Stdout) {
		if row.device != "" && row.device != r.s.tun && row.gateway == "" {
			connected = append(connected, row.prefix)
		}
	}
	src, e := r.routeTable("ip", family, "route", "show", "table", "52")
	if e != nil {
		return nil, e
	}
	cg := netip.MustParsePrefix("100.64.0.0/10")
	for _, row := range keenRoutes(src.Stdout) {
		p := row.prefix
		if row.kind != "unicast" || row.device != r.s.tun || p.Bits() <= 1 || (family == "-4") != p.Addr().Is4() {
			continue
		}
		if !allowed[p] && !(p.Bits() >= cg.Bits() && cg.Contains(p.Addr())) {
			continue
		}
		if slices.ContainsFunc(connected, func(other netip.Prefix) bool { return p.Overlaps(other) }) {
			continue
		}
		set[p.String()] = true
	}
	if len(set) > 256 {
		return nil, E("Слишком много маршрутов для автоматической интеграции", 409)
	}
	var result []string
	for n := range set {
		result = append(result, n)
	}
	sort.Strings(result)
	return result, nil
}
func assertOwnedRule(a []string) error {
	if len(a) != 10 || a[0] != "ip" || (a[1] != "-4" && a[1] != "-6") || !slices.Equal(a[2:5], []string{"rule", "add", "pref"}) {
		return E("Повреждён список собственных правил")
	}
	if slices.Equal(a[5:], []string{"69", "fwmark", "0x80000/0xff0000", "lookup", "main"}) {
		return nil
	}
	if a[5] == "70" && a[6] == "to" && a[8] == "lookup" && a[9] == "52" {
		p, ok := nativePrefix(a[7])
		if ok && p.Bits() > 1 && p.String() == a[7] && p.Addr().Is4() == (a[1] == "-4") {
			return nil
		}
	}
	return E("Неизвестное правило интеграции", 409)
}

type keenOwned struct {
	Rules [][]string `json:"rules"`
	Tun   string     `json:"tun"`
}

func (r *keenRouter) ruleRecord() (keenOwned, bool, error) {
	rec := keenOwned{}
	b, err := os.ReadFile(filepath.Join(r.s.state, "routing-integration.json"))
	if os.IsNotExist(err) {
		return rec, false, nil
	}
	if err != nil {
		return rec, false, err
	}
	if json.Unmarshal(b, &rec) != nil || rec.Tun != r.s.tun || rec.Rules == nil {
		return rec, false, E("Повреждён список собственных правил", 409)
	}
	for _, a := range rec.Rules {
		if e := assertOwnedRule(a); e != nil {
			return rec, false, e
		}
	}
	return rec, true, nil
}
func (r *keenRouter) liveRules(family string, owned map[string]bool) ([][]string, error) {
	result, e := r.command(true, "ip", family, "rule", "show")
	if e != nil {
		return nil, e
	}
	var rows [][]string
	// LAN access and the integration mark deliberately share priority 69.
	// Only skip the exact IPv4 unreachable guards recorded by the LAN editor.
	var guards map[string]bool
	if family == "-4" {
		if lan := readJSON(filepath.Join(r.s.state, "lan-access.json")); lan != nil && (gs(lan, "mode") == "selected" || gs(lan, "mode") == "all") {
			guards = lanDesiredRules(lan, "69")
		}
	}
	for _, l := range strings.Split(result.Stdout, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || (f[0] != "69:" && f[0] != "70:") {
			continue
		}
		pref := strings.TrimSuffix(f[0], ":")
		f = f[1:]
		if pref == "69" && len(guards) > 0 {
			if i := slices.Index(f, "to"); i >= 0 && i+1 < len(f) {
				if dst, e := netPrefix(f[i+1]); e == nil {
					f[i+1] = dst.String()
				}
			}
			if guards[strings.Join(f, " ")] {
				continue
			}
		}
		if len(f) >= 2 && slices.Equal(f[:2], []string{"from", "all"}) {
			f = f[2:]
		}
		if len(f) >= 2 && f[0] == "to" {
			if p, ok := nativePrefix(f[1]); ok {
				f[1] = p.String()
			}
		}
		a := append([]string{"ip", family, "rule", "add", "pref", pref}, f...)
		if !owned[strings.Join(a, " ")] {
			return nil, E("Приоритеты ip rule 69/70 уже используются; проверьте правила маршрутизации", 409)
		}
		rows = append(rows, a)
	}
	return rows, nil
}

type integrationChain struct{ table, base, name string }

var cleanChains = []integrationChain{{"filter", "INPUT", "TSK_INPUT"}, {"filter", "FORWARD", "TSK_FORWARD"}, {"nat", "POSTROUTING", "TSK_SNAT"}}

// Broad forwarding and NAT may only run after the selective LAN and exit
// policies, including when a netfilter reload rebuilds chains out of order.
func afterPolicyGuards(base, listing string) int {
	pos, idx := 1, 0
	for _, line := range strings.Split(listing, "\n") {
		w := strings.Fields(line)
		if len(w) < 2 || w[0] != "-A" || w[1] != base {
			continue
		}
		idx++
		jump := nativeWord(w, "-j")
		if (base == "FORWARD" && (jump == "TSKL_FWD" || jump == "TSP_EXIT_FWD")) || (base == "POSTROUTING" && (jump == "TSKL_NAT" || jump == "TSP_EXIT_NAT")) {
			pos = idx + 1
		}
	}
	return pos
}

func (r *keenRouter) ensureIntegrationFW(tool string, clean bool) error {
	for _, ch := range cleanChains {
		pr := []string{tool, "-w", "-t", ch.table}
		cmd := func(check bool, args ...string) (*RunResult, error) {
			return r.command(check, append(slices.Clone(pr), args...)...)
		}
		out, e := cmd(false, "-S", ch.name)
		if e != nil {
			return e
		}
		if clean {
			if out.Code != 0 {
				continue
			}
			for {
				res, e := cmd(false, "-C", ch.base, "-j", ch.name)
				if e != nil {
					return e
				}
				if res.Code != 0 {
					break
				}
				if _, e = cmd(true, "-D", ch.base, "-j", ch.name); e != nil {
					return e
				}
			}
			if _, e = cmd(true, "-F", ch.name); e != nil {
				return e
			}
			if _, e = cmd(true, "-X", ch.name); e != nil {
				return e
			}
			continue
		}
		if out.Code != 0 {
			if _, e = cmd(true, "-N", ch.name); e != nil {
				return e
			}
		}
		var bodies [][]string
		if ch.name == "TSK_INPUT" || ch.name == "TSK_FORWARD" {
			bodies = append(bodies, []string{"-i", r.s.tun, "-j", "ACCEPT"})
		}
		if ch.name == "TSK_FORWARD" {
			bodies = append(bodies, []string{"-o", r.s.tun, "-m", "state", "--state", "RELATED,ESTABLISHED", "-j", "ACCEPT"})
		}
		if ch.name != "TSK_INPUT" {
			nets := []string{"fc00::/7"}
			if tool == "iptables" {
				nets = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
			}
			act := "ACCEPT"
			if ch.name == "TSK_SNAT" {
				act = "MASQUERADE"
			}
			for _, n := range nets {
				bodies = append(bodies, []string{"-s", n, "-o", r.s.tun, "-j", act})
			}
		}
		for _, b := range bodies {
			res, e := cmd(false, append([]string{"-C", ch.name}, b...)...)
			if e != nil {
				return e
			}
			if res.Code != 0 {
				if _, e = cmd(true, append([]string{"-A", ch.name}, b...)...); e != nil {
					return e
				}
			}
		}
		res, e := cmd(false, "-C", ch.base, "-j", ch.name)
		if e != nil {
			return e
		}
		if res.Code == 0 {
			continue
		}
		before, e := cmd(true, "-S", ch.base)
		if e != nil {
			return e
		}
		pos := afterPolicyGuards(ch.base, before.Stdout)
		if _, e = cmd(true, "-I", ch.base, strconv.Itoa(pos), "-j", ch.name); e != nil {
			return e
		}
	}
	return nil
}
func (r *keenRouter) integration(snap M) (M, error) {
	if !gb(readJSON(filepath.Join(r.s.state, "config.json")), "managed_policy_sync") {
		return M{"managed": false}, nil
	}
	if snap == nil {
		var e error
		snap, e = r.s.ts.snapshot(true)
		if e != nil {
			return nil, e
		}
	}
	if gs(snap, "backend_state") != "Running" {
		return M{"managed": true, "active": false}, nil
	}
	rec, exists, e := r.ruleRecord()
	if e != nil {
		return nil, e
	}
	fams := []string{"-4"}
	tools := []string{"iptables"}
	for _, ip := range strList(gm(snap, "self")["TailscaleIPs"]) {
		if strings.Contains(ip, ":") {
			fams = append(fams, "-6")
			tools = append(tools, "ip6tables")
			break
		}
	}
	all := slices.Clone(fams)
	owned := map[string]bool{}
	live := map[string][]string{}
	want := map[string]bool{}
	for _, a := range rec.Rules {
		owned[strings.Join(a, " ")] = true
		if !slices.Contains(all, a[1]) {
			all = append(all, a[1])
		}
	}
	for _, f := range all {
		rows, e := r.liveRules(f, owned)
		if e != nil {
			return nil, e
		}
		for _, a := range rows {
			live[strings.Join(a, " ")] = a
		}
	}
	desired := [][]string{}
	prefixes := 0
	for _, f := range fams {
		dest, e := r.prefixes(snap, f)
		if e != nil {
			return nil, e
		}
		desired = append(desired, []string{"ip", f, "rule", "add", "pref", "69", "fwmark", "0x80000/0xff0000", "lookup", "main"})
		for _, p := range dest {
			desired = append(desired, []string{"ip", f, "rule", "add", "pref", "70", "to", p, "lookup", "52"})
		}
		prefixes += len(dest)
	}
	if !exists {
		for _, tool := range tools {
			for _, ch := range cleanChains {
				out, e := r.command(false, tool, "-w", "-t", ch.table, "-S", ch.name)
				if e != nil {
					return nil, e
				}
				if out.Code == 0 && strings.Contains(out.Stdout, "-N "+ch.name) {
					return nil, E("Цепочка "+ch.name+" уже существует без записи владельца", 409)
				}
			}
		}
	}
	path := filepath.Join(r.s.state, "routing-integration.json")
	pending := keenOwned{Rules: slices.Clone(rec.Rules), Tun: r.s.tun}
	for _, a := range desired {
		k := strings.Join(a, " ")
		want[k] = true
		if !owned[k] {
			pending.Rules = append(pending.Rules, a)
		}
	}
	if !slices.Equal(jsonBytes(rec), jsonBytes(pending)) {
		if e = writeJSON(path, pending); e != nil {
			return nil, e
		}
	}
	for k, a := range live {
		if !want[k] {
			del := slices.Clone(a)
			del[3] = "del"
			if _, e = r.command(true, del...); e != nil {
				return nil, e
			}
		}
	}
	for _, a := range desired {
		if live[strings.Join(a, " ")] == nil {
			if _, e = r.command(true, a...); e != nil {
				return nil, e
			}
		}
	}
	final := keenOwned{desired, r.s.tun}
	if !slices.Equal(jsonBytes(pending), jsonBytes(final)) {
		if e = writeJSON(path, final); e != nil {
			return nil, e
		}
	}
	for _, tool := range tools {
		if e = r.ensureIntegrationFW(tool, false); e != nil {
			return nil, e
		}
	}
	return M{"managed": true, "active": true, "prefixes": prefixes}, nil
}
func (r *keenRouter) removeIntegration() error {
	rec, exists, e := r.ruleRecord()
	if e != nil {
		return e
	}
	p := r.path(integrationHook)
	contents, err := os.ReadFile(p)
	if err == nil {
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || string(contents) != integrationHookText {
			return E("Обнаружен изменённый netfilter hook. Файл сохранён", 409)
		}
		if err = os.Remove(p); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if !exists {
		return nil
	}
	for _, a := range rec.Rules {
		del := slices.Clone(a)
		del[3] = "del"
		if _, e = r.command(false, del...); e != nil {
			return e
		}
	}
	tools := []string{"iptables"}
	if slices.ContainsFunc(rec.Rules, func(rule []string) bool { return rule[1] == "-6" }) {
		tools = append(tools, "ip6tables")
	}
	for _, tool := range tools {
		if e = r.ensureIntegrationFW(tool, true); e != nil {
			return e
		}
	}
	return os.Remove(filepath.Join(r.s.state, "routing-integration.json"))
}
func (r *keenRouter) purgePlan() (M, error) {
	name := r.name()
	ids := []string{}
	if r.root == "/" {
		cfg, e := r.cli("show running-config")
		if e != nil {
			return nil, e
		}
		for id, permits := range nativePolicyBindings(cfg, name) {
			if slices.Equal(permits, []string{name}) {
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	return M{"native_interface": name, "exclusive_policies": ids}, nil
}
func (r *keenRouter) purgeCheck() error {
	if r.root != "/" {
		return nil
	}
	curr, e := r.cli("show running-config")
	if e != nil {
		return e
	}
	saved, e := r.cli("more startup-config")
	if e != nil {
		return e
	}
	if normNative(curr) != normNative(saved) {
		return E("Сначала сохраните другие изменения в Keenetic; удаление пока не начиналось", 409)
	}
	return nil
}
func (r *keenRouter) purgeNative(p M) error {
	if r.root != "/" {
		return nil
	}
	if e := r.purgeCheck(); e != nil {
		return e
	}
	plan, e := r.purgePlan()
	if e != nil {
		return e
	}
	ids := strList(p["exclusive_policies"])
	if !slices.Equal(ids, strList(plan["exclusive_policies"])) {
		return E("Состав политик Keenetic изменился", 409)
	}
	cfg, e := r.cli("show running-config")
	if e != nil {
		return e
	}
	name := r.name()
	for _, id := range ids {
		if _, e = r.cli("no ip policy " + id); e != nil {
			return e
		}
	}
	if nativeBlocks(cfg)[name] != "" {
		if _, e = r.cli("no interface " + name); e != nil {
			return e
		}
		after, e := r.cli("show running-config")
		if e != nil {
			return e
		}
		if nativeBlocks(after)[name] != "" {
			return E("Не удалось удалить подключение "+name, 502)
		}
	} else if len(ids) == 0 {
		return nil
	}
	_, e = r.cli("system configuration save")
	return e
}
func routerOp(s *Service, op string, p M) (any, error) { return routerAt(s, "/").op(op, p) }
func (r *keenRouter) op(op string, p M) (any, error) {
	if !nativeTunRE.MatchString(r.s.tun) {
		return nil, E("Неизвестный TUN интеграции")
	}
	switch op {
	case "native":
		return r.status(), nil
	case "native-defaults":
		return r.defaults()
	case "native-plan":
		return r.plan(p)
	case "native-apply":
		return r.create(gm(p, "fields"), gs(p, "revision"))
	case "policy-list":
		cfg, e := r.cli("show running-config")
		if e != nil {
			return nil, e
		}
		return r.policies(cfg), nil
	case "policy-sync":
		snap := gm(p, "snapshot")
		policies := nativeMaps(p["policies"])
		if _, ok := p["policies"]; !ok {
			cfg, e := r.cli("show running-config")
			if e != nil {
				return nil, e
			}
			policies = r.policies(cfg)
		}
		exit, ok := p["has_exit"].(bool)
		if !ok {
			if snap == nil {
				var e error
				snap, e = r.s.ts.snapshot(true)
				if e != nil {
					return nil, e
				}
			}
			exit = truthy(gm(snap, "prefs")["ExitNodeID"])
		}
		return M{"ok": true}, r.syncPolicies(policies, exit)
	case "integration-sync":
		return r.integration(gm(p, "snapshot"))
	case "install-integration":
		return M{"ok": true}, r.installHook()
	case "purge-integration":
		return M{"ok": true}, r.removeIntegration()
	case "native-purge-check":
		return M{"ok": true}, r.purgeCheck()
	case "native-purge-plan":
		return r.purgePlan()
	case "purge-native":
		return M{"ok": true}, r.purgeNative(p)
	case "legacy-migrate":
		return r.legacyMigrate(), nil
	case "legacy-purge-paths":
		return r.legacyPurgePaths()
	case "purge-legacy":
		return M{"ok": true}, r.purgeLegacy()
	case "legacy-policy-sync":
		return M{"ok": true}, r.legacySync()
	case "legacy-policy-daemon":
		return nil, r.legacyDaemon()
	}
	return nil, E(fmt.Sprintf("Unknown router operation %q", op), 400)
}
