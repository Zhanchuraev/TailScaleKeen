package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const exitTag = "tailscale-panel-egress"
const exitMark = "0x5a000000/0xff000000"
const exitMangle = "TSP_EXIT_MARK"
const exitNat = "TSP_EXIT_NAT"
const exitFilter = "TSP_EXIT_FWD"
const exitGuard = "TSP_EXIT_HOLD"

var exitPolicyName = regexp.MustCompile("^[a-zA-Z0-9_-]{1,32}$")
var exitInterface = regexp.MustCompile("^[a-zA-Z0-9_.:-]{1,15}$")

type exitFamily struct {
	family, tool, source string
	private              []string
}

var exitFamilies = []exitFamily{
	{"4", "iptables", "100.64.0.0/10", []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"}},
	{"6", "ip6tables", "fd7a:115c:a1e0::/48", []string{"::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"}},
}

func (n *networkRuntime) exitCurrent() M {
	m := readJSON(n.path("egress.json"))
	if len(m) == 0 {
		return M{"target": "system", "label": "Как настроено в роутере"}
	}
	return m
}
func (n *networkRuntime) exitDefaults(fam string, table int) []string {
	out, e := n.output(false, "ip", "-"+fam, "route", "show", "table", strconv.Itoa(table), "default")
	devs := []string{}
	if e != nil {
		return devs
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && f[0] == "unicast" {
			f = f[1:]
		}
		if len(f) == 0 || f[0] != "default" {
			continue
		}
		d := netArg(f, "dev")
		if d != n.tun && exitInterface.MatchString(d) {
			devs = append(devs, d)
		}
	}
	return netUnique(devs)
}
func (n *networkRuntime) proxyReady(tool string) bool {
	for _, pair := range [][2]string{{"nat", "REDIRECT"}, {"mangle", "TPROXY"}} {
		q, e := n.cmd(false, tool, "-t", pair[0], "-S", "xkeen_force")
		if e != nil || q.Code != 0 || !strings.Contains(q.Stdout, pair[1]) {
			return false
		}
	}
	return true
}
func nativeExitPolicies() (M, error) {
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Get("http://127.0.0.1:79/rci/show/ip/policy")
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, E("Недоступны политики Keenetic")
	}
	var p M
	e = json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&p)
	return p, e
}
func (n *networkRuntime) proxyChoice() M {
	ready := n.proxyReady("iptables")
	return M{"id": "xkeen", "label": "XKeen — весь TCP/UDP через прокси", "kind": "proxy", "available": ready, "ipv6": ready && n.proxyReady("ip6tables")}
}
func (n *networkRuntime) exitChoices() []M {
	options := []M{{"id": "system", "label": "Как настроено в роутере", "available": true, "kind": "system"}, n.proxyChoice(), xkeenChoice(n.xkeenRules(xkeenListening))}
	policies, e := nativeExitPolicies()
	if e != nil {
		return options
	}
	config, e := n.output(true, "ndmc", "-c", "show running-config")
	if e != nil {
		return options
	}
	forbidden := map[string]bool{}
	policy := ""
	own := "OpkgTun" + strings.TrimPrefix(n.tun, "opkgtun")
	for _, line := range strings.Split(config, "\n") {
		f := strings.Fields(line)
		if strings.HasPrefix(line, "ip policy ") && len(f) == 3 && exitPolicyName.MatchString(f[2]) {
			policy = f[2]
			continue
		}
		if line != "" && !strings.HasPrefix(line, " ") && strings.TrimSpace(line) != "!" {
			policy = ""
			continue
		}
		if policy != "" && strings.TrimSpace(line) == "permit global "+own {
			forbidden[policy] = true
		}
	}
	for _, id := range netSorted(policies) {
		p := gm(policies, id)
		if p == nil || !exitPolicyName.MatchString(id) || forbidden[id] {
			continue
		}
		t4, t6 := netNumber(p["table4"]), netNumber(p["table6"])
		if t4 < 1 || t6 < 1 || t4 > 2147483647 || t6 > 2147483647 {
			continue
		}
		label := gs(p, "description")
		if label == "" {
			label = id
		}
		if strings.EqualFold(label, "xkeen_full") {
			continue
		}
		if strings.EqualFold(label, "xkeen") {
			label = "Основной провайдер — напрямую"
		}
		v4, v6 := n.exitDefaults("4", t4), n.exitDefaults("6", t6)
		options = append(options, M{"id": "policy:" + id, "label": label, "kind": "policy", "available": len(v4) > 0, "table4": t4, "table6": t6, "devices4": v4, "devices6": v6, "ipv6": len(v6) > 0})
	}
	return options
}
func (n *networkRuntime) resolveExit(id string, strict bool) (M, error) {
	// NDM can itself be waiting for our netfilter hook. XKeen does not
	// require a round trip through RCI and "show running-config".
	if id == "xkeen" {
		if o := n.proxyChoice(); !strict || gb(o, "available") {
			return o, nil
		}
	} else if id == exitXkeenRules {
		rules := n.xkeenRules(xkeenListening)
		if o := xkeenChoice(rules); !strict || gb(o, "available") {
			o["revision"] = policyRevision(M{"rules": rules})
			return o, nil
		}
	} else {
		for _, o := range n.exitChoices() {
			if gs(o, "id") == id && (!strict || gb(o, "available")) {
				return o, nil
			}
		}
	}
	return nil, E("Выход недоступен. Для VPN создайте его политику подключений в Keenetic; Tailscale-петли исключены.", 409)
}
func (n *networkRuntime) exitPlan(p M) (M, error) {
	if len(p) != 1 || gs(p, "target") == "" {
		return nil, E("Неверный параметр выхода")
	}
	opt, e := n.resolveExit(gs(p, "target"), true)
	if e != nil {
		return nil, e
	}
	cur := n.exitCurrent()
	if gs(cur, "target") != gs(opt, "id") && n.usesSelectedServices() {
		return nil, E(serviceLocked, 409)
	}
	if gs(cur, "target") == exitXkeenRules && gs(opt, "id") != exitXkeenRules && n.usesXkeenPublication() {
		return nil, E(xkeenInUse, 409)
	}
	diff := []M{}
	if gs(cur, "target") != gs(opt, "id") {
		before := gs(cur, "label")
		if before == "" {
			before = gs(cur, "target")
		}
		name := "Интернет клиентов этого Exit node"
		if gs(opt, "id") == exitXkeenRules {
			name = "Интернет клиентов Tailscale"
		}
		diff = append(diff, M{"name": name, "before": before, "after": opt["label"]})
	}
	message := "Изменится выход только интернет-трафика, пришедшего от клиентов Tailscale. LAN, связь между узлами и собственные подключения роутера сохраняются. При недоступности выбранного выхода автоматического перехода на другой провайдер нет. IPv6 без рабочего выхода блокируется."
	revision := policyRevision(cur)
	if gs(opt, "id") == exitXkeenRules {
		message = exitXkeenNotice
		revision = policyRevision(M{"current": cur, "rules": opt["revision"]})
	}
	return M{"choice": opt, "changes": diff, "revision": revision, "commands": [][]string{{"tailscale-panel", "egress", gs(opt, "id")}}, "message": message}, nil
}
func (n *networkRuntime) exitExcluded(f exitFamily) ([]string, error) {
	out, e := n.output(true, "ip", "-"+f.family, "route", "show", "table", "all")
	if e != nil {
		return nil, e
	}
	return n.exitNetworks(f, out), nil
}

func (n *networkRuntime) exitNetworks(f exitFamily, out string) []string {
	nets := append([]string{}, f.private...)
	for _, line := range strings.Split(out, "\n") {
		words := strings.Fields(line)
		if len(words) == 0 {
			continue
		}
		local := words[0] == "local"
		if local || slices.Contains([]string{"unreachable", "blackhole", "prohibit", "throw", "broadcast", "multicast", "unicast"}, words[0]) {
			words = words[1:]
		}
		if len(words) == 0 || !local && netArg(words, "dev") != n.tun && netArg(words, "scope") != "link" {
			continue
		}
		a, e := netPrefix(words[0])
		if e == nil && a.Bits() > 0 && a == a.Masked() && a.Addr().Is4() == (f.family == "4") {
			nets = append(nets, a.String())
		}
	}
	return netUnique(nets)
}

type exitSpec struct {
	Family, Tool, Source string
	Proxy, Enabled, NAT  bool
	Devices, Excluded    []string
	Table                int
	XKeen                *xkeenRules `json:",omitempty"`
}

func (n *networkRuntime) exitSpecs(choice M) ([]exitSpec, error) {
	var specs []exitSpec
	for _, family := range exitFamilies {
		f := exitSpec{Family: family.family, Tool: family.tool, Source: family.source, Proxy: gs(choice, "kind") == "proxy", Enabled: true, Devices: strList(choice["devices"+family.family])}
		if f.Proxy {
			f.Enabled = n.proxyReady(f.Tool)
		}
		q, e := n.cmd(false, f.Tool, "-t", "nat", "-S")
		f.NAT = e == nil && q.Code == 0
		if gs(choice, "id") == exitXkeenRules {
			var rules *xkeenRules
			if f.Family == "4" && f.NAT && gb(choice, "available") {
				rules = n.xkeenRules(xkeenListening)
			}
			f.bindXkeen(rules)
		} else if !f.Proxy && f.NAT {
			f.Table = netNumber(choice["table"+f.Family])
		}
		f.Excluded, e = n.exitExcluded(family)
		if e != nil {
			return nil, e
		}
		specs = append(specs, f)
	}
	return specs, nil
}
func exitChainMissing(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "No chain/target/match") ||
		strings.Contains(msg, "Couldn't load target `xkeen_force':No such file or directory") ||
		strings.Contains(msg, "Couldn't load target 'xkeen_force':No such file or directory")
}

// Keep the hold in place across an XKeen reload. Never retry a partial
// install until cleanup succeeded and both proxy targets are present again.
func (n *networkRuntime) replaceExitRules(specs []exitSpec) error {
	if err := n.clearExitRules(); err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		err := n.installExit(specs)
		if err == nil {
			return nil
		}
		if cleanup := n.clearExitRules(); cleanup != nil {
			return netFinish(err, cleanup)
		}
		if attempt != 0 || !exitChainMissing(err) || slices.ContainsFunc(specs, func(f exitSpec) bool { return f.XKeen != nil }) {
			return err
		}
		ready := false
		for _, delay := range []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond} {
			time.Sleep(delay)
			ready = !slices.ContainsFunc(specs, func(f exitSpec) bool {
				return f.Proxy && f.Enabled && !n.proxyReady(f.Tool)
			})
			if ready {
				break
			}
		}
		if !ready {
			return err
		}
	}
}

func (n *networkRuntime) syncExit(force bool) (M, error) {
	saved := n.exitCurrent()
	target := gs(saved, "target")
	runtime := n.path("egress-runtime.json")
	old := readJSON(runtime)
	if target == "system" {
		if force || len(old) > 0 {
			if e := n.removeExit(true); e != nil {
				return nil, e
			}
		}
		return M{"active": false, "target": "system"}, nil
	}
	choice, e := n.resolveExit(target, false)
	if e != nil {
		choice = M{"id": target, "kind": "policy", "label": saved["label"]}
	}
	specs, e := n.exitSpecs(choice)
	if e != nil {
		return nil, e
	}
	sum := sha256.Sum256(jsonBytes([]any{choice, specs}))
	fingerprint := hex.EncodeToString(sum[:])
	if !force && gs(old, "fingerprint") == fingerprint {
		alive, e := n.exitReady(specs)
		if e != nil {
			return nil, e
		}
		if alive {
			return old, nil
		}
	}
	if e = n.holdExit(specs, true); e != nil {
		return nil, e
	}
	if e = n.replaceExitRules(specs); e != nil {
		return nil, e
	}
	result := M{"fingerprint": fingerprint, "target": target, "active": true, "ipv6": gb(choice, "ipv6")}
	if target == exitXkeenRules {
		result["active"] = slices.ContainsFunc(specs, func(f exitSpec) bool { return f.XKeen != nil })
		// If XKeen was reloaded during installation, keep the temporary
		// guard until the approved rules are replaced with a blocking set.
		// No fingerprint means the next sync always rechecks the policy.
		if gb(result, "active") {
			now := n.xkeenRules(xkeenListening)
			if now == nil || !slices.ContainsFunc(specs, func(f exitSpec) bool {
				return f.XKeen != nil && netEqual(f.XKeen, now)
			}) {
				for i := range specs {
					specs[i].bindXkeen(nil)
				}
				if e = n.replaceExitRules(specs); e != nil {
					return nil, e
				}
				delete(result, "fingerprint")
				result["active"] = false
			}
		}
	}
	if e = writeJSON(runtime, result); e != nil {
		return nil, e
	}
	if e = n.holdExit(specs, false); e != nil {
		return nil, e
	}
	return result, nil
}
func (n *networkRuntime) changeExit(p M) (M, error) {
	plan, e := n.exitPlan(p)
	if e != nil {
		return nil, e
	}
	option := gm(plan, "choice")
	old := n.exitCurrent()
	record := M{"target": option["id"], "label": option["label"]}
	hookname := filepath.Join(n.hookRoot, exitHook)
	if b, er := os.ReadFile(hookname); er != nil && !os.IsNotExist(er) {
		return nil, er
	} else if er == nil && string(b) != exitHookScript {
		return nil, E("Путь сетевого обработчика уже занят")
	}
	if e = writeJSON(n.path("egress.json"), record); e != nil {
		return nil, e
	}
	applied, e := n.syncExit(true)
	if e == nil {
		e = n.hook(exitHook, exitHookScript, gs(option, "id") != "system")
	}
	if e != nil {
		if back := writeJSON(n.path("egress.json"), old); back != nil {
			return nil, netFinish(e, back)
		}
		_, back := n.syncExit(true)
		return nil, netFinish(e, back)
	}
	if gs(option, "id") == exitXkeenRules && !gb(applied, "active") {
		return M{"target": option["id"], "label": option["label"], "active": false, "message": "XKeen недоступен. Выход временно заблокирован."}, nil
	}
	return M{"target": option["id"], "label": option["label"], "message": "Выход сохранён. Новые соединения используют выбранный путь."}, nil
}
