package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Each rule has an exact owner and is removed by its full arguments.
// No global chain flushes, policy changes, socket mark or default route.
type xkFilterRule struct{ table, chain, args string }

func xkFilterRules(p siteSpec) []xkFilterRule {
	from := "-i " + p.Tun
	if p.Mode == "use" {
		from += " -s " + p.Client + "/32 -m mac --mac-source " + p.MAC
	}
	pool := from + " -d " + sitePool
	rules := []xkFilterRule{
		{"filter", "FORWARD", pool + " -j REJECT"},
		{"mangle", "PREROUTING", pool + " -j ACCEPT"},
		{"nat", "PREROUTING", pool + " -j ACCEPT"},
	}
	dns := from + " -d " + p.Bind + "/32"
	if p.Mode == "share" {
		pool += " -s " + p.Client + "/32"
		dns = from + " -s " + p.Client + "/32 -d " + siteDNS + "/32"
		// The handshake and relay must not enter transparent interception.
		for _, table := range []string{"mangle", "nat"} {
			for _, port := range []string{"18531", "18532"} {
				rules = append(rules, xkFilterRule{table, "PREROUTING", from + " -s " + p.Client + "/32 -d " + p.Bind + "/32 -p tcp --dport " + port + " -j ACCEPT"})
			}
		}
	}
	for _, proto := range []string{"udp", "tcp"} {
		rules = append(rules, xkFilterRule{"nat", "PREROUTING", dns + " -p " + proto + " --dport 53 -j DNAT --to-destination " + p.Bind + ":18553"})
	}
	for _, port := range []string{"80", "443"} {
		rules = append(rules, xkFilterRule{"nat", "PREROUTING", pool + " -p tcp --dport " + port + " -j DNAT --to-destination " + p.Bind + ":18580"})
	}
	return rules
}
func (r xkFilterRule) invoke(action string) (int, error) {
	args := []string{"iptables", "-w", "-t", r.table, action, r.chain}
	if action == "-I" {
		args = append(args, "1")
	}
	args = append(args, "-m", "comment", "--comment", "tailscalekeen-sites-v1")
	result, e := run(append(args, strings.Fields(r.args)...), 3*time.Second, false, "")
	if e != nil {
		return -1, e
	}
	return result.Code, nil
}

func siteFilter(p siteSpec, enable bool) error {
	rules := xkFilterRules(p)
	if !enable {
		slices.Reverse(rules)
	}
	var first error
	for _, r := range rules {
		found, e := r.invoke("-C")
		if e == nil && found == 1 && enable {
			found, e = r.invoke("-I")
		} else if e == nil && found == 0 && !enable {
			found, e = r.invoke("-D")
		} else if e == nil && found == 1 && !enable {
			continue
		}
		if e != nil || found != 0 {
			first = E(fmt.Sprintf("Не удалось проверить правила XKeen (%s/%s).", r.table, r.chain), 502)
			if enable {
				return first
			}
		}
	}
	return first
}
