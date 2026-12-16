package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type exitChain struct{ table, name string }

var exitChains = []exitChain{{"mangle", exitMangle}, {"nat", exitNat}, {"filter", exitFilter}, {"nat", exitXkeenTCP}}

func (n *networkRuntime) exitRules(tool, table, base string) ([][]string, error) {
	args := []string{tool, "-t", table, "-S"}
	if base != "" {
		args = append(args, base)
	}
	out, e := n.output(true, args...)
	if e != nil {
		return nil, e
	}
	var rows [][]string
	for _, l := range strings.Split(out, "\n") {
		if f := netWords(l); len(f) > 0 {
			rows = append(rows, f)
		}
	}
	return rows, nil
}
func (n *networkRuntime) exitAnchors(f exitSpec, table, base string, install bool) (int, [][]string, error) {
	rows, e := n.exitRules(f.Tool, table, base)
	if e != nil {
		return 0, nil, e
	}
	var rules [][]string
	for _, r := range rows {
		if r[0] == "-A" {
			rules = append(rules, r)
		}
	}
	offset := 0
	for _, r := range rules {
		lan := false
		if f.Family == "4" {
			for _, t := range lanTables {
				if t.name == table && t.base == base && slices.Equal(r, []string{"-A", base, "-j", t.head}) {
					lan = true
				}
			}
		}
		if lan || install && base == "FORWARD" && netArg(r, "--comment") == exitTag+"-hold" && netArg(r, "-j") == exitGuard {
			offset++
			continue
		}
		break
	}
	return offset, rules[offset:], nil
}
func (n *networkRuntime) exitAnchor(f exitSpec, table, base string, args []string) error {
	offset, _, e := n.exitAnchors(f, table, base, true)
	if e != nil {
		return e
	}
	cmd := append([]string{f.Tool, "-t", table, "-I", base, strconv.Itoa(offset + 1)}, args...)
	return n.writeCmd(append(cmd, "-m", "comment", "--comment", exitTag)...)
}

type exitRouteRule struct{ priority, table string }

func (n *networkRuntime) exitRouteRules(fam string) ([]exitRouteRule, error) {
	out, e := n.output(true, "ip", "-"+fam, "rule", "show")
	if e != nil {
		return nil, e
	}
	var v []exitRouteRule
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || netArg(f, "iif") != n.tun || strings.ToLower(netArg(f, "fwmark")) != exitMark {
			continue
		}
		prio := strings.TrimSuffix(f[0], ":")
		if prio != "90" && prio != "91" {
			continue
		}
		table := netArg(f, "lookup")
		want := map[string]string{"from": "all", "iif": n.tun, "fwmark": exitMark}
		if prio == "91" {
			want["unreachable"] = ""
		} else if table != "" {
			want["lookup"] = table
		} else {
			return nil, E("Чужое правило использует метку и приоритет выхода")
		}
		// iproute2 may print these selectors in a different order. A rule
		// with additional selectors belongs to someone else even if it uses
		// our mark, interface and priority.
		for i := 1; i < len(f); i++ {
			key := f[i]
			if key == "[detached]" {
				continue
			}
			value, ok := want[key]
			if !ok {
				return nil, E("Чужое правило использует метку и приоритет выхода")
			}
			delete(want, key)
			if value != "" {
				i++
				if i >= len(f) || !strings.EqualFold(f[i], value) {
					return nil, E("Чужое правило использует метку и приоритет выхода")
				}
			}
		}
		if len(want) > 0 {
			return nil, E("Неизвестный формат правила выхода")
		}
		v = append(v, exitRouteRule{prio, table})
	}
	return v, nil
}
func (n *networkRuntime) exitReady(specs []exitSpec) (bool, error) {
	for _, f := range specs {
		checks := []struct {
			table, base string
			targets     []string
		}{{"mangle", "PREROUTING", []string{exitMangle}}, {"filter", "FORWARD", []string{"ACCEPT", exitFilter}}}
		if f.NAT {
			pre := "ACCEPT"
			if f.Proxy {
				pre = exitNat
			} else if f.XKeen != nil {
				pre = exitXkeenTCP
			}
			checks = append(checks, struct {
				table, base string
				targets     []string
			}{"nat", "PREROUTING", []string{pre}})
			if !f.Proxy {
				checks = append(checks, struct {
					table, base string
					targets     []string
				}{"nat", "POSTROUTING", []string{exitNat}})
			}
		}
		for _, c := range checks {
			_, rows, e := n.exitAnchors(f, c.table, c.base, false)
			if e != nil {
				return false, e
			}
			for i, t := range c.targets {
				if i >= len(rows) || netArg(rows[i], "-j") != t || netArg(rows[i], "--comment") != exitTag {
					return false, nil
				}
			}
		}
		routes, e := n.exitRouteRules(f.Family)
		if e != nil {
			return false, e
		}
		guard, table := false, f.Table == 0
		for _, r := range routes {
			if r.priority == "91" {
				guard = true
			}
			if r.priority == "90" && (r.table == strconv.Itoa(f.Table) || f.Table == 254 && r.table == "main") {
				table = true
			}
		}
		if !guard || !table {
			return false, nil
		}
		q, e := n.cmd(false, f.Tool, "-t", "mangle", "-S", exitMangle)
		if e != nil {
			return false, e
		}
		if q.Code != 0 {
			return false, nil
		}
		expected := len(f.Excluded) + 3
		if f.Proxy && f.Enabled || f.XKeen != nil {
			expected++
		}
		count := 0
		for _, l := range strings.Split(q.Stdout, "\n") {
			if strings.HasPrefix(l, "-A ") {
				count++
			}
		}
		if count != expected {
			return false, nil
		}
	}
	return true, nil
}

// Populate the temporary filter guard before attaching it. An orphan from
// an interrupted previous transition is safe to reuse only if no foreign rules reference it.
func (n *networkRuntime) holdExit(specs []exitSpec, enabled bool) error {
	for _, f := range specs {
		rows, e := n.exitRules(f.Tool, "filter", "")
		if e != nil {
			return e
		}
		jump := []string{"-A", "FORWARD", "-i", n.tun, "-s", f.Source, "-m", "comment", "--comment", exitTag + "-hold", "-j", exitGuard}
		exists, hooks := false, 0
		for _, r := range rows {
			if len(r) > 1 && r[0] == "-N" && r[1] == exitGuard {
				exists = true
			}
			if netChainTarget(r) == exitGuard {
				if slices.Equal(r, jump) || netArg(r, "--comment") == exitTag+"-hold" && netArg(r, "-i") == n.tun && netArg(r, "-s") == f.Source && r[1] == "FORWARD" {
					hooks++
				} else {
					return E("Обнаружена чужая ссылка на цепочку выхода")
				}
			}
		}
		if !enabled && !exists {
			continue
		}
		if enabled && exists && hooks > 0 {
			continue
		}
		if enabled {
			if exists {
				e = n.writeCmd(f.Tool, "-t", "filter", "-F", exitGuard)
			} else {
				e = n.writeCmd(f.Tool, "-t", "filter", "-N", exitGuard)
			}
			if e != nil {
				return e
			}
			for _, net := range f.Excluded {
				if e = n.writeCmd(f.Tool, "-t", "filter", "-A", exitGuard, "-d", net, "-j", "RETURN"); e != nil {
					return e
				}
			}
			if e = n.writeCmd(f.Tool, "-t", "filter", "-A", exitGuard, "-j", "REJECT"); e != nil {
				return e
			}
			if e = n.writeCmd(append([]string{f.Tool, "-t", "filter", "-I", "FORWARD", "1"}, jump[2:]...)...); e != nil {
				return e
			}
		} else {
			for i := 0; i < hooks; i++ {
				if e = n.writeCmd(append([]string{f.Tool, "-t", "filter", "-D"}, jump[1:]...)...); e != nil {
					return e
				}
			}
			if e = n.writeCmd(f.Tool, "-t", "filter", "-F", exitGuard); e != nil {
				return e
			}
			if e = n.writeCmd(f.Tool, "-t", "filter", "-X", exitGuard); e != nil {
				return e
			}
		}
	}
	return nil
}
func (n *networkRuntime) clearExitRules() error {
	ownedRoutes := map[string][]exitRouteRule{}
	for _, f := range exitFamilies {
		rows, err := n.exitRouteRules(f.family)
		if err != nil {
			return err
		}
		ownedRoutes[f.family] = rows
	}
	for _, f := range exitFamilies {
		for _, table := range []string{"mangle", "nat", "filter"} {
			// NAT may be absent from IPv6-only kernel configurations.
			q, e := n.cmd(false, f.tool, "-t", table, "-S")
			if e != nil {
				return e
			}
			if q.Code != 0 {
				if table == "nat" {
					continue
				}
				return E("Не удалось прочитать таблицу "+table, 502)
			}
			owned := map[string]bool{}
			for _, pair := range exitChains {
				if pair.table == table {
					owned[pair.name] = true
				}
			}
			existing := map[string]bool{}
			var deletes [][]string
			for _, l := range strings.Split(q.Stdout, "\n") {
				r := netWords(l)
				if len(r) < 2 {
					continue
				}
				if r[0] == "-N" && owned[r[1]] {
					existing[r[1]] = true
				}
				if r[0] != "-A" {
					continue
				}
				if netArg(r, "--comment") == exitTag {
					deletes = append(deletes, r[1:])
					continue
				}
				if owned[netChainTarget(r)] && !owned[r[1]] {
					return E("Обнаружена чужая ссылка на цепочку выхода")
				}
			}
			for _, r := range deletes {
				if e = n.writeCmd(append([]string{f.tool, "-t", table, "-D"}, r...)...); e != nil {
					return e
				}
			}
			for _, verb := range []string{"-F", "-X"} {
				for _, ch := range netSorted(existing) {
					if e = n.writeCmd(f.tool, "-t", table, verb, ch); e != nil {
						return e
					}
				}
			}
		}
		for _, r := range ownedRoutes[f.family] {
			args := []string{"ip", "-" + f.family, "rule", "del", "pref", r.priority, "iif", n.tun, "fwmark", exitMark}
			if r.priority == "91" {
				args = append(args, "unreachable")
			} else {
				args = append(args, "lookup", r.table)
			}
			if e := n.writeCmd(args...); e != nil {
				return e
			}
		}
	}
	return netUnlink(n.path("egress-runtime.json"))
}
func (n *networkRuntime) removeExit(unhook bool) error {
	if e := n.clearExitRules(); e != nil {
		return e
	}
	var specs []exitSpec
	for _, f := range exitFamilies {
		specs = append(specs, exitSpec{Family: f.family, Tool: f.tool, Source: f.source})
	}
	if e := n.holdExit(specs, false); e != nil {
		return e
	}
	if unhook {
		return n.hook(exitHook, exitHookScript, false)
	}
	return nil
}

type exitRule struct {
	table, chain string
	args         []string
	anchor       bool
}

func exitInstallRules(f exitSpec, tun string) []exitRule {
	var rules []exitRule
	add := func(table, chain string, args ...string) { rules = append(rules, exitRule{table, chain, args, false}) }
	jump := func(table, chain string, args ...string) { rules = append(rules, exitRule{table, chain, args, true}) }
	for _, net := range f.Excluded {
		add("mangle", exitMangle, "-d", net, "-j", "RETURN")
	}
	dscp := "62"
	if f.Proxy {
		dscp = "61"
	}
	if f.XKeen != nil {
		// Strip peer-supplied DSCP first. TPROXY must set its own local
		// route mark before we mark packets that return from XKeen.
		add("mangle", exitMangle, "-j", "DSCP", "--set-dscp", "0")
		add("mangle", exitMangle, "-p", "udp", "-j", "xkeen")
	}
	add("mangle", exitMangle, "-j", "MARK", "--set-xmark", "0x5a000000/0xffffffff")
	if f.XKeen == nil {
		add("mangle", exitMangle, "-j", "DSCP", "--set-dscp", dscp)
	}
	if f.Proxy && f.Enabled {
		add("mangle", exitMangle, "-p", "udp", "-j", "xkeen_force")
	}
	add("mangle", exitMangle, "-j", "ACCEPT")
	if f.NAT {
		target := "ACCEPT"
		if f.Proxy {
			target = exitNat
			if f.Enabled {
				add("nat", exitNat, "-p", "tcp", "-j", "xkeen_force")
			}
		} else {
			if f.XKeen != nil {
				target = exitXkeenTCP
				add("nat", exitXkeenTCP, "-p", "tcp", "-j", "xkeen")
				add("nat", exitXkeenTCP, "-j", "ACCEPT")
			}
			for _, dev := range f.Devices {
				add("nat", exitNat, "-o", dev, "-j", "MASQUERADE")
			}
			jump("nat", "POSTROUTING", "-s", f.Source, "-m", "mark", "--mark", exitMark, "-j", exitNat)
		}
		jump("nat", "PREROUTING", "-i", tun, "-s", f.Source, "-m", "mark", "--mark", exitMark, "-j", target)
	}
	if f.XKeen != nil {
		for _, net := range f.Excluded {
			add("filter", exitFilter, "-d", net, "-j", "RETURN")
		}
		add("filter", exitFilter, "-m", "conntrack", "--ctstate", "INVALID,DNAT", "-j", "REJECT")
		for _, match := range f.XKeen.Bypass {
			args := []string{"-o", f.XKeen.WAN, "-m", "mark", "--mark", exitMark}
			args = append(args, match...)
			add("filter", exitFilter, append(args, "-j", "ACCEPT")...)
		}
	} else if !f.Proxy {
		for _, dev := range f.Devices {
			add("filter", exitFilter, "-o", dev, "-j", "ACCEPT")
		}
	}
	add("filter", exitFilter, "-j", "REJECT")
	if f.XKeen != nil {
		// Catch even packets whose original mark was replaced by CONNMARK
		// or TPROXY but which did not reach a local socket.
		jump("filter", "FORWARD", "-i", tun, "-s", f.Source, "-j", exitFilter)
	} else {
		jump("filter", "FORWARD", "-i", tun, "-s", f.Source, "-m", "mark", "--mark", exitMark, "-j", exitFilter)
	}
	jump("filter", "FORWARD", "-o", tun, "-d", f.Source, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
	jump("mangle", "PREROUTING", "-i", tun, "-s", f.Source, "-j", exitMangle)
	return rules
}
func (n *networkRuntime) installExit(specs []exitSpec) error {
	for _, f := range specs {
		if e := n.writeCmd("ip", "-"+f.Family, "rule", "add", "pref", "91", "iif", n.tun, "fwmark", exitMark, "unreachable"); e != nil {
			return e
		}
		if f.Table > 0 {
			if e := n.writeCmd("ip", "-"+f.Family, "rule", "add", "pref", "90", "iif", n.tun, "fwmark", exitMark, "lookup", fmt.Sprint(f.Table)); e != nil {
				return e
			}
		}
		for _, ch := range exitChains {
			if ch.name == exitXkeenTCP && f.XKeen == nil || ch.table == "nat" && !f.NAT {
				continue
			}
			if e := n.writeCmd(f.Tool, "-t", ch.table, "-N", ch.name); e != nil {
				return e
			}
		}
		for _, r := range exitInstallRules(f, n.tun) {
			var e error
			if r.anchor {
				e = n.exitAnchor(f, r.table, r.chain, r.args)
			} else {
				e = n.writeCmd(append([]string{f.Tool, "-t", r.table, "-A", r.chain}, r.args...)...)
			}
			if e != nil {
				return e
			}
		}
	}
	return nil
}
