package main

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Use the router's own policy mark for both the packet (RPDB) and connection
// (policy-aware services). No gateway, ip rule, or default route is created.
const listOwnerFile = "publication-policy.json"
const listChain = "TSK_PUB4"
const listTag = "tsk-public-v1"

func listMark(opt M, rules string) (string, error) {
	v, e := strconv.ParseUint(strings.TrimPrefix(gs(opt, "mark"), "0x"), 16, 32)
	if e != nil || v == 0 || !gb(opt, "available") {
		return "", E(listUnavailable, 409)
	}
	mark := fmt.Sprintf("0x%x", v)
	table := strconv.Itoa(netNumber(opt["table4"]))
	lookup, stop := false, false
	for line := range strings.SplitSeq(rules, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[1] != "from" || f[2] != "all" || f[3] != "fwmark" || f[4] != mark {
			continue
		}
		if len(f) == 7 && f[5] == "lookup" && f[6] == table && !stop {
			lookup = true
			continue
		}
		if len(f) == 6 && f[5] == "blackhole" && lookup {
			stop = true
			continue
		}
		return "", E(listUnavailable, 409)
	}
	if !lookup || !stop {
		return "", E(listUnavailable, 409)
	}
	return mark, nil
}

func (n *networkRuntime) listRules(cfg M) ([]string, error) {
	policies := gm(cfg, "policies")
	if len(policies) == 0 {
		return nil, nil
	}
	if !netTun.MatchString(n.tun) || gs(n.exitCurrent(), "target") != "system" {
		return nil, E(listConflict, 409)
	}
	options := map[string]M{}
	for _, option := range n.exitChoices() {
		options[gs(option, "id")] = option
	}
	rules, err := n.output(true, "ip", "-4", "rule", "show")
	if err != nil {
		return nil, E(listUnavailable, 409)
	}
	var body []string
	for _, policy := range netSorted(policies) {
		opt := options[policy]
		if opt == nil || gs(opt, "kind") != "policy" {
			return nil, E(listUnavailable, 409)
		}
		mark, e := listMark(opt, rules)
		if e != nil {
			return nil, e
		}
		addresses, ok := netStrings(policies[policy])
		if !ok || len(addresses) == 0 {
			return nil, E(listUnavailable, 409)
		}
		for _, cidr := range addresses {
			p, e := netip.ParsePrefix(cidr)
			if e != nil || !listPrefix(p) || p.String() != cidr || !slices.Contains(strList(cfg["owned"]), cidr) {
				return nil, E(listFirewall, 409)
			}
			stem := "-A " + listChain + " -d " + cidr + " -m comment --comment " + listTag + " -j "
			body = append(body, stem+"CONNMARK --set-xmark "+mark+"/0xffffffff", stem+"MARK --set-xmark "+mark+"/0xffffffff")
		}
	}
	return body, nil
}

type listChange struct {
	n             *networkRuntime
	before, after []string
	old, next     M
}

func listJump(tun string) string {
	return "-s 100.64.0.0/10 -i " + tun + " -m comment --comment " + listTag + " -j " + listChain
}

func cleanListRule(line string) string {
	line = strings.ReplaceAll(line, "\""+listTag+"\"", listTag)
	if strings.Contains(line, " --set-xmark ") && !strings.Contains(line[strings.LastIndexByte(line, ' ')+1:], "/") {
		line += "/0xffffffff"
	}
	return line
}

// Replace only the named mangle chain in a single --noflush transaction.
// Reject foreign references, duplicate anchors and unrecognised rules.
func listRestore(tun, current string, desired []string, owned bool) (string, []string, error) {
	if !netTun.MatchString(tun) || strings.TrimSpace(current) == "" {
		return "", nil, E(listFirewall, 409)
	}
	var old []string
	jump, chain := false, false
	for line := range strings.SplitSeq(current, "\n") {
		line = cleanListRule(strings.TrimSpace(line))
		if !slices.Contains(strings.Fields(line), listChain) {
			continue
		}
		if !owned {
			return "", nil, E(listFirewall, 409)
		}
		switch {
		case line == "-N "+listChain && !chain:
			chain = true
		case line == "-A PREROUTING "+listJump(tun) && !jump:
			jump = true
		case strings.HasPrefix(line, "-A "+listChain+" ") && strings.Contains(line, " --comment "+listTag+" "):
			old = append(old, line)
		default:
			return "", nil, E(listFirewall, 409)
		}
	}
	if !chain && (jump || len(old) > 0) {
		return "", nil, E(listFirewall, 409)
	}
	if chain == (len(desired) > 0) && jump == chain && slices.Equal(old, desired) {
		return "", old, nil
	}
	lines := []string{"*mangle"}
	if jump {
		lines = append(lines, "-D PREROUTING "+listJump(tun))
	}
	if chain {
		lines = append(lines, "-F "+listChain)
	}
	if len(desired) > 0 {
		if !chain {
			lines = append(lines, ":"+listChain+" - [0:0]")
		}
		lines = append(lines, desired...)
		lines = append(lines, "-I PREROUTING 1 "+listJump(tun))
	} else if chain {
		lines = append(lines, "-X "+listChain)
	}
	return strings.Join(append(lines, "COMMIT", ""), "\n"), old, nil
}

func (s *Service) previewListPolicies(record, preview M) error {
	ch, e := s.prepareListPolicies(record)
	if e != nil {
		return e
	}
	if ch != nil {
		record["policy_digest"] = policyRevision(M{"rules": ch.after})
		if preview != nil {
			preview["message"] = listWarning
		}
	}
	return nil
}

func (s *Service) prepareListPolicies(record M) (*listChange, error) {
	n := &networkRuntime{Service: s, exec: run}
	cfg := gm(record, "route_after")
	marker := n.path(listOwnerFile)
	if len(gm(cfg, "policies")) == 0 && !fileExists(marker) {
		return nil, nil
	}
	prior := readJSON(marker)
	if fileExists(marker) && (gs(prior, "tun") != n.tun || gs(prior, "realm") != gs(cfg, "realm")) {
		return nil, E(listFirewall, 409)
	}
	next := M{"tun": n.tun, "realm": gs(cfg, "realm")}
	body, e := n.listRules(cfg)
	if e != nil {
		return nil, e
	}
	digest := policyRevision(M{"rules": body})
	if expected := gs(record, "policy_digest"); expected != "" && expected != digest {
		return nil, E(listUnavailable, 409)
	}
	current, e := n.output(true, "iptables", "-t", "mangle", "-S")
	if e != nil {
		return nil, E(listFirewall, 409)
	}
	script, old, e := listRestore(n.tun, current, body, len(prior) > 0)
	if e != nil {
		return nil, e
	}
	if len(old) > 0 && gs(prior, "rules") != policyRevision(M{"rules": old}) {
		return nil, E(listFirewall, 409)
	}
	if script == "" && len(body) > 0 {
		return &listChange{n: n, old: prior, next: prior, before: old, after: body}, nil
	}
	if n.restoreLAN(script, true) != nil {
		return nil, E(listFirewall, 409)
	}
	next["rules"] = digest
	return &listChange{n: n, old: prior, next: next, before: old, after: body}, nil
}

func (c *listChange) write(lines []string, receipt M, owned bool) error {
	n := c.n
	file := n.path(listOwnerFile)
	current, err := n.output(true, "iptables", "-t", "mangle", "-S")
	if err != nil {
		return E(listFirewall, 502)
	}
	script, previous, err := listRestore(n.tun, current, lines, owned)
	if err != nil {
		return err
	}
	if len(previous) > 0 && !slices.Equal(previous, c.before) && !slices.Equal(previous, c.after) {
		return E(listFirewall, 409)
	}
	if len(lines) > 0 && !netEqual(readJSON(file), receipt) {
		if err = writeJSON(file, receipt); err != nil {
			return E(listFirewall, 502)
		}
	}
	if script != "" {
		if err = n.restoreLAN(script, false); err != nil {
			return E(listFirewall, 502)
		}
		now, e := n.output(true, "iptables", "-t", "mangle", "-S")
		verify, _, bad := listRestore(n.tun, now, lines, true)
		if e != nil || bad != nil || verify != "" {
			return E(listFirewall, 502)
		}
	}
	if len(lines) == 0 {
		if err = os.Remove(file); err != nil && !os.IsNotExist(err) {
			return E(listFirewall, 502)
		}
	}
	return nil
}
func (c *listChange) apply() error {
	if c == nil {
		return nil
	}
	if e := c.write(c.after, c.next, len(c.old) > 0); e != nil {
		if c.rollback() != nil {
			return E(publicUnknown, 502)
		}
		return e
	}
	return nil
}
func (c *listChange) rollback() error {
	if c == nil {
		return nil
	}
	return c.write(c.before, c.old, true)
}
