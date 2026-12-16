package main

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	exitXkeenRules     = "xkeen-rules"
	exitXkeenTCP       = "TSP_EXIT_TCP"
	exitXkeenNotice    = "XKeen выбирает маршрут для внешних адресов, доступных через этот роутер по Tailscale. Явные исключения XKeen идут через основной выход роутера. IPv6 блокируется. Настройки LAN и самого XKeen не меняются."
	xkeenRouteConflict = "Маршрут пересекается с локальной или удалённой сетью. Проверьте адреса и подсети."
	xkeenRouteUnknown  = "Не удалось проверить маршруты роутера. Обновите список."
)

// Only Hybrid IPv4 is supported. A RETURN from XKeen (including an empty
// chain during a reload) is never by itself permission to forward onto WAN.
// Each permitted packet must also match a verified, explicit destination
// exception in the corresponding TCP or UDP chain.
type xkeenRules struct {
	WAN      string
	Bypass   [][]string
	TCP, UDP uint16
}

var xkeenWAN = regexp.MustCompile(`^(eth|ppp|wwan|usb)[0-9]+(\.[0-9]+)?$`)

func xkeenDefault(raw string) string {
	raw = strings.TrimSpace(raw)
	f := strings.Fields(strings.TrimPrefix(raw, "unicast "))
	if strings.Contains(raw, "\n") || len(f) < 3 || f[0] != "default" || slices.Contains(f, "linkdown") ||
		slices.Contains(f, "nexthop") || slices.Contains(f, "dead") {
		return ""
	}
	dev := netArg(f, "dev")
	if !xkeenWAN.MatchString(dev) || len(dev) > 15 {
		return ""
	}
	return dev
}

// A local socket is necessary, but does not assert remote proxy health.
func xkeenPortOpen(r io.Reader, proto string, port uint16) bool {
	state := "0A"
	if proto == "udp" {
		state = "07"
	}
	s := bufio.NewScanner(r)
	want := fmt.Sprintf("%04X", port)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) < 4 || fields[3] != state {
			continue
		}
		addr, p, ok := strings.Cut(fields[1], ":")
		if ok && p == want && (addr == "00000000" || addr == "00000000000000000000000000000000" || proto == "udp" && addr == "0100007F") {
			return true
		}
	}
	return false
}

func xkeenListening(proto string, port uint16) bool {
	for _, suffix := range []string{"", "6"} {
		f, err := os.Open("/proc/net/" + proto + suffix)
		if err != nil {
			continue
		}
		ready := xkeenPortOpen(f, proto, port)
		f.Close()
		if ready {
			return true
		}
	}
	return false
}

func xkeenPortRange(s string) bool {
	a, b, pair := strings.Cut(s, ":")
	l, err := strconv.ParseUint(a, 10, 16)
	if err != nil || l == 0 {
		return false
	}
	if !pair {
		return true
	}
	h, err := strconv.ParseUint(b, 10, 16)
	return err == nil && h >= l
}

// Rebuild a small allow-list of predicates from parsed values. Do not copy
// command tails, comments, source exemptions, DSCP or connection state.
func xkeenBypass(match []string, proto string) []string {
	rule := []string{"-p", proto}
	for _, canonical := range [][]string{
		{"-m", "set", "--match-set", "geo_exclude", "dst", "-m", "set", "!", "--match-set", "geo_override", "dst"},
		{"-m", "set", "--match-set", "user_exclude", "dst"},
		{"-m", "set", "--match-set", "ext_exclude", "dst"},
	} {
		if slices.Equal(match, canonical) {
			return append(rule, canonical...)
		}
	}
	if len(match) < 2 || match[0] != "-d" {
		return nil
	}
	p, err := netPrefix(match[1])
	if err != nil || !p.Addr().Is4() || p != p.Masked() || p.Bits() == 0 || p.Addr().IsPrivate() ||
		!p.Addr().IsGlobalUnicast() || p.String() == "100.64.0.0/10" || p.String() == "0.0.0.0/8" {
		return nil
	}
	rule = append(rule, "-d", p.String())
	if len(match) == 2 {
		return rule
	}
	if len(match) == 8 && slices.Equal(match[2:7], []string{"-p", proto, "-m", proto, "--dport"}) && xkeenPortRange(match[7]) {
		return append(rule, "-m", proto, "--dport", match[7])
	}
	return nil
}

func xkeenHybrid(rows [][]string, proto string) (uint16, [][]string) {
	var port uint64
	var allowed [][]string
	for _, row := range rows {
		if slices.Equal(row, []string{"-N", "xkeen"}) {
			continue
		}
		if len(row) < 4 || row[0] != "-A" || row[1] != "xkeen" || port != 0 {
			return 0, nil
		}
		r := row[2:]
		if i := slices.Index(r, "--comment"); i >= 0 {
			if i < 2 || i+1 >= len(r) || r[i-2] != "-m" || r[i-1] != "comment" {
				return 0, nil
			}
			r = slices.Concat(r[:i-2], r[i+2:])
		}
		j := slices.Index(r, "-j")
		if j <= 0 || j+1 >= len(r) {
			return 0, nil
		}
		switch r[j+1] {
		case "RETURN":
			if j+2 != len(r) {
				return 0, nil
			}
			if match := xkeenBypass(r[:j], proto); match != nil {
				allowed = append(allowed, match)
				if len(allowed) > 128 {
					return 0, nil
				}
			}
		case "CONNMARK", "MARK":
			if proto != "udp" {
				return 0, nil
			}
		case "REDIRECT", "TPROXY":
			if j != 2 || r[0] != "-p" || r[1] != proto {
				return 0, nil
			}
			var raw string
			if proto == "tcp" && r[j+1] == "REDIRECT" && len(r) == 6 && r[4] == "--to-ports" {
				raw = r[5]
			} else if proto == "udp" && r[j+1] == "TPROXY" && len(r) == 10 && netArg(r, "--on-ip") == "127.0.0.1" {
				mark, mask, ok := strings.Cut(netArg(r, "--tproxy-mark"), "/")
				m, err := strconv.ParseUint(mark, 0, 32)
				if err != nil || m == 0 || m&0xff000000 == 0x5a000000 || !ok || mask != "0xffffffff" {
					return 0, nil
				}
				raw = netArg(r, "--on-port")
			}
			var err error
			port, err = strconv.ParseUint(raw, 10, 16)
			if err != nil || port == 0 {
				return 0, nil
			}
		default:
			return 0, nil
		}
	}
	return uint16(port), allowed
}

func (n *networkRuntime) xkeenRules(listening func(string, uint16) bool) *xkeenRules {
	rules := &xkeenRules{}
	for _, pair := range [][2]string{{"nat", "tcp"}, {"mangle", "udp"}} {
		rows, err := n.exitRules("iptables", pair[0], "xkeen")
		if err != nil {
			return nil
		}
		port, allow := xkeenHybrid(rows, pair[1])
		if port == 0 || !listening(pair[1], port) {
			return nil
		}
		if pair[1] == "tcp" {
			rules.TCP = port
		} else {
			rules.UDP = port
		}
		rules.Bypass = append(rules.Bypass, allow...)
	}
	route, err := n.output(true, "ip", "-4", "route", "show", "table", "main", "default")
	if err != nil {
		return nil
	}
	rules.WAN = xkeenDefault(route)
	if rules.WAN == "" {
		return nil
	}
	return rules
}

func xkeenChoice(rules *xkeenRules) M {
	return M{"id": exitXkeenRules, "kind": exitXkeenRules, "label": "XKeen — по правилам роутера",
		"available": rules != nil, "ipv6": false}
}

func (f *exitSpec) bindXkeen(rules *xkeenRules) {
	f.XKeen = nil
	f.Devices = nil
	f.Table = 0
	f.Enabled = false
	if rules != nil && f.Family == "4" && f.NAT {
		f.XKeen = rules
		f.Enabled = true
		f.Devices = []string{rules.WAN}
		f.Table = 254
	}
}

// Use the very same exclusions as the incoming Tailscale firewall, even when
// the router offers only public subnets and no default route. Never turn a
// local interface, a directly connected destination or a peer into an exit.
func (s *Service) validatePublicRoutes(snap M, prefixes []netip.Prefix) error {
	n := networkRuntime{Service: s, exec: run}
	return n.checkPublicDestinations(snap, prefixes)
}

func (n *networkRuntime) checkPublicDestinations(snap M, prefixes []netip.Prefix) error {
	if len(prefixes) == 0 {
		return nil
	}
	if !netTun.MatchString(n.tun) || snap["peers"] == nil {
		return E(xkeenRouteUnknown, 409)
	}
	for _, p := range prefixes {
		if !p.Addr().Is4() || p != p.Masked() || p.Bits() < 24 || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() {
			return E(xkeenRouteConflict, 409)
		}
	}
	overlaps := func(p netip.Prefix) bool {
		return p.Addr().Is4() && p.Bits() > 0 && slices.ContainsFunc(prefixes, p.Overlaps)
	}
	for _, peer := range nativeMaps(snap["peers"]) {
		for _, key := range []string{"PrimaryRoutes", "AllowedIPs"} {
			if peer[key] == nil {
				continue
			}
			items, ok := netStrings(peer[key])
			if !ok {
				return E(xkeenRouteUnknown, 409)
			}
			for _, raw := range items {
				p, err := netPrefix(raw)
				if err != nil {
					return E(xkeenRouteUnknown, 409)
				}
				if overlaps(p) {
					return E(xkeenRouteConflict, 409)
				}
			}
		}
	}
	addresses, err := n.addresses()
	if err != nil || len(addresses) == 0 {
		return E(xkeenRouteUnknown, 409)
	}
	for _, addr := range addresses {
		if overlaps(addr.addr.Masked()) {
			return E(xkeenRouteConflict, 409)
		}
	}
	raw, err := n.output(true, "ip", "-4", "route", "show", "table", "all")
	if err != nil || strings.TrimSpace(raw) == "" {
		return E(xkeenRouteUnknown, 409)
	}
	for _, cidr := range n.exitNetworks(exitFamilies[0], raw) {
		p, err := netPrefix(cidr)
		if err != nil {
			return E(xkeenRouteUnknown, 409)
		}
		if overlaps(p) {
			return E(xkeenRouteConflict, 409)
		}
	}
	return nil
}
