package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	xkeenImportInvalid = "Не удалось безопасно прочитать конфигурацию XKeen. Проверьте входы, выходы и правила Xray."
	xkeenImportLimit   = "В XKeen больше 512 подходящих адресов. Сократите список для импорта."
)

// Only these results may be returned to the UI. Never return the raw config,
// tags, destinations of outbound servers or errors containing configuration.
type xkeenImport struct {
	Catalog []M      `json:"catalog,omitempty"`
	Entries []string `json:"entries"`
	Skipped int      `json:"skipped"`
	Apex    int      `json:"apex"`
	Rules   int      `json:"rules"`
}

type xkeenInbound struct {
	Tag, Protocol string
	Settings      struct {
		Network        string
		FollowRedirect *bool
	}
}

type xkeenOutbound struct {
	Tag, Protocol string
	Settings      struct{ InboundTag string }
}
type xkeenBalancer struct {
	Tag, FallbackTag string
	Selector         []string
	Strategy         struct{ Type string }
}

// Xray permits #, // and /* */ comments. Preserve quoted strings verbatim,
// including escapes, URLs and fragments. Leave whitespace between tokens.
func xkeenJSON(data []byte, target any) bool {
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	quoted := false
	for i := 0; i < len(data); i++ {
		if quoted {
			switch data[i] {
			case '\\':
				i++
			case '"':
				quoted = false
			}
			continue
		}
		switch {
		case data[i] == '"':
			quoted = true
		case data[i] == '#' || bytes.HasPrefix(data[i:], []byte("//")):
			for i < len(data) && data[i] != '\n' && data[i] != '\r' {
				data[i] = ' '
				i++
			}
		case bytes.HasPrefix(data[i:], []byte("/*")):
			end := bytes.Index(data[i+2:], []byte("*/"))
			if end < 0 {
				return false
			}
			for j := i; j < i+end+4; j++ {
				data[j] = ' '
			}
			i += end + 3
		}
	}
	return json.Unmarshal(data, target) == nil
}

// dir comes from the service, never from an HTTP parameter. Restrict reads
// to three bounded regular files and reject changes during the snapshot.
func readXkeenImport(dir string) (xkeenImport, error) {
	bad := E(xkeenImportInvalid, 409)
	fi, err := os.Lstat(dir)
	if !filepath.IsAbs(dir) || err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return xkeenImport{}, bad
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return xkeenImport{}, bad
	}
	defer root.Close()
	var in struct{ Inbounds []xkeenInbound }
	var out struct{ Outbounds []xkeenOutbound }
	var routes struct {
		Routing struct {
			Rules     []M
			Balancers []xkeenBalancer
		}
	}
	const maxBytes = 1 << 20
	files := []struct {
		name string
		dst  any
		info os.FileInfo
	}{
		{"03_inbounds.json", &in, nil},
		{"04_outbounds.json", &out, nil},
		{"05_routing.json", &routes, nil},
	}
	for i, file := range files {
		info, err := root.Lstat(file.name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
			return xkeenImport{}, bad
		}
		files[i].info = info
	}
	for _, file := range files {
		f, err := root.Open(file.name)
		if err != nil {
			return xkeenImport{}, bad
		}
		info, err := f.Stat()
		if err != nil || !os.SameFile(info, file.info) {
			f.Close()
			return xkeenImport{}, bad
		}
		data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		f.Close()
		if err != nil || int64(len(data)) != file.info.Size() || !xkeenJSON(data, file.dst) {
			return xkeenImport{}, bad
		}
	}
	for _, file := range files {
		info, err := root.Lstat(file.name)
		if err != nil || !os.SameFile(info, file.info) || info.Size() != file.info.Size() || !info.ModTime().Equal(file.info.ModTime()) {
			return xkeenImport{}, bad
		}
	}
	needed := map[string]string{"redirect": "tcp", "tproxy": "udp"}
	for _, b := range in.Inbounds {
		if b.Tag != "redirect" && b.Tag != "tproxy" {
			continue
		}
		nw := b.Settings.Network
		if needed[b.Tag] == "" || (b.Protocol != "tunnel" && b.Protocol != "dokodemo-door") ||
			(b.Settings.FollowRedirect != nil && !*b.Settings.FollowRedirect) ||
			(nw != "" && nw != needed[b.Tag] && !xkeenBothNetworks(nw)) {
			return xkeenImport{}, bad
		}
		delete(needed, b.Tag)
	}
	if len(needed) != 0 || routes.Routing.Rules == nil {
		return xkeenImport{}, bad
	}
	return xkeenImportRules(filepath.Join(filepath.Dir(filepath.Clean(dir)), "dat"), routes.Routing.Rules, in.Inbounds, out.Outbounds, routes.Routing.Balancers)
}

func xkeenBothNetworks(s string) bool {
	a, b, ok := strings.Cut(s, ",")
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	return ok && ((a == "tcp" && b == "udp") || (a == "udp" && b == "tcp"))
}

func xkeenProxy(b xkeenOutbound) bool {
	switch strings.ToLower(b.Tag) {
	case "direct", "block", "blackhole", "loopback", "freedom":
		return false
	}
	switch b.Protocol {
	case "vless", "vmess", "trojan", "shadowsocks", "wireguard", "socks", "http", "hysteria", "masque":
		return true
	}
	return false
}

// Xray selectors match tag prefixes. Every selected target must be a proxy.
// Loopback and blackhole are considered separately and only as fallbacks.
func xkeenHasPrefix(tags []string, prefix string) bool {
	i, _ := slices.BinarySearch(tags, prefix)
	return i < len(tags) && strings.HasPrefix(tags[i], prefix)
}

func xkeenSelectors(b xkeenBalancer, allowed, denied []string, firstProxy bool) bool {
	if len(b.Selector) == 0 {
		return false
	}
	switch strings.ToLower(b.Strategy.Type) {
	case "", "random", "roundrobin":
	case "leastping", "leastload":
		if b.FallbackTag == "" && !firstProxy {
			return false
		}
	default:
		return false
	}
	for _, prefix := range b.Selector {
		if prefix == "" || !xkeenHasPrefix(allowed, prefix) || xkeenHasPrefix(denied, prefix) {
			return false
		}
	}
	return true
}

// A loopback re-enters Xray routing with settings.inboundTag. Accept only
// a unique, unconditional handoff to another balancer, without colliding
// with actual inbounds. Earlier destination exceptions are handled in order
// by xkeenImportRules. An earlier unscoped catch-all hides later handoffs.
func xkeenLoopTargets(rules []M, inbounds []xkeenInbound) map[string]string {
	targets := map[string]string{"": ""}
	for _, in := range inbounds {
		targets[in.Tag] = ""
	}
	covered := false
	for _, rule := range rules {
		tags, valid := netStrings(rule["inboundTag"])
		if !valid || len(tags) == 0 {
			_, domain := rule["domain"]
			_, ip := rule["ip"]
			_, all := xkeenScope(rule)
			if !domain && !ip && all {
				covered = true
			}
			continue
		}
		simple := !covered && len(tags) == 1
		for key, val := range rule {
			switch key {
			case "type":
				simple = simple && val == "field"
			case "ruleTag", "inboundTag", "balancerTag":
			default:
				simple = false
			}
		}
		for _, tag := range tags {
			if _, seen := targets[tag]; seen || !simple {
				targets[tag] = ""
			} else {
				targets[tag] = gs(rule, "balancerTag")
			}
		}
	}
	return targets
}

// Each valid balancer has exactly one fallback path. Bound the walk, reject
// cycles and require an explicit proxy or a terminal drop after a loopback.
func xkeenFallbackOK(tag string, fallbacks map[string]string, out map[string]xkeenOutbound, loops map[string]string) bool {
	seen := map[string]bool{}
	for hops := 0; hops <= 8; hops++ {
		fallback, ok := fallbacks[tag]
		if !ok || tag == "" || seen[tag] {
			return false
		}
		seen[tag] = true
		if fallback == "" {
			return hops == 0
		}
		target := out[fallback]
		if target.Protocol != "loopback" {
			return target.Protocol == "blackhole" || xkeenProxy(target)
		}
		tag = loops[target.Settings.InboundTag]
	}
	return false
}

// Match both ordinary transparent inputs, regardless of optional extra
// inbounds. Restrictions by source, port, user, protocol, etc. cannot be
// expressed as a Tailscale route. ruleTag is just a label.
func xkeenScope(rule M) (relevant, unconditional bool) {
	unconditional = true
	for key, val := range rule {
		switch key {
		case "type":
			if val != "field" {
				unconditional = false
			}
		case "inboundTag":
			tags, valid := netStrings(val)
			tcp, udp := slices.Contains(tags, "redirect"), slices.Contains(tags, "tproxy")
			if valid && len(tags) > 0 && !tcp && !udp {
				return false, false
			}
			if !tcp || !udp {
				unconditional = false
			}
		case "network":
			if !xkeenBothNetworks(gs(rule, key)) {
				unconditional = false
			}
		case "ruleTag", "ip", "domain", "balancerTag", "outboundTag":
		default:
			unconditional = false
		}
	}
	return true, unconditional
}

// A broad route must not cover an earlier excluded host. Record both
// excluded prefixes (true) and their candidate ancestors (false). This
// bounds the cost of checking each IPv4 route regardless of list length.
type xkeenExclusions map[netip.Prefix]bool

func (e xkeenExclusions) add(p netip.Prefix) {
	e[p.Masked()] = true
	for bits := p.Bits() - 1; bits >= 24; bits-- {
		parent := netip.PrefixFrom(p.Addr(), bits).Masked()
		if _, seen := e[parent]; seen {
			break
		}
		e[parent] = false
	}
}

func (e xkeenExclusions) overlaps(p netip.Prefix) bool {
	if _, seen := e[p]; seen {
		return true
	}
	for bits := p.Bits() - 1; bits >= 0; bits-- {
		if e[netip.PrefixFrom(p.Addr(), bits).Masked()] {
			return true
		}
	}
	return false
}

func xkeenImportRules(datDir string, rules []M, inbounds []xkeenInbound, outputs []xkeenOutbound, balancers []xkeenBalancer) (xkeenImport, error) {
	if len(outputs) == 0 {
		return xkeenImport{}, E(xkeenImportInvalid, 409)
	}
	proxy, balance := map[string]bool{}, map[string]bool{}
	out := map[string]xkeenOutbound{}
	for _, b := range outputs {
		_, dup := proxy[b.Tag]
		proxy[b.Tag] = b.Tag != "" && !dup && xkeenProxy(b)
		if dup {
			b.Protocol = ""
		}
		out[b.Tag] = b
	}
	var allowed, denied []string
	for tag, valid := range proxy {
		if valid {
			allowed = append(allowed, tag)
		} else {
			denied = append(denied, tag)
		}
	}
	slices.Sort(allowed)
	slices.Sort(denied)
	loops := xkeenLoopTargets(rules, inbounds)
	fallbacks := map[string]string{}
	for _, b := range balancers {
		_, dup := balance[b.Tag]
		balance[b.Tag] = false
		if dup || b.Tag == "" || !xkeenSelectors(b, allowed, denied, proxy[outputs[0].Tag]) {
			delete(fallbacks, b.Tag)
			continue
		}
		fallbacks[b.Tag] = b.FallbackTag
	}
	for tag := range fallbacks {
		balance[tag] = xkeenFallbackOK(tag, fallbacks, out, loops)
	}
	result := xkeenImport{Rules: len(rules), Entries: []string{}}
	entries := map[string]bool{} // true for a domain: apex only
	exact, suffix := map[string]bool{}, map[string]bool{}
	excluded := xkeenExclusions{}
	var catalog []xkeenCatalogRule
	covered := false
	for _, r := range rules {
		_, hasDomain := r["domain"]
		_, hasIP := r["ip"]
		domains, validDomains := netStrings(r["domain"])
		ips, validIPs := netStrings(r["ip"])
		if r == nil || hasDomain && !validDomains || hasIP && !validIPs {
			return xkeenImport{}, E(xkeenImportInvalid, 409)
		}
		relevant, unconditional := xkeenScope(r)
		if !relevant || covered {
			result.Skipped += len(domains) + len(ips)
			continue
		}
		if !hasDomain && !hasIP {
			// A preceding port-only rule is not a catch-all.
			covered = unconditional
			continue
		}
		_, hasOut := r["outboundTag"]
		_, hasBal := r["balancerTag"]
		eligible := unconditional && hasDomain != hasIP && hasOut != hasBal &&
			(proxy[gs(r, "outboundTag")] || balance[gs(r, "balancerTag")])
		if len(domains) != 0 {
			catalog = append(catalog, xkeenCatalogRule{domains, eligible})
		}
		for _, token := range domains {
			kind, name, _ := strings.Cut(token, ":")
			normalized := siteDomain(name)
			if (kind != "full" && kind != "domain") || name != strings.TrimSpace(name) || normalized == "" || secretRE.MatchString(normalized) {
				result.Skipped++
				continue
			}
			name = normalized
			if !eligible {
				exact[name] = true
				if kind == "domain" {
					suffix[name] = true
				}
			}
			blocked := exact[name]
			for part := name; part != "" && !blocked; {
				blocked = suffix[part]
				_, part, _ = strings.Cut(part, ".")
			}
			if blocked {
				result.Skipped++
				continue
			}
			if _, seen := entries[name]; !seen || kind == "full" {
				entries[name] = kind == "domain"
			}
			if len(entries) > 512 {
				return xkeenImport{}, E(xkeenImportLimit, 409)
			}
		}
		for _, token := range ips {
			p, err := netip.ParsePrefix(token)
			if err != nil {
				if addr, err := netip.ParseAddr(token); err == nil {
					p = netip.PrefixFrom(addr, 32)
				}
			}
			if !eligible && p.Addr().Is4() {
				excluded.add(p)
			}
			if !eligible || !publicPrefix(p) || excluded.overlaps(p) {
				result.Skipped++
				continue
			}
			entries[p.String()] = false
			if len(entries) > 512 {
				return xkeenImport{}, E(xkeenImportLimit, 409)
			}
		}
	}
	for name, apex := range entries {
		result.Entries = append(result.Entries, name)
		if apex {
			result.Apex++
		}
	}
	slices.Sort(result.Entries)
	result.Catalog = xkeenCatalog(datDir, catalog)
	return result, nil
}
