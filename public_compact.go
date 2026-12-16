package main

import (
	"context"
	"net/netip"
	"slices"
)

func compactImport(ctx context.Context, snap M, manual []string, enabled bool, inputs, owned []string, lookup routeLookup, refresh bool) ([]netip.Prefix, bool, error) {
	if len(inputs) == 0 {
		return []netip.Prefix{}, false, nil
	}
	if !enabled {
		manual = nil
	}
	// With the importer unavailable the only remaining inputs may be
	// independently configured manual entries. A missing Xray file must
	// not prevent withdrawal of the old imported destinations.
	if refresh && slices.Equal(inputs, manual) {
		inputs = nil
	}
	cfg := M{"xkeen": true, "compact": true, "owned": owned}
	return selectedTargets(ctx, snap, manual, inputs, cfg, lookup, refresh)
}

// Only merge complete sibling prefixes. Every /24 is an independent tree.
// No cross-owner, manual subnet, exit or missing address enters this set.
func compactPublic(raw []string) ([]netip.Prefix, error) {
	set := make(map[netip.Prefix]struct{}, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil || !publicPrefix(p) {
			return nil, E(publicInvalid)
		}
		set[p] = struct{}{}
	}
	for bits := 32; bits > 24; bits-- {
		for p := range set {
			if p.Bits() != bits {
				continue
			}
			parent := netip.PrefixFrom(p.Addr(), bits-1).Masked()
			if p.Addr() != parent.Addr() {
				continue
			}
			addr := p.Addr().As4()
			addr[3] |= 1 << (32 - bits)
			sibling := netip.PrefixFrom(netip.AddrFrom4(addr), bits)
			if _, ok := set[sibling]; ok {
				delete(set, p)
				delete(set, sibling)
				set[parent] = struct{}{}
			}
		}
	}
	out := make([]netip.Prefix, 0, len(set))
	for p := range set {
		if !coveredPublic(set, p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if a.Bits() != b.Bits() {
			return a.Bits() - b.Bits()
		}
		return a.Addr().Compare(b.Addr())
	})
	return out, nil
}

func coveredPublic(set map[netip.Prefix]struct{}, p netip.Prefix) bool {
	for bits := p.Bits() - 1; bits >= 24; bits-- {
		if _, ok := set[netip.PrefixFrom(p.Addr(), bits).Masked()]; ok {
			return true
		}
	}
	return false
}

// A busy DNS answer must not take all previously working services down.
// Keep only old routes that are still fully covered, never a partial sibling.
func compactTargets(raw, previous []string, limit int, refresh bool) ([]netip.Prefix, bool, error) {
	next, err := compactPublic(raw)
	if err != nil {
		return nil, false, err
	}
	if len(next) <= limit {
		return next, false, nil
	}
	if !refresh {
		return nil, false, E(serviceLimit, 409)
	}
	valid := make(map[netip.Prefix]struct{}, len(next))
	for _, p := range next {
		valid[p] = struct{}{}
	}
	kept := []netip.Prefix{}
	for _, s := range previous {
		p, e := netip.ParsePrefix(s)
		if e != nil || !publicPrefix(p) {
			return nil, false, E(publicInvalid)
		}
		if _, exact := valid[p]; exact || coveredPublic(valid, p) {
			kept = append(kept, p)
		}
	}
	if len(kept) > limit {
		return nil, false, E(serviceLimit, 409)
	}
	return kept, true, nil
}

func publicSlots(live, owned []string) int {
	n := 64
	for _, s := range live {
		if !slices.Contains(owned, s) {
			n--
		}
	}
	return max(0, n)
}

func xkeenInputLimit(cfg M) int {
	if gb(cfg, "compact") {
		return 64
	}
	return 32
}

// Compact is an explicit opt-in. A stale browser must not clear it when
// submitting the old 3, 5 or 8 field request.
func compactParams(p, view M) (M, error) {
	value, exists := p["compact"]
	if !exists {
		if gb(view, "compact") {
			return nil, E(publicStale, 409)
		}
		return p, nil
	}
	if _, ok := value.(bool); !ok || len(p) != 9 {
		return nil, E(serviceInvalid)
	}
	keys := []string{"revision", "entries", "enabled", "xkeen", "xkeen_auto", "services", "exclusions", "limit"}
	for _, k := range keys {
		if _, ok := p[k]; !ok {
			return nil, E(serviceInvalid)
		}
	}
	return pick(p, keys), nil
}

func previewCompact(p, view, record, preview M) {
	if _, present := p["compact"]; !present {
		return
	}
	gm(record, "route_after")["compact"] = gb(p, "compact")
	preview["changes"] = append(preview["changes"].([]M), M{"name": "Объединять соседние адреса", "before": gb(view, "compact"), "after": gb(p, "compact")})
}
