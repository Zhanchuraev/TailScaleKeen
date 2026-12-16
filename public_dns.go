package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// This is an observation of the normal periodic refresh, never an extra
// resolver request. No server, peer or proxy names are exported. Only names
// already in the active publication can be reported to its owner.
type publicationDNS struct {
	mu       sync.Mutex
	revision string
	at       time.Time
	checked  int
	missing  []string
}

type publicAnswers map[string]bool

func (observed publicAnswers) watch(active []string, lookup routeLookup) routeLookup {
	return func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		ips, e := lookup(ctx, network, name)
		host := strings.TrimSuffix(name, ".")
		if network == "ip4" && slices.Contains(active, host) && host != "" && siteDomain(host) == host {
			observed[host] = e == nil && len(ips) > 0 && !slices.ContainsFunc(ips, func(ip netip.Addr) bool {
				return !publicPrefix(netip.PrefixFrom(ip.Unmap(), 32))
			})
		}
		return ips, e
	}
}

func (d *publicationDNS) update(cfg M, answers publicAnswers) {
	missing := []string{}
	for name, ok := range answers {
		if !ok {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.at = time.Now()
	d.revision = policyRevision(cfg)
	d.checked = len(answers)
	d.missing = missing
}

func (d *publicationDNS) include(cfg, view M) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.checked == 0 || time.Since(d.at) > 150*time.Second || d.revision != policyRevision(cfg) {
		return
	}
	view["dns_checked"] = d.checked
	view["dns_missing"] = slices.Clone(d.missing)
}
