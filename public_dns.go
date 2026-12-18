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
	mu        sync.Mutex
	revision  string
	at        time.Time
	checked   int
	missing   []string
	addresses map[string][]string
}

type publicAnswers map[string][]string

func (observed publicAnswers) watch(active []string, lookup routeLookup) routeLookup {
	return func(ctx context.Context, network, name string) ([]netip.Addr, error) {
		ips, e := lookup(ctx, network, name)
		host := strings.TrimSuffix(name, ".")
		if network == "ip4" && slices.Contains(active, host) && host != "" && siteDomain(host) == host {
			observed[host] = nil
			if e == nil && len(ips) > 0 && len(ips) <= 64 && !slices.ContainsFunc(ips, func(ip netip.Addr) bool { return !publicPrefix(netip.PrefixFrom(ip.Unmap(), 32)) }) {
				for _, ip := range ips {
					observed[host] = append(observed[host], ip.Unmap().String())
				}
			}
		}
		return ips, e
	}
}

func (d *publicationDNS) update(cfg M, answers publicAnswers) {
	missing := []string{}
	for name, ips := range answers {
		if len(ips) == 0 {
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
	d.addresses = answers
}

// Values are immutable after update. Use a typed snapshot here so the
// internal list publisher never depends on the dashboard's JSON types.
func (d *publicationDNS) forPublication(cfg M) map[string][]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.checked == 0 || time.Since(d.at) > 150*time.Second || d.revision != policyRevision(cfg) {
		return nil
	}
	return d.addresses
}
func (d *publicationDNS) include(cfg, view M) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.checked == 0 || time.Since(d.at) > 150*time.Second || d.revision != policyRevision(cfg) {
		return
	}
	view["dns_checked"] = d.checked
	view["dns_addresses"] = d.addresses
	view["dns_missing"] = slices.Clone(d.missing)
}
