package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscalekeen/internal/peerfeed"
)

const listChoiceInvalid = "Проверьте выбранные списки. Допускается до восьми источников с фильтром списков."

// A missing filter means all legacy routes from this peer. A missing list
// within an explicit filter MUST grant nothing, including during an outage.
func lanListSelectors(c M, raw any) error {
	rows, ok := raw.(M)
	if !ok {
		return E(listChoiceInvalid)
	}
	if len(rows) == 0 {
		return nil
	}
	wanted := M{}
	total := 0
	sources := map[string]bool{}
	for row, each := range rows {
		filters, ok := each.(M)
		allowed := strList(gm(c, "public_sources")[row])
		if !ok || len(filters) == 0 || len(allowed) == 0 {
			return E(listChoiceInvalid)
		}
		saved := M{}
		for id, value := range filters {
			keys, ok := netStrings(value)
			sources[id] = true
			total += len(keys)
			if !slices.Contains(allowed, id) || !ok || len(keys) == 0 || len(keys) > peerfeed.MaxLists || len(sources) > 8 || total > 2048 {
				return E(listChoiceInvalid)
			}
			for _, k := range keys {
				if !peerfeed.ValidKey(k) {
					return E(listChoiceInvalid)
				}
			}
			slices.Sort(keys)
			saved[id] = slices.Compact(keys)
		}
		wanted[row] = saved
	}
	c["public_lists"] = wanted
	return nil
}
func selectedKeys(c M) map[string][]string {
	wanted := map[string][]string{}
	for row := range gm(c, "public_lists") {
		for peer, raw := range gm(gm(c, "public_lists"), row) {
			wanted[peer] = append(wanted[peer], strList(raw)...)
		}
	}
	for id, keys := range wanted {
		slices.Sort(keys)
		wanted[id] = slices.Compact(keys)
	}
	return wanted
}

type catalogLookup func(ctx context.Context, id string) ([]peerfeed.List, error)

func querySelections(ctx context.Context, wanted map[string][]string, lookup catalogLookup) map[string][]peerfeed.List {
	results := map[string][]peerfeed.List{}
	if len(wanted) > 8 {
		return results
	}
	ctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	defer cancel()
	var wg sync.WaitGroup
	var mu sync.Mutex
	for id := range wanted {
		wg.Go(func() {
			lists, e := lookup(ctx, id)
			if e != nil {
				return
			}
			mu.Lock()
			results[id] = lists
			mu.Unlock()
		})
	}
	wg.Wait()
	return results
}

func listRouteKey(id, key string) string { return "@" + id + ":" + key }
func namedPublicRoute(raw string) bool {
	p, e := netip.ParsePrefix(raw)
	return e == nil && listPrefix(p)
}

// Derive named grants separately from the legacy /24 paths. A second
// client selecting the same host without a list keeps its previous scope.
func lanListRoutes(c, out M, owners map[netip.Prefix]string, excluded []netip.Prefix, manual []string, lookup catalogLookup) {
	wanted := selectedKeys(c)
	if len(wanted) == 0 || lookup == nil {
		return
	}
	catalogs := querySelections(context.Background(), wanted, lookup)
	used := map[string]bool{}
	for _, v := range manual {
		used[v] = true
	}
	for row := range gm(c, "grants") {
		view := M{}
		for k, v := range c {
			view[k] = v
		}
		view["peer_routes"] = out
		for _, v := range lanPeerDestinations(view, row) {
			used[v] = true
		}
	}
	for _, id := range netSorted(wanted) {
		owned := []string{}
		for p, owner := range owners {
			if owner != id || !listPrefix(p) || slices.ContainsFunc(excluded, p.Overlaps) {
				continue
			}
			conflict := false
			for q, other := range owners {
				if other != owner && q.Overlaps(p) {
					conflict = true
					break
				}
			}
			if !conflict {
				owned = append(owned, p.String())
			}
		}
		for _, key := range wanted[id] {
			dst := listRouteKey(id, key)
			approved := peerfeed.Intersect(catalogs[id], []string{key}, owned, listPrefix)
			grant := []string{}
			for _, raw := range netPrefixSort(approved) {
				if len(used) >= 64 && !used[raw] {
					continue
				}
				p, _ := netip.ParsePrefix(raw)
				if slices.ContainsFunc(manual, func(v string) bool { q, _ := netPrefix(v); return p != q && p.Overlaps(q) }) {
					continue
				}
				used[raw] = true
				grant = append(grant, raw)
			}
			out[dst] = grant
		}
	}
}
func lanSelectedGrants(c M) map[string]bool {
	m := map[string]bool{}
	for id, keys := range selectedKeys(c) {
		for _, key := range keys {
			for _, r := range strList(gm(c, "peer_routes")[listRouteKey(id, key)]) {
				if namedPublicRoute(r) {
					m[r] = true
				}
			}
		}
	}
	return m
}
func coveringListRoute(dst string, live map[string]bool) bool {
	if strings.Contains(dst, ":") {
		return false
	}
	p, err := netip.ParsePrefix(dst)
	if err != nil || !listPrefix(p) {
		return false
	}
	for raw := range live {
		q, e := netip.ParsePrefix(raw)
		if e == nil && listPrefix(q) && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func listFilterLabels(c M, row string) []string {
	labels := []string{}
	for id, keys := range gm(gm(c, "public_lists"), row) {
		for _, k := range strList(keys) {
			if peerfeed.ValidKey(k) {
				labels = append(labels, id+" · "+k[:6])
			}
		}
	}
	slices.Sort(labels)
	return labels
}
