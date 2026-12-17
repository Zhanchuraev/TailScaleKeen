package main

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

const (
	listV6          = "IPv6 хранится в списке. Для публикации добавьте домен или публичный IPv4."
	listLimit       = "В правилах можно включить до 1024 разных доменов и IPv4."
	listRoutes      = "После проверки DNS получилось больше 256 маршрутов с учётом локальных сетей. Уменьшите список."
	listOverlap     = "Один адрес попадает под разные политики. Устраните пересечение списков."
	listUnavailable = "Политика списка недоступна или её параметры изменились. Проверьте подключения роутера."
	listConflict    = "Для отдельных политик списков выберите общий выход «Как настроено в роутере»."
	listFirewall    = "Не удалось безопасно применить правила списков. Проверьте политики и сетевой фильтр роутера."
	listWarning     = "Публикуются только IPv4. Проверьте адреса и политики. Общие IP могут затронуть другие сайты."
)

// A named list is a draft until associated with a policy and explicitly enabled.
// Leave the narrow, legacy publicInputs contract unchanged for earlier clients.
func listPrefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() || p.Bits() < 14 || p != p.Masked() {
		return false
	}
	for _, priv := range []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")} {
		if p.Overlaps(priv) {
			return false
		}
	}
	return !slices.ContainsFunc(lanReserved, p.Overlaps) && !slices.ContainsFunc(publicReserved, p.Overlaps) && p.Addr().IsGlobalUnicast()
}

func validListEntry(value string) bool {
	if value == "" {
		return false
	}
	if p, e := netip.ParsePrefix(value); e == nil {
		if p.String() != value || p != p.Masked() {
			return false
		}
		if p.Addr().Is4() {
			return listPrefix(p)
		}
		// IPv6 is stored and exported only. Never feed it to the IPv4 policy engine.
		return p.Bits() >= 24 && netip.MustParsePrefix("2000::/3").Contains(p.Addr()) && !p.Overlaps(netip.MustParsePrefix("2001:db8::/32"))
	}
	return siteDomain(value) == value && !strings.ContainsAny(value, ":/")
}

func hasLists(raw any) bool {
	rows, _ := raw.([]any)
	for _, x := range rows {
		if r, _ := x.(M); r["kind"] == "list" {
			return true
		}
	}
	return false
}

type listResolution struct {
	routes   []netip.Prefix
	byPolicy M
	answers  publicAnswers
	missing  []string
}

// A query is shared by every list containing the name. Never infer all
// subdomains from an A record or expand an address to a wider prefix.
func resolveLists(ctx context.Context, raw any, lookup routeLookup, refresh bool) (listResolution, error) {
	r := listResolution{byPolicy: M{}, answers: publicAnswers{}}
	entries, err := catalogProjection(raw)
	if err != nil {
		return r, err
	}
	names := make([]string, 0, len(entries))
	for _, v := range entries {
		if !strings.Contains(v, "/") {
			names = append(names, v)
		}
	}
	type reply struct {
		ip  []netip.Addr
		err error
	}
	results := make([]reply, len(names))
	var wg sync.WaitGroup
	jobs := make(chan int, len(names))
	for i := range names {
		jobs <- i
	}
	close(jobs)
	for range min(8, len(names)) {
		wg.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				results[i].ip, results[i].err = lookup(ctx, "ip4", names[i]+".")
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return r, E(publicDNS, 409)
	}
	for i, name := range names {
		a := results[i]
		r.answers[name] = nil
		if a.err != nil || len(a.ip) == 0 {
			r.missing = append(r.missing, name)
			continue
		}
		if len(a.ip) > 64 {
			return r, E(publicDNS, 409)
		}
		for _, ip := range a.ip {
			if !publicPrefix(netip.PrefixFrom(ip.Unmap(), 32)) {
				return r, E(publicDNS, 409)
			}
			r.answers[name] = append(r.answers[name], ip.Unmap().String())
		}
	}
	type target struct {
		prefix netip.Prefix
		policy string
	}
	pool := map[netip.Prefix]string{}
	for _, x := range raw.([]any) {
		row := x.(M)
		if !gb(row, "enabled") {
			continue
		}
		policy := gs(row, "policy")
		if policy == "" {
			policy = "system"
		}
		anyValid := false
		for _, entry := range strList(row["entries"]) {
			if strings.Contains(entry, ":") {
				continue
			}
			var ips []netip.Prefix
			if p, e := netip.ParsePrefix(entry); e == nil {
				ips = []netip.Prefix{p}
			} else {
				for _, ip := range r.answers[entry] {
					ips = append(ips, netip.PrefixFrom(netip.MustParseAddr(ip), 32))
				}
			}
			for _, p := range ips {
				if prior, ok := pool[p]; ok && prior != policy {
					return r, E(listOverlap, 409)
				}
				pool[p] = policy
				anyValid = true
			}
		}
		if !refresh && !anyValid {
			return r, E(publicDNS, 409)
		}
	}
	var sorted []target
	for p, pol := range pool {
		sorted = append(sorted, target{p, pol})
	}
	slices.SortFunc(sorted, func(a, b target) int {
		if a.prefix.Bits() != b.prefix.Bits() {
			return a.prefix.Bits() - b.prefix.Bits()
		}
		return a.prefix.Addr().Compare(b.prefix.Addr())
	})
	for _, t := range sorted {
		skip := false
		for _, p := range r.routes {
			if p.Overlaps(t.prefix) {
				if pool[p] != t.policy {
					return r, E(listOverlap, 409)
				}
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		r.routes = append(r.routes, t.prefix)
		if len(r.routes) > publicationLimit {
			return r, E(listRoutes, 409)
		}
		if t.policy != "system" {
			r.byPolicy[t.policy] = append(strList(r.byPolicy[t.policy]), t.prefix.String())
		}
	}
	return r, nil
}

func (r listResolution) bind(record, preview M) {
	after := gm(record, "route_after")
	if len(r.byPolicy) > 0 {
		after["policies"] = r.byPolicy
	}
	if len(r.missing) > 0 {
		after["missing"] = r.missing
	}
	if preview != nil {
		preview["message"] = listWarning
		if len(r.missing) > 0 {
			preview["changes"] = append(preview["changes"].([]M), M{"name": "Без ответа DNS", "before": []string{}, "after": r.missing})
		}
	}
}
