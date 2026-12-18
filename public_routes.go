package main

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Publish individual public IPv4 prefixes independently of the two exit
// defaults. Never take ownership of pre-existing manual advertisements.
const (
	publicInvalid  = "Укажите до 32 точных доменов, внешних IPv4 или сетей от /24 до /32."
	publicDNS      = "Не удалось безопасно определить внешние IPv4 для всех доменов."
	publicConflict = "Маршрут пересекается с уже объявленной подсетью."
	publicStale    = "Настройки или профиль изменились. Обновите список маршрутов."
	publicUnknown  = "Результат не подтверждён. Сверьте объявленные сети в Tailscale."
	publicManaged  = "Сначала выключите раздачу выбранных маршрутов, чтобы удалить их из общего списка."
	publicWarning  = "Изменятся объявления IPv4. Адреса доменов обновляются автоматически. Один адрес могут использовать несколько сайтов. Проверьте одобрение и доступ на сервере."
)

var publicReserved = []netip.Prefix{
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.31.196.0/24"), netip.MustParsePrefix("192.52.193.0/24"), netip.MustParsePrefix("192.175.48.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
}

func publicPrefix(p netip.Prefix) bool {
	return p.IsValid() && p.Bits() >= 24 && p.Addr().Is4() && p == p.Masked() && p.Addr().IsGlobalUnicast() && !p.Addr().IsPrivate() &&
		!slices.ContainsFunc(lanReserved, p.Overlaps) && !slices.ContainsFunc(publicReserved, p.Overlaps)
}
func publicInputs(raw any) ([]string, error) {
	values, ok := netStrings(raw)
	if !ok || len(values) > 32 {
		return nil, E(publicInvalid)
	}
	out := []string{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if ip, err := netip.ParseAddr(v); err == nil {
			v = ip.String() + "/32"
		}
		if p, err := netip.ParsePrefix(v); err == nil {
			if !publicPrefix(p) {
				return nil, E(publicInvalid)
			}
			v = p.String()
		} else {
			v = siteDomain(v)
			if v == "" {
				return nil, E(publicInvalid)
			}
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

type routeLookup func(context.Context, string, string) ([]netip.Addr, error)

func publicResolve(entries []string, lookup routeLookup) ([]netip.Prefix, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	var found []netip.Prefix
	for _, item := range entries {
		if p, err := netip.ParsePrefix(item); err == nil {
			if !publicPrefix(p) {
				return nil, E(publicInvalid)
			}
			found = append(found, p)
			continue
		}
		if siteDomain(item) != item || item == "" {
			return nil, E(publicInvalid)
		}
		ips, err := lookup(ctx, "ip4", item+".")
		if err != nil || len(ips) == 0 {
			return nil, E(publicDNS, 409)
		}
		for _, ip := range ips {
			p := netip.PrefixFrom(ip.Unmap(), 32)
			if !publicPrefix(p) {
				return nil, E(publicDNS, 409)
			}
			found = append(found, p)
		}
	}
	// Coalesce duplicates and more-specific subnets of a requested network.
	slices.SortFunc(found, func(a, b netip.Prefix) int {
		if a.Bits() != b.Bits() {
			return a.Bits() - b.Bits()
		}
		return a.Addr().Compare(b.Addr())
	})
	out := []netip.Prefix{}
	for _, p := range found {
		if !slices.ContainsFunc(out, p.Overlaps) {
			out = append(out, p)
		}
		if len(out) > 64 {
			return nil, E(publicInvalid)
		}
	}
	return out, nil
}
func publicLive(snap M) []string {
	out := []string{}
	for _, r := range strList(gm(snap, "prefs")["AdvertiseRoutes"]) {
		if !isDefaultRoute(r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}
func publicMerge(live, owned []string, want []netip.Prefix) ([]string, error) {
	return mergeBound(live, owned, want, 64)
}
func mergeBound(live, owned []string, want []netip.Prefix, limit int) ([]string, error) {
	out := []string{}
	for _, r := range live {
		if slices.Contains(owned, r) {
			continue
		}
		prev, err := netip.ParsePrefix(r)
		if err != nil || slices.ContainsFunc(want, prev.Overlaps) {
			return nil, E(publicConflict, 409)
		}
		out = append(out, r)
	}
	for _, p := range want {
		out = append(out, p.String())
	}
	if len(out) > limit {
		return nil, E(publicInvalid)
	}
	slices.Sort(out)
	return out, nil
}

func (s *Service) publicPath(snap M) string {
	return filepath.Join(s.state, "routes-"+lanPeerRealm(snap)+".json")
}
func (s *Service) publicConfig(snap M) (M, error) {
	file := s.publicPath(snap)
	cfg := readJSON(file)
	if len(cfg) == 0 {
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			return nil, E(publicUnknown, 409)
		}
		return M{"entries": []string{}, "owned": []string{}, "enabled": false}, nil
	}
	if gs(cfg, "realm") != lanPeerRealm(snap) {
		return nil, E(publicStale, 409)
	}
	if legacyAuto(cfg) {
		return nil, E(legacyReason, 409)
	}
	if _, err := catalogEntries(cfg); err != nil {
		return nil, E(publicUnknown, 409)
	}
	rows, ok := netStrings(cfg["owned"])
	if !ok || len(rows) > publicationLimit {
		return nil, E(publicUnknown, 409)
	}
	for _, r := range rows {
		p, e := netip.ParsePrefix(r)
		if e != nil || !listPrefix(p) {
			return nil, E(publicUnknown, 409)
		}
	}
	return cfg, nil
}
func (s *Service) publicView(snap M) (M, error) {
	if idOf(gm(snap, "self")) == "" || gs(gm(snap, "prefs"), "ControlURL") == "" || gs(snap, "backend_state") != "Running" {
		return nil, E(publicStale, 409)
	}
	cfg, err := s.publicConfig(snap)
	if err != nil {
		return nil, err
	}
	live := publicLive(snap)
	drift := slices.ContainsFunc(strList(cfg["owned"]), func(r string) bool { return !slices.Contains(live, r) })
	current := readJSON(filepath.Join(s.state, "egress.json"))
	view := M{"revision": policyRevision(M{"realm": lanPeerRealm(snap), "settings": cfg, "prefs": gm(snap, "prefs"), "policy": current}),
		"entries": cfg["entries"], "owned": cfg["owned"], "enabled": gb(cfg, "enabled"), "drift": drift, "pending": cfg["pending"] != nil, "degraded": gb(cfg, "degraded"),
		"accept": gb(gm(snap, "prefs"), "RouteAll"), "lan_required": s.checkLANSettings(M{"accept_routes": false}, snap) != nil}
	view["input_revision"] = policyRevision(M{"realm": lanPeerRealm(snap), "settings": cfg, "prefs": gm(snap, "prefs")})
	view["catalog"] = cfg["catalog"]
	view["live"] = live
	view["dns_missing"] = cfg["missing"]
	s.publicDNS.include(cfg, view)
	s.accessView(snap, view)
	return view, nil
}

func (s *Service) planPublic(p, snap, record, preview M) error {
	entries, err := catalogEntries(p)
	if err != nil {
		return err
	}
	_, catalog := p["catalog"]
	enabled, ok := p["enabled"].(bool)
	if !ok || !catalog && len(p) != 3 || catalog && len(p) != 4 || enabled && len(entries) == 0 {
		return E(publicInvalid)
	}
	view, err := s.publicView(snap)
	if err != nil {
		return err
	}
	if gs(p, "revision") != gs(view, "revision") || !catalog && view["catalog"] != nil {
		return E(publicStale, 409)
	}
	var prefixes []netip.Prefix
	mixed := hasLists(p["catalog"])
	var resolution listResolution
	if enabled {
		if mixed {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			resolution, err = resolveLists(ctx, p["catalog"], net.DefaultResolver.LookupNetIP, false)
			prefixes = resolution.routes
		} else {
			prefixes, err = publicResolve(entries, net.DefaultResolver.LookupNetIP)
		}
		if catalog && err != nil && err.Error() == publicInvalid {
			return E(catalogRoutes)
		}
		if err != nil {
			return err
		}
		if err = s.validatePublicRoutes(snap, prefixes); err != nil {
			return err
		}
	}
	if err = s.publicChangeFor(snap, entries, prefixes, enabled, len(resolution.missing) > 0, record, preview, mixed); err != nil {
		if mixed && err.Error() == publicInvalid {
			return E(listRoutes)
		}
		if catalog && err.Error() == publicInvalid {
			return E(catalogRoutes)
		}
		return err
	}
	if catalog {
		gm(record, "route_after")["catalog"] = p["catalog"]
		if preview != nil {
			preview["catalog"] = p["catalog"]
			preview["changes"] = append(preview["changes"].([]M), M{"name": "Записи и списки", "before": catalogLabels(view["catalog"]), "after": catalogLabels(p["catalog"])})
		}
	}
	if mixed {
		resolution.bind(record, preview)
	}
	return s.previewListPolicies(record, preview)
}
func (s *Service) publicChange(snap M, entries []string, prefixes []netip.Prefix, enabled, degraded bool, record, preview M) error {
	return s.publicChangeFor(snap, entries, prefixes, enabled, degraded, record, preview, false)
}
func (s *Service) publicChangeFor(snap M, entries []string, prefixes []netip.Prefix, enabled, degraded bool, record, preview M, mixed bool) error {
	cfg, err := s.publicConfig(snap)
	if err != nil {
		return err
	}
	live := publicLive(snap)
	old := strList(cfg["owned"])
	if pending := gm(cfg, "pending"); pending != nil {
		if slices.Equal(live, strList(pending["after"])) {
			old = strList(pending["owned"])
		} else if !slices.Equal(live, strList(pending["before"])) {
			return E(publicUnknown, 409)
		}
	}
	limit := 64
	if mixed || hasLists(cfg["catalog"]) {
		limit = publicationLimit
	}
	desired, err := mergeBound(live, old, prefixes, limit)
	if err != nil {
		return err
	}
	owned := []string{}
	for _, p := range prefixes {
		owned = append(owned, p.String())
	}
	slices.Sort(owned)
	record["route_before"] = cfg
	record["route_after"] = M{"realm": lanPeerRealm(snap), "entries": entries, "enabled": enabled, "owned": owned, "degraded": degraded}
	if cfg["catalog"] != nil {
		gm(record, "route_after")["catalog"] = cfg["catalog"]
	}
	record["route_desired"] = desired
	if preview != nil {
		preview["message"] = publicWarning
		preview["changes"] = []M{{"name": "Раздавать маршруты", "before": gb(cfg, "enabled"), "after": enabled}, {"name": "Список адресов и доменов", "before": cfg["entries"], "after": entries}, {"name": "Объявляемые подсети", "before": live, "after": desired}}
	}
	return nil
}

// Store a recovery receipt before the one client write. A timeout is
// reconciled from live prefs, never by blindly issuing a second change.
func (s *Service) applyPublic(record M) (M, error) {
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	cfg, err := s.publicConfig(snap)
	if err != nil {
		return nil, err
	}
	after := gm(record, "route_after")
	if _, err = catalogEntries(after); err != nil {
		return nil, err
	}
	if gs(after, "realm") != lanPeerRealm(snap) || policyRevision(gm(snap, "prefs")) != gs(record, "prefs_revision") || policyRevision(cfg) != policyRevision(gm(record, "route_before")) {
		return nil, E(publicStale, 409)
	}
	if p := gm(record, "params"); p != nil {
		v, e := s.publicView(snap)
		if e != nil || gs(v, "revision") != gs(p, "revision") {
			return nil, E(publicStale, 409)
		}
	}
	var prefixes []netip.Prefix
	for _, r := range strList(after["owned"]) {
		p, e := netip.ParsePrefix(r)
		if e != nil || !listPrefix(p) {
			return nil, E(publicInvalid)
		}
		prefixes = append(prefixes, p)
	}
	if err = s.validatePublicRoutes(snap, prefixes); err != nil {
		return nil, err
	}
	desired := strList(record["route_desired"])
	args, _, err := setArgs(M{"routes": publicList(desired)}, snap)
	if err != nil {
		return nil, err
	}
	file := s.publicPath(snap)
	policyChange, err := s.prepareListPolicies(record)
	if err != nil {
		return nil, err
	}
	if len(args) != 0 {
		cfg = maps.Clone(cfg)
		// Resolve a previous interrupted transaction before writing a fresh receipt.
		if last := gm(cfg, "pending"); last != nil && slices.Equal(strList(last["after"]), publicLive(snap)) {
			cfg["owned"] = last["owned"]
		}
		cfg["realm"] = lanPeerRealm(snap)
		cfg["pending"] = M{"before": publicLive(snap), "after": desired, "owned": after["owned"]}
		if err = writeJSON(file, cfg); err != nil {
			return nil, E(publicUnknown, 502)
		}
	}
	if err = policyChange.apply(); err != nil {
		if len(args) != 0 {
			if e := writeJSON(file, recoveryConfig(record)); e != nil {
				return nil, E(publicUnknown, 502)
			}
		}
		return nil, err
	}
	if len(args) != 0 {
		_, _ = s.ts.run(25*time.Second, true, append([]string{"set"}, args...)...)
		s.ts.invalidate()
		check, e := s.ts.snapshot(true)
		if e == nil && lanPeerRealm(check) == lanPeerRealm(snap) && slices.Equal(publicLive(check), publicLive(snap)) && !slices.Equal(publicLive(snap), desired) {
			if policyChange.rollback() != nil || writeJSON(file, recoveryConfig(record)) != nil {
				return nil, E(publicUnknown, 502)
			}
			return nil, E(publicUnknown, 502)
		}
		if e != nil || lanPeerRealm(check) != lanPeerRealm(snap) || !slices.Equal(publicLive(check), desired) || gb(check, "exit_advertised") != gb(snap, "exit_advertised") || exitSelected(snap) != exitSelected(check) {
			return nil, E(publicUnknown, 502)
		}
	}
	if err = writeJSON(file, after); err != nil || !netEqual(readJSON(file), after) {
		if len(args) == 0 && err != nil {
			_ = policyChange.rollback()
		}
		return nil, E(publicUnknown, 502)
	}
	return M{"saved": true, "count": len(prefixes)}, nil
}

func recoveryConfig(record M) M {
	before := maps.Clone(gm(record, "route_before"))
	if gs(before, "realm") == "" {
		before["realm"] = gs(gm(record, "route_after"), "realm")
	}
	return before
}

func publicList(ss []string) []any {
	l := make([]any, len(ss))
	for i, x := range ss {
		l[i] = x
	}
	return l
}
func (s *Service) protectPublic(p, snap M) error {
	raw, ok := p["routes"]
	if !ok {
		return nil
	}
	cfg, err := s.publicConfig(snap)
	if err != nil {
		return err
	}
	values, ok := netStrings(raw)
	if !ok {
		return E(publicInvalid)
	}
	if cfg["pending"] != nil {
		return E(publicUnknown, 409)
	}
	live := publicLive(snap)
	for _, owned := range strList(cfg["owned"]) {
		if slices.Contains(live, owned) && !slices.Contains(values, owned) {
			return E(publicManaged, 409)
		}
	}
	return nil
}

// Resolve names outside the mutation locks and bind the result to the same
// account, exact live preferences and publication record before committing.
func (s *Service) watchPublic(ctx context.Context) {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	lastFailed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		timer.Reset(time.Minute)
		files, _ := filepath.Glob(filepath.Join(s.state, "routes-*.json"))
		if len(files) == 0 || s.updateActive() {
			continue
		}
		err := s.refreshPublic(ctx)
		if err != nil && !lastFailed {
			s.event("public_routes_check_failed", nil)
		}
		if err == nil && lastFailed {
			s.event("public_routes_check_recovered", nil)
		}
		lastFailed = err != nil
	}
}

func (s *Service) refreshPublic(ctx context.Context) error {
	snap, err := s.ts.snapshot(true)
	if err != nil || gs(snap, "backend_state") != "Running" || !gb(snap, "online") {
		return err
	}
	cfg, err := s.publicConfig(snap)
	if err != nil || !gb(cfg, "enabled") || cfg["pending"] != nil {
		return err
	}
	live := publicLive(snap)
	for _, owned := range strList(cfg["owned"]) {
		if !slices.Contains(live, owned) {
			return E(publicStale, 409)
		}
	}
	entries := strList(cfg["entries"])
	var targets []netip.Prefix
	degraded := false
	deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	lookup := func(_ context.Context, network, name string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(deadline, network, name)
	}
	// DNS failures withdraw only the affected names. A manually withdrawn
	// advertisement, a different account, or an unfinished save stops automation.
	answers := publicAnswers{}
	mixed := hasLists(cfg["catalog"])
	var resolution listResolution
	if mixed {
		catalog, expanded := s.learnedCatalog(cfg, listScope(cfg, s.listReaders(snap)))
		resolution, err = resolveLists(deadline, catalog, lookup, true)
		// Optional discoveries must not evict configured lists or bypass limits.
		if expanded && (err != nil || len(resolution.routes)+len(live)-len(strList(cfg["owned"])) > publicationLimit) {
			resolution, err = resolveLists(deadline, cfg["catalog"], lookup, true)
		}
		if err != nil {
			return err
		}
		if expanded {
			resolution.missing = slices.DeleteFunc(resolution.missing, func(name string) bool { return !slices.Contains(entries, name) })
			for name, ips := range resolution.answers {
				if len(ips) == 0 && !slices.Contains(entries, name) {
					delete(resolution.answers, name)
				}
			}
		}
		answers = resolution.answers
		targets = resolution.routes
		degraded = len(resolution.missing) > 0
	} else {
		lookup = answers.watch(entries, lookup)
		var healthy []string
		for _, item := range entries {
			items, e := publicResolve([]string{item}, lookup)
			if e != nil {
				degraded = true
				continue
			}
			for _, p := range items {
				healthy = append(healthy, p.String())
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A shared timeout must not withdraw every name left in the queue.
		if deadline.Err() != nil {
			return deadline.Err()
		}
		targets, err = publicResolve(healthy, lookup)
		if err != nil {
			return err
		}
	}
	r := M{"prefs_revision": policyRevision(gm(snap, "prefs"))}
	if err = s.publicChangeFor(snap, entries, targets, true, degraded, r, nil, mixed); err != nil {
		return err
	}
	if mixed {
		resolution.bind(r, nil)
	}
	if !netEqual(gm(r, "route_before"), cfg) {
		return E(publicStale, 409)
	}
	unchanged := netEqual(gm(r, "route_after"), cfg)
	if unchanged && len(gm(cfg, "policies")) == 0 {
		s.publicDNS.update(cfg, answers)
		return nil
	}
	if !s.jobs.lock.TryLock() {
		return nil
	}
	defer s.jobs.lock.Unlock()
	if !s.profileGate.TryLock() {
		return nil
	}
	defer s.profileGate.Unlock()
	return withOpLock(s.state, func() error {
		if ctx.Err() != nil || s.updateActive() || s.awgPending() || s.checkReboot("public_routes", false) != nil || fileExists(filepath.Join(s.state, "lan-access-pending.json")) {
			return nil
		}
		if unchanged {
			// Check the rules after a router firewall reload, without rewriting
			// the configuration or running tailscale set every minute.
			check, e := s.ts.snapshot(true)
			if e != nil || lanPeerRealm(check) != lanPeerRealm(snap) || policyRevision(gm(check, "prefs")) != gs(r, "prefs_revision") || !netEqual(readJSON(s.publicPath(check)), cfg) {
				return E(publicStale, 409)
			}
			if e = s.validatePublicRoutes(check, targets); e != nil {
				return e
			}
			change, e := s.prepareListPolicies(r)
			if e != nil {
				return e
			}
			if e = change.apply(); e == nil {
				s.publicDNS.update(cfg, answers)
			}
			return e
		}
		_, e := s.applyPublic(r)
		if e == nil {
			s.publicDNS.update(gm(r, "route_after"), answers)
			s.event("public_routes_updated", M{"count": len(targets), "degraded": degraded})
		}
		return e
	})
}
