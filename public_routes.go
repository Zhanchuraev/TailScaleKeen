package main

import (
	"context"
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
	publicInvalid      = "Укажите до 32 точных доменов, внешних IPv4 или сетей от /24 до /32."
	publicXkeenPartial = "Для части имён XKeen нет подходящих IPv4. Проверьте итоговые сети и доступ на сервере. Когда DNS снова ответит, панель автоматически добавит новые адреса. Один IP могут использовать несколько сайтов."
	publicDNS          = "Не удалось безопасно определить внешние IPv4 для всех доменов."
	publicConflict     = "Маршрут пересекается с уже объявленной подсетью."
	publicStale        = "Настройки или профиль изменились. Обновите список маршрутов."
	publicUnknown      = "Результат не подтверждён. Сверьте объявленные сети в Tailscale."
	publicManaged      = "Сначала выключите раздачу выбранных маршрутов, чтобы удалить их из общего списка."
	publicWarning      = "Изменятся объявления IPv4. Адреса доменов обновляются автоматически. Один адрес могут использовать несколько сайтов. Проверьте одобрение и доступ на сервере."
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
	return publicInputsMax(raw, 32)
}
func publicInputsMax(raw any, maxEntries int) ([]string, error) {
	values, ok := netStrings(raw)
	if !ok || len(values) > maxEntries {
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
	return boundedPublicResolve(entries, lookup, 64)
}

func boundedPublicResolve(entries []string, lookup routeLookup, bound int) ([]netip.Prefix, error) {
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
		if len(out) > bound {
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
	if len(out) > 64 {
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
	if _, err := publicInputs(cfg["entries"]); err != nil || !validServiceConfig(cfg) {
		return nil, E(publicUnknown, 409)
	}
	if gb(cfg, "xkeen_auto") && !gb(cfg, "xkeen") {
		return nil, E(publicUnknown, 409)
	}
	if v, exists := cfg["compact"]; exists {
		if _, ok := v.(bool); !ok || cfg["services"] == nil {
			return nil, E(publicUnknown, 409)
		}
	}
	if gb(cfg, "xkeen") {
		if saved, err := publicInputsMax(cfg["xkeen_saved"], xkeenInputLimit(cfg)); err != nil || len(saved) == 0 || !slices.Equal(saved, strList(cfg["xkeen_saved"])) {
			return nil, E(publicUnknown, 409)
		}
	}
	rows, ok := netStrings(cfg["owned"])
	if !ok || len(rows) > 64 {
		return nil, E(publicUnknown, 409)
	}
	for _, r := range rows {
		p, e := netip.ParsePrefix(r)
		if e != nil || !publicPrefix(p) {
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
	imp := s.xkeenImportView()
	rev := policyRevision(M{"import": imp, "realm": lanPeerRealm(snap), "settings": cfg, "prefs": gm(snap, "prefs"), "policy": current})
	catalog := imp["catalog"]
	delete(imp, "catalog")
	v := M{"catalog": catalog, "service_ready": gb(imp, "service_ready"), "xkeen_import": imp, "xkeen": gb(cfg, "xkeen"), "xkeen_auto": gb(cfg, "xkeen_auto"), "xkeen_saved": append([]string{}, strList(cfg["xkeen_saved"])...), "revision": rev,
		"entries": cfg["entries"], "owned": cfg["owned"], "enabled": gb(cfg, "enabled"), "drift": drift, "pending": cfg["pending"] != nil, "degraded": gb(cfg, "degraded"),
		"accept": gb(gm(snap, "prefs"), "RouteAll"), "lan_required": s.checkLANSettings(M{"accept_routes": false}, snap) != nil}
	for k, x := range serviceFields(cfg) {
		v[k] = x
	}
	managed := strList(cfg["owned"])
	combined, err := compactPublic(managed)
	if err != nil {
		return nil, E(publicUnknown, 409)
	}
	v["compact"] = gb(cfg, "compact")
	v["available_slots"] = publicSlots(live, managed)
	v["candidate_count"] = len(managed) - len(combined)
	if !gb(cfg, "xkeen") {
		pausedXkeen(v, cfg)
	}
	s.publicDNS.include(cfg, v)
	return v, nil
}

func (s *Service) planPublic(p, snap, record, preview M) error {
	entries, err := publicInputs(p["entries"])
	enabled, ok := p["enabled"].(bool)
	if err != nil || !ok {
		return E(publicInvalid)
	}
	view, err := s.publicView(snap)
	if err != nil {
		return err
	}
	if gs(p, "revision") != gs(view, "revision") {
		return E(publicStale, 409)
	}
	base, err := compactParams(p, view)
	if err != nil {
		return err
	}
	selected, err := selectedServices(base, view)
	if err != nil {
		return err
	}
	legacy := base
	if selected != nil {
		legacy = pick(p, []string{"revision", "entries", "enabled", "xkeen", "xkeen_auto"})
		selected["compact"] = gb(p, "compact")
	}
	if enabled && len(entries) == 0 && len(strList(selected["services"])) == 0 {
		return E(publicInvalid)
	}
	requested := pick(view, []string{"xkeen", "xkeen_import"})
	requested["compact"] = gb(p, "compact")
	settings, err := publicationSettings(legacy, requested)
	if err != nil {
		return err
	}
	inputs, err := publicationInputs(entries, enabled, settings)
	if err != nil {
		return err
	}
	var prefixes []netip.Prefix
	partial := false
	if gb(p, "compact") && gb(settings, "xkeen") {
		prefixes, partial, err = compactImport(context.Background(), snap, entries, enabled, inputs, strList(view["owned"]), net.DefaultResolver.LookupNetIP, false)
	} else if enabled && selected != nil && !gb(settings, "xkeen") {
		selected["owned"] = view["owned"]
		prefixes, partial, err = selectedTargets(context.Background(), snap, entries, strList(selected["service_entries"]), selected, net.DefaultResolver.LookupNetIP, false)
	} else if len(inputs) > 0 {
		prefixes, partial, err = previewPublication(inputs, entries, enabled, net.DefaultResolver.LookupNetIP)
	}
	if err != nil {
		return err
	}
	if err = s.validatePublicRoutes(snap, prefixes); err != nil {
		return err
	}
	if err = s.publicChange(snap, entries, prefixes, enabled, partial, record, preview); err != nil {
		return err
	}
	previewXkeen(view, settings, record, preview)
	previewServices(view, selected, record, preview)
	previewCompact(p, view, record, preview)
	pausedXkeen(gm(record, "route_after"), view)
	if partial && selected != nil && (!gb(settings, "xkeen") || gb(p, "compact")) {
		preview["message"] = servicePartial
	} else if partial {
		preview["message"] = publicXkeenPartial
	}
	return nil
}
func (s *Service) publicChange(snap M, entries []string, prefixes []netip.Prefix, enabled, degraded bool, record, preview M) error {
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
	desired, err := publicMerge(live, old, prefixes)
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
	if gs(after, "realm") != lanPeerRealm(snap) || policyRevision(gm(snap, "prefs")) != gs(record, "prefs_revision") || policyRevision(cfg) != policyRevision(gm(record, "route_before")) {
		return nil, E(publicStale, 409)
	}
	if rev := gs(record, "xkeen_revision"); rev != "" && rev != policyRevision(s.xkeenImportView()) {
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
		if e != nil || !publicPrefix(p) {
			return nil, E(publicInvalid)
		}
		prefixes = append(prefixes, p)
	}
	if after["services"] != nil && (!gb(after, "xkeen") || gb(after, "compact")) && len(prefixes) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
		defer cancel()
		requiresImport := gb(after, "xkeen") && !gb(record, "manual_refresh")
		guard, e := serviceGuards(ctx, snap, requiresImport || len(strList(after["services"])) > 0, net.DefaultResolver.LookupNetIP)
		if e != nil {
			return nil, e
		}
		guard = append(guard, exclusionNetworks(after)...)
		for _, p := range prefixes {
			if slices.ContainsFunc(guard, p.Overlaps) {
				return nil, E(serviceConflict, 409)
			}
		}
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
	if len(args) != 0 {
		// Resolve a previous interrupted transaction before writing a fresh receipt.
		if last := gm(cfg, "pending"); last != nil && slices.Equal(strList(last["after"]), publicLive(snap)) {
			cfg["owned"] = last["owned"]
		}
		cfg["realm"] = lanPeerRealm(snap)
		cfg["pending"] = M{"selected": gb(after, "enabled") && len(strList(after["services"])) > 0 || gb(gm(cfg, "pending"), "selected"), "before": publicLive(snap), "after": desired, "owned": after["owned"], "xkeen": gb(after, "xkeen") || gb(gm(cfg, "pending"), "xkeen")}
		if err = writeJSON(file, cfg); err != nil {
			return nil, E(publicUnknown, 502)
		}
		_, _ = s.ts.run(25*time.Second, true, append([]string{"set"}, args...)...)
		s.ts.invalidate()
		check, e := s.ts.snapshot(true)
		if e != nil || lanPeerRealm(check) != lanPeerRealm(snap) || !slices.Equal(publicLive(check), desired) || gb(check, "exit_advertised") != gb(snap, "exit_advertised") || exitSelected(snap) != exitSelected(check) {
			return nil, E(publicUnknown, 502)
		}
	}
	if err = writeJSON(file, after); err != nil || !netEqual(readJSON(file), after) {
		return nil, E(publicUnknown, 502)
	}
	return M{"saved": true, "count": len(prefixes)}, nil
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
	if spec, enabled, err := siteLoad(s.sitePath()); err != nil {
		return err
	} else if enabled && spec.Mode == "share" && spec.Realm == lanPeerRealm(snap) && slices.Contains(live, sitePool) && !slices.Contains(values, sitePool) {
		return E("Сначала отключите сервисы по доменам в разделе XKeen.", 409)
	}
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
	if err != nil || (!gb(cfg, "enabled") && !gb(cfg, "xkeen")) || cfg["pending"] != nil {
		return err
	}
	live := publicLive(snap)
	for _, owned := range strList(cfg["owned"]) {
		if !slices.Contains(live, owned) {
			return E(publicStale, 409)
		}
	}
	entries := strList(cfg["entries"])
	var imp M
	if gb(cfg, "xkeen") || len(strList(cfg["services"])) > 0 {
		imp, err = stableServiceImport(ctx, cfg, s.xkeenImportView, []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second})
		if err != nil {
			return err
		}
	}
	inputs, settings, degraded := refreshPublication(cfg, imp)
	answers := publicAnswers{}
	observed := answers.watch(inputs, net.DefaultResolver.LookupNetIP)
	deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	lookup := func(_ context.Context, network, name string) ([]netip.Addr, error) {
		return observed(deadline, network, name)
	}
	// DNS failures withdraw only the affected names. A manually withdrawn
	// advertisement, a different account, or an unfinished save stops automation.
	var targets []netip.Prefix
	var dnsIssue bool
	selective := cfg["services"] != nil && !gb(cfg, "xkeen")
	if selective || gb(cfg, "compact") {
		names, changed := selectionNames(cfg, imp)
		degraded = degraded || changed
		if selective {
			exclusions := strList(cfg["exclusions"])
			active := slices.DeleteFunc(append(slices.Clone(entries), names...), func(item string) bool { return slices.Contains(exclusions, item) })
			observed = answers.watch(active, net.DefaultResolver.LookupNetIP)
		}
		resolve := func() ([]netip.Prefix, bool, error) {
			if selective {
				return selectedTargets(ctx, snap, entries, names, cfg, observed, true)
			}
			return compactImport(ctx, snap, entries, gb(cfg, "enabled"), inputs, strList(cfg["owned"]), observed, true)
		}
		targets, dnsIssue, err = resolve()
		if err == nil && dnsIssue && len(targets) < len(strList(cfg["owned"])) {
			// DNS can be briefly unavailable during the same reload. Revalidate
			// every address and exclusion from scratch before withdrawing routes.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
			targets, dnsIssue, err = resolve()
		}
	} else {
		targets, dnsIssue, err = resolvePublication(inputs, nil, lookup)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	degraded = degraded || dnsIssue
	r := M{"prefs_revision": policyRevision(gm(snap, "prefs"))}
	if gb(cfg, "compact") && gb(cfg, "xkeen") && gb(cfg, "enabled") && slices.Equal(inputs, entries) {
		r["manual_refresh"] = true
	}
	if imp != nil {
		r["xkeen_revision"] = policyRevision(imp)
	}
	enabled := gb(cfg, "enabled")
	if err == nil {
		err = s.publicChange(snap, entries, targets, enabled, degraded, r, nil)
	}
	if !selective && !gb(cfg, "compact") && imp != nil && (err != nil || s.validatePublicRoutes(snap, targets) != nil) {
		// Reject the whole imported batch on a collision or overflow.
		degraded = true
		storeXkeenSettings(settings, cfg)
		targets = nil
		if enabled {
			targets, _, err = resolvePublication(entries, nil, lookup)
			if err != nil {
				return err
			}
		}
		err = s.publicChange(snap, entries, targets, enabled, true, r, nil)
	}
	if err != nil {
		return err
	}
	// A manual edit during DNS or netfilter recovery wins even when the
	// selected prefixes (and therefore the client's preferences) did not change.
	if !netEqual(cfg, gm(r, "route_before")) {
		return E(publicStale, 409)
	}
	storeXkeenSettings(gm(r, "route_after"), settings)
	if compact, ok := cfg["compact"].(bool); ok {
		gm(r, "route_after")["compact"] = compact
	}
	if cfg["services"] != nil {
		for k, v := range serviceFields(cfg) {
			gm(r, "route_after")[k] = v
		}
	}
	if netEqual(gm(r, "route_after"), cfg) {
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
		_, e := s.applyPublic(r)
		if e == nil {
			s.publicDNS.update(gm(r, "route_after"), answers)
			s.event("public_routes_updated", M{"count": len(targets), "degraded": degraded})
		}
		return e
	})
}
