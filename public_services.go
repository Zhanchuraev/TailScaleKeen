package main

import (
	"context"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	serviceInvalid     = "Проверьте выбор сервисов, исключения и лимит маршрутов."
	serviceMissing     = "Список сервисов XKeen изменился. Обновите страницу и проверьте выбор."
	serviceUnavailable = "Для выбранных сервисов нужен работающий выход через XKeen."
	serviceLimit       = "Превышен лимит внешних маршрутов. Сократите список или измените лимит."
	serviceConflict    = "Маршрут затрагивает адрес управления или прокси. Укажите его в исключениях."
	serviceUnknown     = "Не удалось проверить адреса управления. Повторите проверку позже."
	servicePartial     = "Часть адресов пропущена из-за DNS, исключений или защиты соединения. Сверьте итоговый список."
	serviceLocked      = "Сначала отключите выборочную раздачу сервисов XKeen."
	xrayConfigs        = "/opt/etc/xray/configs"
)

// A template never replaces a vanished rule under the same ID. It represents
// only these exact names. No pattern implies a DNS or IP wildcard.
func withServicePresets(items []M) []M {
	out := slices.Clone(items)
	for _, p := range []struct {
		id      string
		entries []string
	}{
		{"youtube", []string{"youtube.com", "www.youtube.com", "youtu.be", "i.ytimg.com", "youtubei.googleapis.com"}},
		{"instagram", []string{"instagram.com", "www.instagram.com", "i.instagram.com"}},
		{"whatsapp", []string{"whatsapp.com", "web.whatsapp.com", "www.whatsapp.com", "wa.me"}},
		{"discord", []string{"discord.com", "discord.gg", "discordapp.com", "discord.media"}},
		{"chatgpt", []string{"chatgpt.com", "auth.openai.com", "api.openai.com"}},
		{"happ", []string{"happ.info", "happ.su"}},
		{"sber", []string{"sber.ru", "sberbank.ru", "online.sberbank.ru"}},
	} {
		if len(out) < 1024 && !slices.ContainsFunc(items, func(v M) bool { return gs(v, "id") == p.id }) {
			out = append(out, M{"id": "preset-" + p.id, "name": xkeenServiceNames[p.id], "entries": p.entries, "geo": false, "preset": true, "skipped": 0})
		}
	}
	return out
}

var serviceID = regexp.MustCompile("^(?:(?:preset-)?(?:youtube|instagram|whatsapp|discord|chatgpt|sber|happ)|[dg]-[a-f0-9]{16})$")

func serviceIDs(v any) ([]string, bool) {
	a, ok := netStrings(v)
	if !ok || len(a) > 32 {
		return nil, false
	}
	for i, s := range a {
		if !serviceID.MatchString(s) || i > 0 && a[i-1] >= s {
			return nil, false
		}
	}
	return a, true
}

func serviceFields(cfg M) M {
	n, ok := nativeInteger(cfg["limit"], 1, 62)
	if !ok {
		n = 32
	}
	result := M{"limit": n}
	for _, key := range []string{"services", "service_entries", "exclusions"} {
		result[key] = append([]string{}, strList(cfg[key])...)
	}
	return result
}
func validServiceConfig(cfg M) bool {
	if cfg["services"] == nil && cfg["service_entries"] == nil && cfg["exclusions"] == nil && cfg["limit"] == nil {
		return true
	}
	ids, ok := serviceIDs(cfg["services"])
	n, okN := nativeInteger(cfg["limit"], 1, 62)
	exc, e := publicInputsMax(cfg["exclusions"], 64)
	names, e2 := publicInputs(cfg["service_entries"])
	if !ok || !okN || e != nil || e2 != nil || !netEqual(exc, cfg["exclusions"]) || !netEqual(names, cfg["service_entries"]) ||
		!slices.IsSorted(names) || len(ids) == 0 != (len(names) == 0) || gb(cfg, "xkeen") && (len(ids) > 0 || len(exc) > 0) {
		return false
	}
	if !gb(cfg, "xkeen") && len(strList(cfg["owned"])) > n {
		return false
	}
	return !slices.ContainsFunc(names, func(s string) bool { return s != siteDomain(s) })
}

func serviceMembers(ids []string, catalog []M) ([]string, bool) {
	var found int
	out := []string{}
	for _, v := range catalog {
		if slices.Contains(ids, gs(v, "id")) && len(strList(v["entries"])) > 0 {
			found++
			out = append(out, strList(v["entries"])...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), found == len(ids)
}

// Bind the exact server-side list to the preview. A stale browser cannot drop
// a user's exceptions, raise their limit, or substitute additional domains.
func selectedServices(p, view M) (M, error) {
	if len(p) != 8 {
		if !netEqual(serviceFields(view), serviceFields(nil)) {
			return nil, E(publicStale, 409)
		}
		return nil, nil
	}
	ids, ok := serviceIDs(p["services"])
	n, okN := nativeInteger(p["limit"], 1, 62)
	exc, e := publicInputsMax(p["exclusions"], 64)
	if !ok || !okN || e != nil || gb(p, "xkeen") && (len(ids) > 0 || len(exc) > 0) {
		return nil, E(serviceInvalid)
	}
	names := []string{}
	if !gb(p, "enabled") && slices.Equal(ids, strList(view["services"])) {
		names = append(names, strList(view["service_entries"])...)
	} else if len(ids) > 0 {
		if !gb(view, "service_ready") {
			return nil, E(serviceUnavailable, 409)
		}
		names, ok = serviceMembers(ids, nativeMaps(view["catalog"]))
		if !ok {
			return nil, E(serviceMissing, 409)
		}
	}
	if len(names) > 32 {
		return nil, E(serviceInvalid)
	}
	return M{"services": ids, "service_entries": names, "exclusions": exc, "limit": n}, nil
}

func previewServices(view, selected, record, preview M) {
	if selected == nil {
		return
	}
	after := gm(record, "route_after")
	for _, field := range [][2]string{{"services", "Сервисы XKeen"}, {"service_entries", "Адреса выбранных сервисов"}, {"exclusions", "Исключения из раздачи"}, {"limit", "Лимит внешних маршрутов"}} {
		key := field[0]
		after[key] = selected[key]
		preview["changes"] = append(preview["changes"].([]M), M{"name": field[1], "before": view[key], "after": selected[key]})
	}
}

func (s *Service) usesSelectedServices() bool {
	files, _ := filepath.Glob(filepath.Join(s.state, "routes-*.json"))
	for _, file := range files {
		cfg := readJSON(file)
		if gb(cfg, "enabled") && len(strList(cfg["services"])) > 0 || gb(gm(cfg, "pending"), "selected") {
			return true
		}
	}
	return false
}

// Only the server uses these connection endpoints. Neither the UI nor the
// publication record receives proxy addresses, tags or outbound credentials.
func outboundNames(dir string, required bool) ([]string, error) {
	bad := E(serviceUnknown, 409)
	fi, err := os.Lstat(dir)
	if !required && os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil, bad
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, bad
	}
	defer root.Close()
	const filename = "04_outbounds.json"
	const bound = 1 << 20
	info, err := root.Lstat(filename)
	if !required && os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > bound {
		return nil, bad
	}
	f, err := root.Open(filename)
	if err != nil {
		return nil, bad
	}
	defer f.Close()
	if i, e := f.Stat(); e != nil || !os.SameFile(info, i) {
		return nil, bad
	}
	data, err := io.ReadAll(io.LimitReader(f, bound+1))
	type endpoint struct{ Address string }
	var doc struct {
		Outbounds []struct {
			Settings struct {
				Vnext, Servers []endpoint
				Address        string
			}
		}
	}
	if err != nil || int64(len(data)) != info.Size() || !xkeenJSON(data, &doc) || len(doc.Outbounds) == 0 {
		return nil, bad
	}
	if i, e := root.Lstat(filename); e != nil || !os.SameFile(info, i) || !info.ModTime().Equal(i.ModTime()) || i.Size() != info.Size() {
		return nil, bad
	}
	names := []string{}
	for _, o := range doc.Outbounds {
		for _, v := range append(append(o.Settings.Vnext, o.Settings.Servers...), endpoint{o.Settings.Address}) {
			if v.Address != "" && !slices.Contains(names, v.Address) {
				names = append(names, v.Address)
			}
			if len(names) > 64 {
				return nil, bad
			}
		}
	}
	return names, nil
}

func protectedEndpoints(ctx context.Context, snap M, servers []string, lookup routeLookup) ([]netip.Prefix, error) {
	control, e := url.Parse(gs(gm(snap, "prefs"), "ControlURL"))
	if e != nil || control.Hostname() == "" {
		return nil, E(serviceUnknown, 409)
	}
	protected := []netip.Prefix{}
	add := func(ip netip.Addr) {
		if p := netip.PrefixFrom(ip.Unmap(), 32); publicPrefix(p) {
			protected = append(protected, p)
		}
	}
	for _, v := range nativeMaps(snap["peers"]) {
		if host, err := netip.ParseAddrPort(gs(v, "CurAddr")); err == nil {
			add(host.Addr())
		}
	}
	for _, name := range append([]string{control.Hostname()}, servers...) {
		if ip, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
			add(ip)
			continue
		}
		if name == "localhost" {
			continue
		}
		domain := siteDomain(name)
		if domain == "" {
			return nil, E(serviceUnknown, 409)
		}
		ips, err := lookup(ctx, "ip4", domain+".")
		if err != nil || len(ips) == 0 {
			return nil, E(serviceUnknown, 409)
		}
		for _, ip := range ips {
			add(ip)
		}
	}
	return protected, nil
}

func serviceGuards(ctx context.Context, snap M, required bool, lookup routeLookup) ([]netip.Prefix, error) {
	names, e := outboundNames(xrayConfigs, required)
	if e != nil {
		return nil, e
	}
	return protectedEndpoints(ctx, snap, names, lookup)
}

// Refresh follows changed IPs but cannot silently authorize a new GeoSite
// name. An oversized result keeps only previously published, still valid IPs.
func selectionNames(cfg, imp M) ([]string, bool) {
	ids := strList(cfg["services"])
	if len(ids) == 0 {
		return nil, false
	}
	if !gb(imp, "service_ready") {
		return nil, true
	}
	now, complete := serviceMembers(ids, nativeMaps(imp["catalog"]))
	saved := strList(cfg["service_entries"])
	common := []string{}
	for _, name := range saved {
		if slices.Contains(now, name) {
			common = append(common, name)
		}
	}
	return common, !complete || !slices.Equal(now, saved)
}
func exclusionNetworks(settings M) []netip.Prefix {
	var deny []netip.Prefix
	for _, e := range strList(settings["exclusions"]) {
		if p, err := netip.ParsePrefix(e); err == nil {
			deny = append(deny, p)
		}
	}
	return deny
}
func resolveSelected(manual, names []string, settings M, protected []netip.Prefix, lookup routeLookup, refresh bool) ([]netip.Prefix, bool, error) {
	excluded := strList(settings["exclusions"])
	deny := exclusionNetworks(settings)
	ok := []string{}
	partial, conflict := false, false
	bound := 64
	if gb(settings, "compact") {
		bound = 256
	}
	for _, item := range netUnique(append(slices.Clone(manual), names...)) {
		if slices.Contains(excluded, item) {
			continue
		}
		rows, e := boundedPublicResolve([]string{item}, lookup, bound)
		if e != nil {
			if !refresh && slices.Contains(manual, item) {
				return nil, false, e
			}
			partial = true
			continue
		}
		for _, p := range rows {
			if slices.ContainsFunc(deny, p.Overlaps) {
				continue
			}
			if slices.ContainsFunc(protected, p.Overlaps) {
				partial = true
				conflict = true
				continue
			}
			ok = append(ok, p.String())
		}
	}
	if !refresh && len(ok) == 0 {
		if conflict {
			return nil, false, E(serviceConflict, 409)
		}
		return nil, false, E(publicDNS, 409)
	}
	if gb(settings, "compact") {
		limit, _ := nativeInteger(settings["limit"], 1, 62)
		if gb(settings, "xkeen") {
			limit = 64
		}
		if slots, present := nativeInteger(settings["available_slots"], 0, 64); present {
			limit = min(slots, limit)
		}
		out, limited, err := compactTargets(ok, strList(settings["owned"]), limit, refresh)
		return out, partial || limited, err
	}
	items, e := publicResolve(ok, lookup)
	limit, _ := nativeInteger(settings["limit"], 1, 62)
	if e != nil || len(items) > limit {
		if !refresh {
			return nil, false, E(serviceLimit, 409)
		}
		partial = true
		// Use only exact matches. Never widen a prefix while over quota.
		same := []string{}
		for _, p := range strList(settings["owned"]) {
			if slices.Contains(ok, p) {
				same = append(same, p)
			}
		}
		items, e = publicResolve(same, lookup)
		if e != nil || len(items) > limit {
			return nil, false, E(serviceLimit, 409)
		}
	}
	return items, partial, nil
}

func selectedTargets(ctx context.Context, snap M, manual, names []string, settings M, lookup routeLookup, refresh bool) ([]netip.Prefix, bool, error) {
	deadline, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	if gb(settings, "compact") {
		settings = pick(settings, []string{"compact", "limit", "exclusions", "owned", "xkeen"})
		settings["available_slots"] = publicSlots(publicLive(snap), strList(settings["owned"]))
	}
	protected, err := serviceGuards(deadline, snap, len(names) > 0, lookup)
	if err != nil {
		return nil, false, err
	}
	return resolveSelected(manual, names, settings, protected, func(_ context.Context, network, name string) ([]netip.Addr, error) {
		return lookup(deadline, network, name)
	}, refresh)
}

// A Keenetic netfilter rebuild removes the XKeen chains before re-creating
// them. Never treat one empty read as a permanent loss of the service.
// Only background sync waits. Nothing is written and no mutation lock is
// held during these checks. A sustained outage still withdraws the group.
func stableServiceImport(ctx context.Context, cfg M, read func() M, delays []time.Duration) (M, error) {
	needsRetry := func(imp M) bool {
		if gb(cfg, "xkeen") {
			return !gb(imp, "ready") || gb(cfg, "xkeen_auto") && !gb(imp, "available")
		}
		if len(strList(cfg["services"])) == 0 {
			return false
		}
		names, _ := selectionNames(cfg, imp)
		return len(names) < len(strList(cfg["service_entries"]))
	}
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	imp := read()
	for _, delay := range delays {
		if !needsRetry(imp) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		imp = read()
	}
	return imp, ctx.Err()
}
