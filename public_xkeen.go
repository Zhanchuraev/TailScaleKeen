package main

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"time"
)

const (
	xkeenNeedsRules = "Для раздачи выберите и примените «XKeen — по правилам роутера»."
	xkeenUnreadable = "Не удалось прочитать правила XKeen. Проверьте конфигурацию Xray."
	xkeenEmpty      = "В XKeen нет подходящих внешних адресов для раздачи."
	xkeenInUse      = "Сначала выключите раздачу маршрутов XKeen."
)

// Never accept a config path, target list or proxy configuration from a browser.
func (s *Service) xkeenImportView() M {
	current := readJSON(filepath.Join(s.state, "egress.json"))
	active := readJSON(filepath.Join(s.state, "egress-runtime.json"))
	n := networkRuntime{Service: s, exec: run}
	ready := gs(current, "target") == exitXkeenRules && gs(active, "target") == exitXkeenRules && gb(active, "active") && n.xkeenRules(xkeenListening) != nil
	forced := gs(current, "target") == "xkeen" && gs(active, "target") == "xkeen" && gb(active, "active") && n.proxyReady("iptables")
	x, err := readXkeenImport(xrayConfigs)
	return M{"catalog": withServicePresets(x.Catalog), "service_ready": err == nil && (ready || forced), "available": err == nil, "ready": ready, "entries": append([]string{}, x.Entries...), "skipped": x.Skipped, "apex": x.Apex, "rules": x.Rules}
}

func (s *Service) usesXkeenPublication() bool {
	files, _ := filepath.Glob(filepath.Join(s.state, "routes-*.json"))
	for _, file := range files {
		cfg := readJSON(file)
		if gb(cfg, "xkeen") || gb(gm(cfg, "pending"), "xkeen") {
			return true
		}
	}
	return false
}

func publicationSettings(p, view M) (M, error) {
	x, ok := p["xkeen"].(bool)
	auto, valid := p["xkeen_auto"].(bool)
	if len(p) == 3 && !ok && !valid && !gb(view, "xkeen") {
		if _, exists := p["revision"].(string); exists {
			return nil, nil
		}
	}
	if len(p) != 5 || !ok || !valid || auto && !x {
		return nil, E(publicInvalid)
	}
	saved := []string{}
	if x {
		var err error
		saved, err = xkeenCandidates(gm(view, "xkeen_import"), xkeenInputLimit(view))
		if err != nil {
			return nil, err
		}
	}
	return M{"xkeen": x, "xkeen_auto": auto, "xkeen_saved": saved, "compact": gb(view, "compact")}, nil
}

func xkeenCandidates(imp M, limit int) ([]string, error) {
	if !gb(imp, "ready") {
		return nil, E(xkeenNeedsRules, 409)
	}
	if !gb(imp, "available") {
		return nil, E(xkeenUnreadable, 409)
	}
	entries, err := publicInputsMax(imp["entries"], limit)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, E(xkeenEmpty, 409)
	}
	return entries, nil
}

func publicationInputs(entries []string, enabled bool, settings M) ([]string, error) {
	active := []string{}
	if enabled {
		active = append(active, entries...)
	}
	if gb(settings, "xkeen") {
		for _, item := range strList(settings["xkeen_saved"]) {
			if !slices.Contains(active, item) {
				active = append(active, item)
			}
		}
	}
	return publicInputsMax(active, xkeenInputLimit(settings))
}

func storeXkeenSettings(after, settings M) {
	if settings == nil {
		return
	}
	after["xkeen"] = gb(settings, "xkeen")
	after["xkeen_auto"] = gb(settings, "xkeen_auto")
	after["xkeen_saved"] = append([]string{}, strList(settings["xkeen_saved"])...)
}

// Stopping sharing must withdraw the routes and release the egress lock.
// Retain only a form preference. Starting again always needs a new, checked
// import and explicit confirmation of the resulting prefixes.
func pausedXkeen(after, before M) {
	if gb(after, "enabled") || gb(after, "xkeen") || len(strList(after["services"])) > 0 || len(strList(after["exclusions"])) > 0 {
		return
	}
	mode, auto := gs(before, "paused_source"), gb(before, "paused_auto")
	if gb(before, "xkeen") {
		mode, auto = "all", gb(before, "xkeen_auto")
		if gb(before, "enabled") {
			mode = "combined"
		}
	}
	if mode == "combined" && len(strList(after["entries"])) == 0 {
		mode = "all"
	}
	if mode == "combined" || mode == "all" {
		after["paused_source"] = mode
		after["paused_auto"] = auto
	}
}

func previewXkeen(view, settings, record, preview M) {
	if settings == nil {
		return
	}
	storeXkeenSettings(gm(record, "route_after"), settings)
	preview["changes"] = append(preview["changes"].([]M),
		M{"name": "Раздавать маршруты XKeen", "before": gb(view, "xkeen"), "after": settings["xkeen"]},
		M{"name": "Обновлять из XKeen автоматически", "before": gb(view, "xkeen_auto"), "after": settings["xkeen_auto"]},
		M{"name": "Адреса из XKeen", "before": view["xkeen_saved"], "after": settings["xkeen_saved"]})
}

// Retain the last accepted snapshot through an outage. Only the live
// advertisements are withdrawn, so the owner can still inspect the snapshot.
func refreshPublication(cfg, imp M) (inputs []string, settings M, degraded bool) {
	manual := strList(cfg["entries"])
	enabled := gb(cfg, "enabled")
	if _, ok := cfg["xkeen"]; ok {
		settings = M{}
		storeXkeenSettings(settings, cfg)
		if gb(cfg, "compact") {
			settings["compact"] = true
		}
	}
	if gb(cfg, "xkeen") {
		valid := gb(imp, "ready")
		if gb(cfg, "xkeen_auto") {
			fresh, err := xkeenCandidates(imp, xkeenInputLimit(cfg))
			valid = err == nil
			if valid {
				settings["xkeen_saved"] = fresh
			}
		}
		if valid {
			if entries, err := publicationInputs(manual, enabled, settings); err == nil {
				return entries, settings, false
			}
		}
		storeXkeenSettings(settings, cfg)
		degraded = true
		// If a valid import outgrows its input budget, retain the intersection
		// with the last reviewed names. Never pick an arbitrary first 64 or
		// keep advertising a name that the new configuration no longer lists.
		if gb(cfg, "compact") && gb(cfg, "xkeen_auto") && gb(imp, "available") && gb(imp, "ready") {
			now, e := xkeenCandidates(imp, 512)
			if e == nil {
				common := slices.DeleteFunc(slices.Clone(strList(cfg["xkeen_saved"])), func(item string) bool { return !slices.Contains(now, item) })
				if len(common) > 0 {
					settings["xkeen_saved"] = common
					if entries, e := publicationInputs(manual, enabled, settings); e == nil {
						return entries, settings, true
					}
					storeXkeenSettings(settings, cfg)
				}
			}
		}
	}
	if enabled {
		inputs = manual
	}
	return
}

// A broken optional name must not prevent sharing other eligible targets.
// Manual entries remain strict on initial save. A failed hostname never
// contributes a partial DNS answer. Collapse the complete set before limits.
func resolvePublication(inputs, strict []string, lookup routeLookup) ([]netip.Prefix, bool, error) {
	var healthy []string
	degraded := false
	for _, item := range inputs {
		items, e := publicResolve([]string{item}, lookup)
		if e != nil {
			if slices.Contains(strict, item) {
				return nil, false, e
			}
			degraded = true
			continue
		}
		for _, p := range items {
			healthy = append(healthy, p.String())
		}
	}
	targets, err := publicResolve(healthy, lookup)
	return targets, degraded, err
}

func previewPublication(inputs, manual []string, enabled bool, lookup routeLookup) ([]netip.Prefix, bool, error) {
	if !enabled {
		manual = nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Second)
	defer cancel()
	targets, partial, err := resolvePublication(inputs, manual, func(_ context.Context, network, name string) ([]netip.Addr, error) {
		return lookup(ctx, network, name)
	})
	if partial && len(targets) == 0 && err == nil {
		return nil, false, E(publicDNS, 409)
	}
	return targets, partial, err
}
