package main

import (
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"tailscalekeen/internal/via"
)

const routeStale = "Условия маршрутизации изменились. Проверьте сеть ещё раз."
const routeUnverified = "Клиент не подтвердил новые маршруты. Проверьте состояние сети."
const routeSame = "Подсеть уже объявлена с этими параметрами."

// Only these scalar inputs may reach the planner. Never accept generated
// prefixes, shell arguments or a replacement set of routes from the browser.
func routingInputs(q url.Values) (M, error) {
	p := M{}
	for k, values := range q {
		if len(values) != 1 {
			return nil, E(routeStale)
		}
		p[k] = values[0]
	}
	if err := checkRoutingInput(p, false); err != nil {
		return nil, err
	}
	return p, nil
}
func checkRoutingInput(p M, applying bool) error {
	for k, raw := range p {
		value, ok := raw.(string)
		if !ok || len(value) > 64 {
			return E(routeStale)
		}
		switch k {
		case "lang":
			if applying || (value != "ru" && value != "en") {
				return E(routeStale)
			}
		case "revision":
			if !applying {
				return E(routeStale)
			}
		case "mode", "local", "site", "remote", "host", "ha":
		default:
			return E(routeStale)
		}
	}
	if applying && (len(gs(p, "revision")) != 64 || gs(p, "mode") == "") {
		return E(routeStale, 409)
	}
	switch gs(p, "mode") {
	case "":
		if len(p) > 0 && (len(p) != 1 || gs(p, "lang") == "") {
			return E(routeStale)
		}
	case "site":
		if gs(p, "site") != "" || gs(p, "host") != "" || gs(p, "ha") != "" {
			return E(routeStale)
		}
	case "via":
		if gs(p, "remote") != "" || (gs(p, "ha") != "" && gs(p, "ha") != "1") {
			return E(routeStale)
		}
	default:
		return E(routeStale)
	}
	return nil
}

func (s *Service) routingPage(p M) (any, error) {
	snap, err := s.ts.snapshot(false)
	if err != nil {
		return nil, err
	}
	v, err := s.routingState(p, snap)
	if err != nil {
		return nil, err
	}
	html, err := renderRoutingView(v)
	if err != nil {
		return nil, E("Не удалось построить карту маршрутов.", 500)
	}
	return M{"html": html, "epoch": monitorEpoch(snap)}, nil
}

func (s *Service) routingState(p, snap M) (routingView, error) {
	// Re-read local tables instead of relying on the monitoring tab's cache.
	routes := s.monitorRoutes(snap)
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	forwarding := err == nil && strings.TrimSpace(string(data)) == "1"
	lan, lanErr := netState(filepath.Join(s.state, "lan-access.json"))
	_, pending := os.Lstat(filepath.Join(s.state, "lan-access-pending.json"))
	if lanErr != nil || !os.IsNotExist(pending) {
		routes["complete"] = false
	}
	return makeRoutingView(p, snap, routes, forwarding, lan)
}

func makeRoutingView(p, snap, routes M, forwarding bool, lan M) (routingView, error) {
	prefs := gm(snap, "prefs")
	v := routingView{English: gs(p, "lang") == "en", Mode: gs(p, "mode"), Complete: gb(routes, "complete") && !gb(routes, "truncated"),
		Online: gb(snap, "online") && gs(snap, "backend_state") == "Running", Forwarding: forwarding,
		Accept: gb(prefs, "RouteAll"), NoSNAT: gb(prefs, "NoSNAT"), HA: gs(p, "ha") == "1"}
	names := make(map[string]string)
	for index, peer := range nativeMaps(snap["peers"]) {
		if index >= monitorRoutePeerLimit {
			v.Complete = false
			break
		}
		name := gs(peer, "HostName")
		if name == "" {
			name = strings.TrimSuffix(gs(peer, "DNSName"), ".")
		}
		if name == "" || len(name) > 255 {
			name = idOf(peer)
		}
		names[idOf(peer)] = name
	}
	// collectMonitorRoutes returns canonical sorted prefixes, bounded to 256.
	rows := nativeMaps(routes["routes"])
	for _, r := range rows {
		prefix := gs(r, "prefix")
		network, e := netip.ParsePrefix(prefix)
		if e != nil {
			v.Complete = false
			continue
		}
		if len(v.Groups) == 0 || v.Groups[len(v.Groups)-1].Prefix != prefix {
			group := routingGroup{Prefix: prefix}
			if v4, id, ok := via.Decode(network); ok {
				group.ViaSite = strconv.Itoa(int(id))
				group.IPv4 = v4.String()
			}
			v.Groups = append(v.Groups, group)
		}
		g := &v.Groups[len(v.Groups)-1]
		for _, issue := range strList(r["issues"]) {
			if !slices.Contains(g.Issues, issue) {
				g.Issues = append(g.Issues, issue)
			}
		}
		src := routingSource{Kind: gs(r, "source"), Name: gs(r, "via"), Online: gb(r, "online"), Primary: gb(r, "primary"), Installed: "unknown"}
		switch src.Kind {
		case "local":
			if src.Online && network.Addr().Is4() && lanBridgeRE.MatchString(src.Name) && !slices.Contains(v.LAN, prefix) {
				v.LAN = append(v.LAN, prefix)
			}
		case "advertised":
			src.Name = gs(gm(snap, "self"), "HostName")
		case "peer":
			src.ID = src.Name
			src.Name = names[src.ID]
			if src.Name == "" {
				src.Name = src.ID
			}
			if present, known := r["installed"].(bool); known {
				src.Installed = "no"
				if present {
					src.Installed = "yes"
				}
			}
		}
		g.Sources = append(g.Sources, src)
	}
	if v.Mode == "" {
		return v, nil
	}
	local, ok := siteNetwork(gs(p, "local"))
	bad := v.Text("Укажите IPv4-подсеть без адресной части узла, например 192.168.10.0/24.", "Enter an aligned IPv4 subnet such as 192.168.10.0/24.")
	if !ok {
		return v, E(bad)
	}
	v.Local = local.String()
	var remote netip.Prefix
	target := local
	if v.Mode == "via" {
		input := strings.TrimSpace(gs(p, "site"))
		id, e := strconv.ParseUint(input, 10, 16)
		if e != nil || len(input) > 5 {
			return v, E(v.Text("Номер площадки должен быть от 0 до 65535.", "Site ID must be between 0 and 65535."))
		}
		v.Site = strconv.Itoa(int(id))
		mapped, ok := via.Encode(local, uint16(id))
		if !ok {
			return v, E(bad)
		}
		v.Via = mapped.String()
		target = mapped
		if raw := strings.TrimSpace(gs(p, "host")); raw != "" {
			host, e := netip.ParseAddr(raw)
			if e != nil || !host.Is4() || !local.Contains(host) {
				return v, E(v.Text("Адрес устройства должен входить в выбранную IPv4-подсеть.", "Device address must belong to the selected IPv4 subnet."))
			}
			addr, ok := via.Encode(netip.PrefixFrom(host, 32), uint16(id))
			if !ok {
				return v, E(bad)
			}
			v.Host = host.String()
			v.Address = addr.Addr().String()
		}
		if id > 255 && newer("1.58.0", versionOf(gs(snap, "version"))) {
			v.Block = v.Text("Для номера выше 255 нужен Tailscale 1.58 или новее.", "Site IDs above 255 require Tailscale 1.58 or newer.")
		}
	} else {
		remote, ok = siteNetwork(gs(p, "remote"))
		if !ok {
			return v, E(bad)
		}
		v.Remote = remote.String()
		if local.Overlaps(remote) {
			return v, E(v.Text("Сети площадок пересекаются. Используйте разные сети или 4via6.", "The sites overlap. Use different networks or 4via6."))
		}
	}
	var attached, collides, remoteLocal, haRisk bool
	for _, row := range rows {
		n, e := netip.ParsePrefix(gs(row, "prefix"))
		if e != nil || n.Bits() == 0 {
			continue
		}
		switch gs(row, "source") {
		case "local":
			if lanBridgeRE.MatchString(gs(row, "via")) && gb(row, "online") && n.Contains(local.Addr()) && n.Bits() <= local.Bits() {
				attached = true
			}
			if n.Overlaps(remote) {
				remoteLocal = true
			}
			if v.Mode == "via" && n.Overlaps(target) {
				collides = true
			}
		case "advertised":
			if n == target {
				v.Already = true
			}
			if n.Overlaps(remote) {
				remoteLocal = true
			}
		case "peer":
			if n == remote {
				v.RemoteSeen = true
				v.RemoteInstalled = v.RemoteInstalled || gb(row, "installed")
			}
			if n == target {
				v.Conflict = true
			}
			if v.Mode == "via" && n != target && n.Overlaps(target) {
				collides = true
			}
			if v.Mode == "site" && n.Overlaps(local) {
				haRisk = true
			}
		}
	}
	switch {
	case !v.Complete:
		v.Block = v.Text("Данные о маршрутах неполные. Обновите карту перед применением.", "Routing data is incomplete. Refresh the map before applying.")
	case !v.Online || idOf(gm(snap, "self")) == "":
		v.Block = v.Text("Подключите роутер к сети Tailscale.", "Connect the router to Tailscale.")
	case !attached:
		v.Block = v.Text("Выберите сеть активного локального сегмента этого роутера.", "Select a network on an active LAN segment of this router.")
	case !v.Forwarding:
		v.Block = v.Text("Проверьте пересылку IPv4 на роутере.", "Check IPv4 forwarding on this router.")
	case remoteLocal:
		v.Block = v.Text("Удалённая сеть пересекается с локальным маршрутом или объявлением.", "Remote network overlaps a local route or advertisement.")
	case haRisk:
		v.Block = v.Text("Другой узел объявляет пересекающуюся сеть. Сначала проверьте резервирование или используйте 4via6.", "Another node advertises an overlapping network. Check failover or use 4via6.")
	case collides:
		v.Block = v.Text("Адрес 4via6 пересекается с другим маршрутом. Выберите другой номер площадки.", "The 4via6 address overlaps another route. Choose another site ID.")
	case v.Mode == "via" && v.Conflict && !v.HA && !v.Already:
		v.Block = v.Text("Этот префикс уже есть у другого узла. Выберите другой номер или подтвердите резервирование одной площадки.", "Another node already has this prefix. Change the ID or confirm same-site redundancy.")
	case v.HA && !v.Conflict:
		v.Block = v.Text("Резервируемый маршрут не найден. Проверьте номер площадки.", "No matching route for redundancy. Check the site ID.")
	case v.Mode == "site" && (prefs["NoSNAT"] == nil || prefs["RouteAll"] == nil):
		v.Block = v.Text("Не удалось проверить настройки приёма маршрутов и SNAT.", "Cannot verify route acceptance and SNAT settings.")
	case v.Mode == "site" && v.Already && v.Accept && v.NoSNAT:
		v.Block = v.Text(routeSame, "This subnet is already advertised with these settings.")
	}
	// The token binds the preview to the actual profile, policies, routing
	// table and the user's inputs. It contains no credentials.
	v.Revision = policyRevision(M{"epoch": monitorEpoch(snap), "prefs": prefs, "lan": lanRevision(lan), "routes": rows, "forwarding": forwarding,
		"mode": v.Mode, "local": v.Local, "remote": v.Remote, "site": v.Site, "host": v.Host, "ha": v.HA})
	return v, nil
}

func siteNetwork(text string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(strings.TrimSpace(text))
	return p, err == nil && p.Addr().Is4() && p.Bits() > 0 && p == p.Masked() && p.Addr().IsGlobalUnicast() && !p.Overlaps(netip.MustParsePrefix("100.64.0.0/10"))
}

// Add only the requested prefix, retaining existing advertisements (including
// both Exit Node defaults, which setArgs preserves outside the editable list).
func routeSettings(v routingView, snap M) (M, error) {
	if v.Block != "" || v.Mode == "" {
		return nil, E(routeStale, 409)
	}
	target := v.Local
	if v.Mode == "via" {
		target = v.Via
	}
	settings := M{}
	if v.Mode == "site" {
		settings["accept_routes"] = true
		settings["snat"] = false
	}
	if v.Already && v.Mode == "via" {
		return nil, E(routeSame, 409)
	}
	if !v.Already {
		raw := gm(snap, "prefs")["AdvertiseRoutes"]
		list := strList(raw)
		switch x := raw.(type) {
		case nil, []string:
		case []any:
			if len(x) != len(list) {
				return nil, E(routeStale, 409)
			}
		default:
			return nil, E(routeStale, 409)
		}
		routes := make([]any, 0, len(list)+1)
		for _, item := range list {
			if !isDefaultRoute(item) {
				routes = append(routes, item)
			}
		}
		settings["routes"] = append(routes, target)
	}
	return settings, nil
}

func (s *Service) routingSettings(p, snap M) (M, error) {
	if err := checkRoutingInput(p, true); err != nil {
		return nil, err
	}
	v, err := s.routingState(p, snap)
	if err != nil {
		return nil, err
	}
	if v.Revision != gs(p, "revision") {
		return nil, E(routeStale, 409)
	}
	settings, err := routeSettings(v, snap)
	if err != nil {
		return nil, err
	}
	if err = s.checkLANSettings(settings, snap); err != nil {
		return nil, err
	}
	return settings, nil
}

func (s *Service) planRouting(p, snap, preview M) error {
	settings, err := s.routingSettings(p, snap)
	if err != nil {
		return err
	}
	args, changes, err := setArgs(settings, snap)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return E(routeSame, 409)
	}
	preview["changes"] = changes
	preview["commands"] = [][]string{append([]string{"tailscale", "set"}, args...)}
	preview["message"] = "Изменится только объявление маршрута. Проверьте одобрение на сервере и доступ с другого устройства."
	if gs(p, "mode") == "site" {
		preview["message"] = "Проверьте одобрение подсети на сервере и обратный маршрут. Приём маршрутов и отключение SNAT действуют на все подсети роутера."
	}
	return nil
}

// Re-read the exact advertisements (including default routes), not just
// the CLI exit code. This is a local check, not a remote access test.
func confirmRouting(before, after, settings M) error {
	prefs := gm(after, "prefs")
	if lanPeerRealm(before) != lanPeerRealm(after) || !gb(after, "online") || gs(after, "backend_state") != "Running" {
		return E(routeUnverified, 409)
	}
	for _, key := range []string{"accept_routes", "snat"} {
		if b, found := settings[key].(bool); found {
			spec := boolPrefs[key]
			got, ok := prefs[spec.pref].(bool)
			if !ok || b != (got != spec.inverse) {
				return E(routeUnverified, 409)
			}
		}
	}
	want := slices.Clone(strList(gm(before, "prefs")["AdvertiseRoutes"]))
	if x, ok := settings["routes"]; ok {
		want = slices.DeleteFunc(want, func(prefix string) bool { return !isDefaultRoute(prefix) })
		want = append(want, strList(x)...)
	}
	got := slices.Clone(strList(prefs["AdvertiseRoutes"]))
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return E(routeUnverified, 409)
	}
	return nil
}
