package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type siteControl struct {
	mu      sync.Mutex
	live    *siteSession
	problem string
}

var siteDevice = regexp.MustCompile("^[A-Za-z0-9._-]{1,15}$")

func (s *Service) sitePath() string { return filepath.Join(s.state, "xkeen-sites.json") }
func siteAddress(n M) string {
	for _, a := range strList(n["TailscaleIPs"]) {
		if ip, e := netip.ParseAddr(a); e == nil && netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
			return ip.String()
		}
	}
	return ""
}
func siteCollision(snap M, mode, id string, owned bool) bool {
	pool := netip.MustParsePrefix(sitePool)
	for _, peer := range peersOf(snap) {
		for _, raw := range strList(peer["PrimaryRoutes"]) {
			p, e := netip.ParsePrefix(raw)
			if e == nil && p.Bits() > 0 && p.Overlaps(pool) && !(mode == "use" && idOf(peer) == id && raw == sitePool) {
				return true
			}
		}
	}
	for _, raw := range publicLive(snap) {
		p, e := netip.ParsePrefix(raw)
		if e == nil && p.Overlaps(pool) && !(owned && raw == sitePool) {
			return true
		}
	}
	return false
}
func sitePeer(snap M, id string) (M, error) {
	var selected M
	for _, peer := range peersOf(snap) {
		if id == "" || idOf(peer) != id {
			continue
		}
		if selected != nil || gb(peer, "Expired") || siteAddress(peer) == "" {
			return nil, E("Устройство недоступно.", 409)
		}
		selected = peer
	}
	if selected == nil {
		return nil, E("Устройство исчезло из сети Tailscale.", 409)
	}
	for _, peer := range peersOf(snap) {
		if idOf(peer) != id && siteAddress(peer) == siteAddress(selected) {
			return nil, E("Адрес устройства изменился.", 409)
		}
	}
	return selected, nil
}

func (s *Service) siteSpec(data, snap M, owned bool) (siteSpec, error) {
	p := siteSpec{Mode: gs(data, "mode"), Realm: lanPeerRealm(snap), Peer: gs(data, "peer"), Tun: s.tun, Bind: siteAddress(gm(snap, "self"))}
	mask, e := strconv.Atoi(fmt.Sprint(data["mask"]))
	p.Mask = mask
	if e != nil || mask < 1 || mask > 7 || p.Mode != "share" && p.Mode != "use" || !siteDevice.MatchString(p.Tun) || p.Bind == "" || !gb(snap, "online") || gs(snap, "backend_state") != "Running" || idOf(gm(snap, "self")) == "" {
		return p, E("Проверьте подключение и выбор сервисов.", 409)
	}
	peer, e := sitePeer(snap, p.Peer)
	if e != nil {
		return p, e
	}
	p.PeerIP = siteAddress(peer)
	p.Client = p.PeerIP
	if siteCollision(snap, p.Mode, p.Peer, owned) {
		return p, E("Служебный диапазон уже занят другим маршрутом.", 409)
	}
	if p.Mode == "use" {
		p.Client = gs(data, "ip")
		mac, err := net.ParseMAC(gs(data, "mac"))
		ip, ie := netip.ParseAddr(p.Client)
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || ie != nil || !ip.Is4() || !ip.IsPrivate() || ip.String() != p.Client {
			return p, E("Выберите локальный клиент.")
		}
		p.MAC = mac.String()
		rows, err := s.routerClients()
		if err != nil {
			return p, err
		}
		matched := 0
		for _, row := range rows {
			if row.IP == p.Client && row.Online {
				if !row.Registered || !strings.EqualFold(row.MAC, p.MAC) {
					return p, E("Изменился адрес клиента.", 409)
				}
				matched++
			}
		}
		if matched != 1 {
			return p, E("Зарегистрированный клиент должен быть в сети.", 409)
		}
		p.Tun = ""
		p.Bind = ""
	}
	addrs, err := net.Interfaces()
	if err != nil {
		return p, E("Не удалось проверить локальные сети.", 409)
	}
	bound := false
	for _, device := range addrs {
		if device.Flags&net.FlagUp == 0 {
			continue
		}
		networks, err := device.Addrs()
		if err != nil {
			return p, E("Не удалось проверить интерфейсы.", 409)
		}
		for _, a := range networks {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil || !prefix.Addr().Is4() {
				continue
			}
			if prefix.Overlaps(netip.MustParsePrefix(sitePool)) {
				return p, E("Служебный диапазон пересекается с локальной сетью.", 409)
			}
			if p.Mode == "share" {
				if device.Name == p.Tun && prefix.Addr().String() == p.Bind {
					bound = true
				}
			} else if prefix.Contains(netip.MustParseAddr(p.Client)) {
				if bound || !strings.HasPrefix(device.Name, "br") || !siteDevice.MatchString(device.Name) || prefix.Addr().String() == p.Client {
					return p, E("Невозможно однозначно определить сегмент.", 409)
				}
				p.Tun = device.Name
				p.Bind = prefix.Addr().String()
				bound = true
			}
		}
	}
	if !bound {
		return p, E("Интерфейс недоступен.", 409)
	}
	return p, nil
}

func siteLoad(path string) (siteSpec, bool, error) {
	var spec siteSpec
	b, e := os.ReadFile(path)
	if os.IsNotExist(e) {
		return spec, false, nil
	}
	if e != nil || json.Unmarshal(b, &spec) != nil || !siteDevice.MatchString(spec.Tun) || spec.Mode != "share" && spec.Mode != "use" || spec.Realm == "" || spec.Mask < 1 || spec.Mask > 7 {
		return spec, false, E("Не удалось прочитать параметры сервисов XKeen.", 409)
	}
	for _, a := range []string{spec.Client, spec.Bind, spec.PeerIP} {
		if ip, err := netip.ParseAddr(a); err != nil || !ip.Is4() || ip.String() != a {
			return spec, false, E("Неверный адрес в настройках.")
		}
	}
	if spec.Mode == "use" {
		mac, err := net.ParseMAC(spec.MAC)
		if err != nil || mac.String() != spec.MAC {
			return spec, false, E("Неверный адрес клиента.")
		}
	}
	return spec, true, nil
}
func (s *Service) siteView() (M, error) {
	snap, e := s.ts.snapshot(false)
	if e != nil {
		return nil, e
	}
	s.siteManager.mu.Lock()
	defer s.siteManager.mu.Unlock()
	p, enabled, e := siteLoad(s.sitePath())
	if e != nil {
		return nil, e
	}
	list := []M{}
	for _, peer := range peersOf(snap) {
		if siteAddress(peer) != "" && !gb(peer, "Expired") {
			list = append(list, M{"id": idOf(peer), "name": gs(peer, "HostName"), "ip": siteAddress(peer), "online": gb(peer, "Online")})
		}
	}
	v := M{"peers": list, "enabled": enabled, "error": s.siteManager.problem, "revision": policyRevision(M{"spec": p, "realm": lanPeerRealm(snap)}), "active": false, "prefix": sitePool}
	if enabled {
		v["mode"] = p.Mode
		v["peer"] = p.Peer
		v["mask"] = p.Mask
		if p.Mode == "use" {
			v["ip"] = p.Client
			v["mac"] = p.MAC
		}
		v["approved"] = p.Mode == "use" || contains(strList(gm(snap, "self")["PrimaryRoutes"]), sitePool)
		if ss := s.siteManager.live; ss != nil && ss.siteSpec == p && p.Realm == lanPeerRealm(snap) {
			v["active"] = true
			v["queries"] = ss.queries.Load()
			v["connections"] = ss.connections.Load()
			v["failures"] = ss.failures.Load()
		}
	}
	return v, nil
}

func (s *Service) sitePublish(snap M, add bool) error {
	live := publicLive(snap)
	if contains(live, sitePool) == add {
		return nil
	}
	wanted := slices.DeleteFunc(slices.Clone(live), func(x string) bool { return x == sitePool })
	if add {
		wanted = append(wanted, sitePool)
	}
	slices.Sort(wanted)
	args, _, e := setArgs(M{"routes": publicList(wanted)}, snap)
	if e != nil {
		return e
	}
	now, e := s.ts.snapshot(true)
	if e != nil || lanPeerRealm(now) != lanPeerRealm(snap) || !slices.Equal(publicLive(now), live) || gb(now, "exit_advertised") != gb(snap, "exit_advertised") {
		return E("Маршруты изменились. Обновите страницу.", 409)
	}
	_, _ = s.ts.run(15*time.Second, true, append([]string{"set"}, args...)...)
	s.ts.invalidate()
	check, e := s.ts.snapshot(true)
	if e != nil || lanPeerRealm(check) != lanPeerRealm(snap) || !slices.Equal(publicLive(check), wanted) || gb(check, "exit_advertised") != gb(snap, "exit_advertised") || exitSelected(snap) != exitSelected(check) {
		return E("Не удалось подтвердить публикацию. Проверьте состояние и отключите сервисы при необходимости.", 502)
	}
	return nil
}
func (s *Service) siteChange(data M) (M, error) {
	if !s.jobs.lock.TryLock() {
		return nil, E("Идёт другая операция.", 409)
	}
	defer s.jobs.lock.Unlock()
	if !s.profileGate.TryLock() {
		return nil, E("Профиль занят.", 409)
	}
	defer s.profileGate.Unlock()
	err := withOpLock(s.state, func() error {
		if s.updateActive() || s.awgPending() || s.checkReboot("xkeen_sites", false) != nil || fileExists(filepath.Join(s.state, "lan-access-pending.json")) {
			return E("Дождитесь завершения операции.", 409)
		}
		snap, e := s.ts.snapshot(true)
		if e != nil {
			return e
		}
		s.siteManager.mu.Lock()
		defer s.siteManager.mu.Unlock()
		old, enabled, e := siteLoad(s.sitePath())
		if e != nil {
			return e
		}
		if gs(data, "revision") != policyRevision(M{"spec": old, "realm": lanPeerRealm(snap)}) {
			return E("Настройки изменились. Обновите страницу.", 409)
		}
		if data["confirm"] != true {
			return E("Подтвердите изменение.")
		}
		if gs(data, "mode") == "off" {
			if !enabled {
				return nil
			}
			if s.siteManager.live != nil {
				s.siteManager.live.stop()
				s.siteManager.live = nil
			}
			if old.Mode == "share" {
				if old.Realm != lanPeerRealm(snap) {
					return E("Вернитесь в исходную сеть для снятия маршрута.", 409)
				}
				if e = s.sitePublish(snap, false); e != nil {
					return e
				}
			}
			if e = siteFilter(old, false); e != nil {
				return e
			}
			s.siteManager.problem = ""
			if e = os.Remove(s.sitePath()); e != nil {
				return E("Не удалось удалить настройки.", 502)
			}
			s.event("xkeen_sites_off", M{})
			return nil
		}
		if enabled {
			return E("Сначала отключите прежнее правило сервисов.", 409)
		}
		p, e := s.siteSpec(data, snap, false)
		if e != nil {
			return e
		}
		if p.PeerIP != gs(data, "peer_ip") {
			return E("Адрес устройства изменился. Обновите страницу.", 409)
		}
		if p.Mode == "use" {
			if e = siteVerify(context.Background(), p.PeerIP, p.Mask); e != nil {
				return e
			}
		} else {
			c, err := net.DialTimeout("tcp4", "127.0.0.1:1080", 2*time.Second)
			if err != nil {
				return E("Нет подключения к SOCKS XKeen на 127.0.0.1:1080.", 409)
			}
			c.Close()
		}
		ss, e := siteStart(p)
		if e != nil {
			return e
		}
		if e = writeJSON(s.sitePath(), p); e != nil {
			ss.stop()
			return E("Не удалось сохранить правило.", 502)
		}
		if e = siteFilter(p, true); e != nil {
			ss.stop()
			if siteFilter(p, false) == nil {
				os.Remove(s.sitePath())
			}
			return e
		}
		if p.Mode == "share" {
			if e = s.sitePublish(snap, true); e != nil {
				ss.stop()
				if status, err := s.ts.snapshot(true); err == nil && lanPeerRealm(status) == p.Realm && !contains(publicLive(status), sitePool) && siteFilter(p, false) == nil {
					os.Remove(s.sitePath())
				}
				s.siteManager.problem = e.Error()
				return e
			}
		}
		s.siteManager.live = ss
		s.siteManager.problem = ""
		s.event("xkeen_sites_on", M{"mode": p.Mode, "mask": p.Mask})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.siteView()
}

func (s *Service) siteTick() error {
	s.siteManager.mu.Lock()
	defer s.siteManager.mu.Unlock()
	p, enabled, e := siteLoad(s.sitePath())
	ok := false
	defer func() {
		if !ok && s.siteManager.live != nil {
			s.siteManager.live.stop()
			_ = siteFilter(s.siteManager.live.siteSpec, false)
			s.siteManager.live = nil
		}
	}()
	if e != nil || !enabled {
		return e
	}
	snap, e := s.ts.snapshot(true)
	if e != nil {
		return e
	}
	if p.Realm != lanPeerRealm(snap) || p.Mode == "share" && !contains(publicLive(snap), sitePool) {
		return E("Проверьте профиль и публикацию служебной сети.", 409)
	}
	spec, e := s.siteSpec(M{"mode": p.Mode, "mask": p.Mask, "peer": p.Peer, "ip": p.Client, "mac": p.MAC}, snap, true)
	if e != nil {
		return e
	}
	if spec != p {
		return E("Изменился адрес устройства. Подтвердите доступ заново.", 409)
	}
	if s.siteManager.live == nil {
		if s.siteManager.live, e = siteStart(p); e != nil {
			return e
		}
	}
	if e = siteFilter(p, true); e != nil {
		return e
	}
	ok = true
	return nil
}

func (s *Service) watchSites(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		if fileExists(s.sitePath()) || s.siteManager.livePresent() {
			err := s.siteTick()
			s.siteManager.mu.Lock()
			s.siteManager.problem = ""
			if err != nil {
				s.siteManager.problem = err.Error()
			}
			s.siteManager.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			s.siteManager.mu.Lock()
			if ss := s.siteManager.live; ss != nil {
				ss.stop()
				_ = siteFilter(ss.siteSpec, false)
				s.siteManager.live = nil
			}
			s.siteManager.mu.Unlock()
			return
		case <-ticker.C:
		}
	}
}
func (c *siteControl) livePresent() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.live != nil }
