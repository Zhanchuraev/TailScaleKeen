package main

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// A fixed pair belongs to one login and one control server. Never resolve a
// saved choice by hostname or by its last IP. A spent attempt survives restart.
const (
	exitChanged    = "Выход или настройки резерва изменились. Обновите страницу."
	exitFirst      = "Сначала выберите доступный внешний Exit Node."
	exitOther      = "Выберите другой доступный резервный узел."
	exitStoreError = "Не удалось сохранить настройки резервного выхода."
	exitFailures   = 3
)

type exitMonitor struct {
	mu                                       sync.Mutex
	busy                                     sync.Mutex
	wake                                     chan struct{}
	pendingID, pendingRealm, pendingRevision string
	last                                     exitSample
}
type exitSample struct {
	id, realm, rev, result, state string
	at                            int64
	failures                      int
}

func (s *Service) exitPath() string { return filepath.Join(s.state, "exit-failover.json") }
func exitSelected(snap M) string    { return gs(gm(snap, "prefs"), "ExitNodeID") }

// Ambiguous, unapproved and self references cannot be used even if an IP
// from an earlier network has been reassigned.
func exitPeer(snap M, id string) M {
	if id == "" || id == idOf(gm(snap, "self")) {
		return nil
	}
	var match M
	for _, p := range peersOf(snap) {
		if idOf(p) != id {
			continue
		}
		if match != nil || !gb(p, "ExitNodeOption") || gb(p, "Expired") {
			return nil
		}
		match = p
	}
	return match
}

func exitReady(snap M) bool {
	p := gm(snap, "prefs")
	if gs(snap, "backend_state") != "Running" || !gb(snap, "online") || gb(gm(snap, "self"), "Expired") ||
		idOf(gm(snap, "self")) == "" || gs(p, "ControlURL") == "" || gs(p, "ExitNodeExpression") != "" || gb(snap, "exit_advertised") {
		return false
	}
	for _, prefix := range strList(p["AdvertiseRoutes"]) {
		if prefix == "0.0.0.0/0" || prefix == "::/0" {
			return false
		}
	}
	id := exitSelected(snap)
	peer := exitPeer(snap, id)
	status := gm(snap, "exit_status")
	if status != nil && (idOf(status) != id || status["Online"] != peer["Online"]) {
		return false
	}
	_, onlineKnown := peer["Online"].(bool)
	_, lanKnown := p["ExitNodeAllowLANAccess"].(bool)
	return onlineKnown && lanKnown && gb(peer, "ExitNode")
}

func (s *Service) exitProfile() string {
	profiles, err := s.listProfiles()
	if err == nil {
		return selectedID(profiles)
	}
	return ""
}

func exitMatches(c, snap M) bool {
	if !gb(c, "enabled") || gs(c, "realm") != lanPeerRealm(snap) || !exitReady(snap) {
		return false
	}
	id := gs(c, "primary")
	if gb(c, "attempted") {
		id = gs(c, "backup")
	}
	return id != "" && id == exitSelected(snap)
}

func (s *Service) exitInfo(snap M) M {
	m := &s.exit
	m.mu.Lock()
	defer m.mu.Unlock()
	c := readJSON(s.exitPath())
	rev := policyRevision(c)
	id := exitSelected(snap)
	v := M{"enabled": gb(c, "enabled"), "primary": "", "backup": "", "selected": id, "revision": rev, "state": "off", "checked_at": int64(0), "checked_id": "", "result": "", "failures": 0}
	last := m.last
	current := last.rev == rev && last.realm == lanPeerRealm(snap) && last.id == id
	if current {
		v["checked_id"], v["checked_at"], v["result"], v["failures"] = id, last.at, last.result, last.failures
	}
	if gb(c, "enabled") {
		v["state"] = "paused"
		if gs(c, "realm") == lanPeerRealm(snap) {
			v["primary"], v["backup"] = c["primary"], c["backup"]
			if exitMatches(c, snap) {
				v["state"] = "primary"
				if gb(c, "attempted") {
					v["state"] = "backup"
				} else if !gb(exitPeer(snap, gs(c, "backup")), "Online") {
					v["state"] = "unavailable"
				}
			} else if gb(c, "attempted") && id == gs(c, "primary") {
				v["state"] = "switch_error"
			}
		}
	}
	if current && last.state != "" {
		v["state"] = last.state
	}
	return v
}

func (s *Service) saveExit(c M) error {
	s.exit.mu.Lock()
	defer s.exit.mu.Unlock()
	c["generation"] = randHex(12)
	if err := writeJSON(s.exitPath(), c); err != nil {
		return E(exitStoreError, 500)
	}
	s.exit.last = exitSample{}
	s.exit.pendingID, s.exit.pendingRealm = "", ""
	return nil
}

// Called under the operation lock before an explicit change of network or exit.
func (s *Service) cancelExit() error {
	if gb(readJSON(s.exitPath()), "enabled") {
		return s.saveExit(M{"enabled": false})
	}
	s.exit.mu.Lock()
	s.exit.last = exitSample{}
	s.exit.pendingID, s.exit.pendingRealm = "", ""
	s.exit.mu.Unlock()
	return nil
}

func (s *Service) exitChoice(params, snap M) (M, error) {
	c := readJSON(s.exitPath())
	enabled, ok := params["enabled"].(bool)
	if !ok || gs(params, "revision") != policyRevision(c) {
		return nil, E(exitChanged, 409)
	}
	if !enabled && len(params) == 2 {
		return M{"enabled": false}, nil
	}
	id, backup := gs(params, "primary"), gs(params, "backup")
	if !enabled || len(params) != 4 || id != exitSelected(snap) || !exitReady(snap) || !gb(exitPeer(snap, id), "Online") {
		return nil, E(exitFirst, 409)
	}
	b := exitPeer(snap, backup)
	if id == backup || !gb(b, "Online") || gb(b, "ExitNode") || exitAddress(b, snap) == "" {
		return nil, E(exitOther, 409)
	}
	if err := s.checkLANSettings(M{"exit_node": backup, "allow_lan": gb(gm(snap, "prefs"), "ExitNodeAllowLANAccess")}, snap); err != nil {
		return nil, err
	}
	profile := s.exitProfile()
	if profile == "" {
		return nil, E(profileUnreadable, 409)
	}
	return M{"enabled": true, "realm": lanPeerRealm(snap), "profile": profile, "primary": id, "backup": backup}, nil
}

func exitAddress(peer, snap M) string {
	for _, ip := range strList(peer["TailscaleIPs"]) {
		addr, e := netip.ParseAddr(ip)
		if e != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.String() != ip {
			continue
		}
		if contains(strList(gm(snap, "self")["TailscaleIPs"]), ip) {
			return ""
		}
		for _, p := range peersOf(snap) {
			if idOf(p) != idOf(peer) && contains(strList(p["TailscaleIPs"]), ip) {
				return ""
			}
		}
		return ip
	}
	return ""
}

func (s *Service) planExit(params, snap, record, preview M) error {
	c, err := s.exitChoice(params, snap)
	if err != nil {
		return err
	}
	record["pair_revision"] = policyRevision(c)
	before, after := "Выкл.", "Выкл."
	name := func(id string) string {
		if n := gs(exitPeer(snap, id), "HostName"); n != "" {
			return n
		}
		return id
	}
	if old := readJSON(s.exitPath()); gb(old, "enabled") {
		before = name(gs(old, "backup"))
	}
	preview["message"] = "Текущий выход останется выбранным."
	if gb(c, "enabled") {
		after = name(gs(c, "backup"))
		preview["message"] = "После трёх неудачных проверок роутер перейдёт на резервный узел. Вернуться на основной можно вручную."
	}
	preview["changes"] = []M{{"name": "Резервный выход", "before": before, "after": after}}
	return nil
}

func (s *Service) applyExit(record M) (M, error) {
	var snap M
	var err error
	params := gm(record, "params")
	if gb(params, "enabled") {
		snap, err = s.ts.snapshot(true)
		if err != nil {
			return nil, err
		}
	}
	c, err := s.exitChoice(params, snap)
	if err != nil {
		return nil, err
	}
	if policyRevision(c) != gs(record, "pair_revision") {
		return nil, E(exitChanged, 409)
	}
	if err = s.saveExit(c); err != nil {
		return nil, err
	}
	if gb(c, "enabled") {
		s.requestExitCheck(snap)
	}
	return M{"enabled": gb(c, "enabled")}, nil
}

func (s *Service) requestExitCheck(snap M) {
	m := &s.exit
	m.mu.Lock()
	m.pendingID, m.pendingRealm = exitSelected(snap), lanPeerRealm(snap)
	m.pendingRevision = policyRevision(readJSON(s.exitPath()))
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// One worker for the web process. With no pair there is no periodic work.
// The one-shot check uses the exact choice that triggered it.
func (s *Service) watchExit(ctx context.Context) {
	m := &s.exit
	next := 5 * time.Second
	for {
		var tick <-chan time.Time
		if gb(readJSON(s.exitPath()), "enabled") {
			tick = time.After(next)
		}
		var id, realm, rev string
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
			m.mu.Lock()
			id, realm, rev = m.pendingID, m.pendingRealm, m.pendingRevision
			m.pendingID, m.pendingRealm = "", ""
			m.mu.Unlock()
			if id == "" {
				continue
			}
			s.checkSelectedExit(ctx, id, realm, rev, s.probeExitInternet, 1500*time.Millisecond, 3*time.Second, 6*time.Second)
		case <-tick:
			_, _ = s.sampleExit(ctx, "", "", true, s.probeExitInternet)
		}
		next = time.Minute
	}
}

// A set can complete before the peer map reflects the new selection. Retry
// only the readiness read, never the network probe or the mutation. Stop on
// any later selection, policy change, account change or shutdown.
func (s *Service) checkSelectedExit(ctx context.Context, id, realm, rev string, probe func(context.Context) string, delays ...time.Duration) {
	for _, delay := range delays {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if ctx.Err() != nil || rev != policyRevision(readJSON(s.exitPath())) {
			return
		}
		started := false
		_, err := s.sampleExit(ctx, id, realm, true, func(ctx context.Context) string {
			started = true
			return probe(ctx)
		})
		if started || err == nil || errMsg(err) == exitChanged {
			return
		}
	}
}

func (s *Service) exitCheck(ctx context.Context, p M) (M, error) {
	id := gs(p, "id")
	if len(p) != 1 || id == "" {
		return nil, E(exitFirst, 409)
	}
	return s.sampleExit(ctx, id, "", false, s.probeExitInternet)
}

func (s *Service) sampleExit(ctx context.Context, id, realm string, auto bool, probe func(context.Context) string) (M, error) {
	m := &s.exit
	if !m.busy.TryLock() {
		return nil, E("Проверка уже выполняется.", 409)
	}
	defer m.busy.Unlock()
	c := readJSON(s.exitPath())
	rev := policyRevision(c)
	if auto && !gb(c, "enabled") && id == "" {
		return nil, nil
	}
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	if id != "" && (id != exitSelected(snap) || realm != "" && realm != lanPeerRealm(snap)) {
		return nil, E(exitChanged, 409)
	}
	if !exitReady(snap) || auto && gb(c, "enabled") && !exitMatches(c, snap) {
		return nil, E(exitFirst, 409)
	}
	id, realm = exitSelected(snap), lanPeerRealm(snap)
	obs := exitSample{id: id, realm: realm, rev: rev, state: "checking"}
	m.mu.Lock()
	last := m.last
	m.last = obs
	m.mu.Unlock()
	result := probe(ctx)
	after, err := s.ts.snapshot(true)
	if ctx.Err() != nil || err != nil || rev != policyRevision(readJSON(s.exitPath())) || !exitReady(after) ||
		lanPeerRealm(after) != realm || exitSelected(after) != id || policyRevision(gm(snap, "prefs")) != policyRevision(gm(after, "prefs")) {
		m.mu.Lock()
		if m.last == obs {
			m.last = exitSample{}
		}
		m.mu.Unlock()
		return nil, E(exitChanged, 409)
	}
	if result != "ok" && !gb(exitPeer(snap, id), "Online") && !gb(exitPeer(after, id), "Online") {
		result = "offline"
	}
	obs.at, obs.result, obs.state = time.Now().Unix(), result, ""
	if exitMatches(c, after) && !gb(c, "attempted") && (result == "failed" || result == "offline") {
		if last.id == id && last.realm == realm && last.rev == rev && obs.at-last.at < 150 && obs.at >= last.at {
			obs.failures = last.failures
		}
		if auto {
			obs.failures = min(exitFailures, obs.failures+1)
		}
	}
	m.mu.Lock()
	m.last = obs
	m.mu.Unlock()
	if auto && gb(c, "attempted") && last.at == 0 {
		s.event("exit_failover_checked", M{"result": result})
	}
	if auto && obs.failures >= exitFailures && gb(exitPeer(after, gs(c, "backup")), "Online") {
		s.tryBackup(ctx, c, after)
	}
	return s.exitInfo(after), nil
}

func (s *Service) backupArgs(c, snap M) ([]string, error) {
	b := gs(c, "backup")
	if !exitMatches(c, snap) || gb(c, "attempted") || gs(c, "primary") == b || gs(c, "profile") == "" || gs(c, "profile") != s.exitProfile() {
		return nil, E(exitChanged, 409)
	}
	peer := exitPeer(snap, b)
	ip := exitAddress(peer, snap)
	if ip == "" || !gb(peer, "Online") || gb(peer, "ExitNode") {
		return nil, E(exitOther, 409)
	}
	lan := gb(gm(snap, "prefs"), "ExitNodeAllowLANAccess")
	fields := M{"exit_node": b, "allow_lan": lan}
	if err := s.checkLANSettings(fields, snap); err != nil {
		return nil, err
	}
	args, _, err := setArgs(fields, snap)
	if err != nil || len(args) != 1 || args[0] != "--exit-node="+ip {
		return nil, E(exitChanged, 409)
	}
	return []string{"set", args[0], "--exit-node-allow-lan-access=" + boolStr(lan)}, nil
}

// Never hold the global job lock during an internet check. The only write
// is a direct A -> B. Recheck ownership under the same locks as manual jobs.
func (s *Service) tryBackup(ctx context.Context, c, before M) {
	if !s.jobs.lock.TryLock() {
		return
	}
	defer s.jobs.lock.Unlock()
	if !s.profileGate.TryLock() {
		return
	}
	defer s.profileGate.Unlock()
	err := withOpLock(s.state, func() error {
		if ctx.Err() != nil || s.updateActive() || s.awgPending() || s.checkReboot("exit_failover", false) != nil {
			return E(exitChanged, 409)
		}
		_, pending := os.Lstat(filepath.Join(s.state, "lan-access-pending.json"))
		lan, e := netState(filepath.Join(s.state, "lan-access.json"))
		if !os.IsNotExist(pending) || e != nil || policyRevision(c) != policyRevision(readJSON(s.exitPath())) {
			return E(exitChanged, 409)
		}
		if gs(c, "profile") == "" || gs(c, "profile") != s.exitProfile() {
			return E(exitChanged, 409)
		}
		if lan != nil && gs(lan, "mode") != "off" {
			if _, e = networkOp(s, "lan-recover", M{}); e != nil {
				return e
			}
		}
		cur, e := s.ts.snapshot(true)
		if e != nil || policyRevision(gm(before, "prefs")) != policyRevision(gm(cur, "prefs")) ||
			!gb(exitPeer(before, exitSelected(before)), "Online") && gb(exitPeer(cur, exitSelected(cur)), "Online") {
			return E(exitChanged, 409)
		}
		args, e := s.backupArgs(c, cur)
		if e != nil {
			return e
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Write the attempt marker first. A timeout, lost response or restart
		// must never replay a command that might have succeeded.
		c["attempted"] = true
		if e = s.saveExit(c); e != nil {
			return e
		}
		s.event("exit_failover_attempt", M{})
		s.exit.mu.Lock()
		s.exit.last = exitSample{id: exitSelected(cur), realm: lanPeerRealm(cur), rev: policyRevision(c), state: "switching"}
		s.exit.mu.Unlock()
		_, cmdErr := s.ts.run(15*time.Second, true, args...)
		s.ts.invalidate()
		after, e := s.ts.snapshot(true)
		s.exit.mu.Lock()
		s.exit.last = exitSample{}
		s.exit.mu.Unlock()
		if e != nil || lanPeerRealm(after) != gs(c, "realm") || exitSelected(after) != gs(c, "backup") || s.exitProfile() != gs(c, "profile") ||
			gm(after, "prefs")["ExitNodeAllowLANAccess"] != gm(cur, "prefs")["ExitNodeAllowLANAccess"] {
			return E(exitChanged, 409)
		}
		s.event("exit_failover_selected", M{"reconciled": cmdErr != nil})
		s.requestExitCheck(after)
		return nil
	})
	if err != nil {
		s.exit.mu.Lock()
		s.exit.last.state = "switch_error"
		s.exit.mu.Unlock()
		s.event("exit_failover_blocked", M{})
	}
}
