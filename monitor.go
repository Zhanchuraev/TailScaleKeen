package main

import (
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// Snapshots are shared by all browser tabs, never written to flash.
// Active checks must not block readers of the passive snapshot.
type networkMonitor struct {
	passive, active monitorSample
}

type monitorSample struct {
	mu    sync.Mutex
	key   string
	at    time.Time
	value M
}

func (m *monitorSample) read(key string, ttl time.Duration, collect func() M) M {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.key != key || m.value == nil || time.Since(m.at) >= ttl {
		v := collect()
		m.key, m.at = key, time.Now()
		m.value = M{"at": m.at.Unix(), "data": v}
	}
	return m.value
}

func (m *monitorSample) last(key string) M {
	if !m.mu.TryLock() {
		return nil
	}
	defer m.mu.Unlock()
	if key != m.key || time.Since(m.at) > 5*time.Minute {
		return nil
	}
	return m.value
}

// A short equality token lets the UI discard late replies from another
// account or network. Omit timestamps and volatile traffic counters.
func monitorEpoch(snap M) string {
	self, prefs := gm(snap, "self"), gm(snap, "prefs")
	digest := sha256.Sum256(jsonBytes([]any{gs(self, "ID"), gs(self, "DNSName"), self["TailscaleIPs"],
		gs(prefs, "ControlURL"), gb(prefs, "CorpDNS"), gb(prefs, "RouteAll"), prefs["AdvertiseRoutes"],
		gs(snap, "backend_state"), gb(snap, "online"), gs(snap, "version")}))
	return hex.EncodeToString(digest[:12])
}

func (s *Service) networkSnapshot(check bool) (M, error) {
	snap, err := s.ts.snapshot(false)
	if err != nil {
		return nil, err
	}
	key := gs(snap, "monitor_epoch")
	if key == "" {
		key = monitorEpoch(snap)
	}
	passive := s.monitor.passive.read(key, 20*time.Second, func() M {
		return M{"routing": s.monitorRoutes(snap), "metrics": s.monitorMetrics()}
	})
	var active M
	if check {
		active = s.monitor.active.read(key, 15*time.Second, func() M { return s.monitorProbes(snap) })
	} else {
		active = s.monitor.active.last(key)
	}
	return M{"epoch": key, "sample": passive, "checks": active, "server_time": time.Now().Unix()}, nil
}
