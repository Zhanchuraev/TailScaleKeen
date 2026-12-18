package main

import (
	"context"
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"

	"tailscalekeen/internal/peerfeed"
)

const listRefused = "Списки недоступны. Проверьте разрешение на источнике, его версию и доступ по TCP 42587 внутри Tailscale."
const listAccessStale = "Обновите страницу и проверьте доступ к спискам."

type listSharing struct {
	discovered peerfeed.Discoveries
	listening  atomic.Pointer[string]
}

func listDomain(d string) bool { return d != "" && siteDomain(d) == d && !strings.ContainsAny(d, ":/") }
func listIP(row M) netip.Addr {
	for _, s := range strList(row["TailscaleIPs"]) {
		ip, e := netip.ParseAddr(s)
		if e == nil && netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && ip.String() != "100.100.100.100" {
			return ip
		}
	}
	return netip.Addr{}
}

func listPeer(snap M, id string) netip.Addr {
	if !lanPeerID.MatchString(id) || gs(snap, "backend_state") != "Running" || !gb(snap, "online") || id == idOf(gm(snap, "self")) {
		return netip.Addr{}
	}
	var ip netip.Addr
	for _, p := range nativeMaps(snap["peers"]) {
		if id != idOf(p) {
			continue
		}
		if ip.IsValid() || !gb(p, "Online") || gb(p, "Expired") {
			return netip.Addr{}
		}
		ip = listIP(p)
	}
	return ip
}
func listDialer(tun string, snap M) peerfeed.Dial {
	ip := listIP(gm(snap, "self"))
	return func(ctx context.Context, n, addr string) (net.Conn, error) {
		if !ip.IsValid() {
			return nil, peerfeed.Err
		}
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: ip.AsSlice()}, Control: listSocket(tun)}
		return dialer.DialContext(ctx, "tcp4", addr)
	}
}
func remoteLists(ctx context.Context, tun string, snap M, id string) ([]peerfeed.List, error) {
	ip := listPeer(snap, id)
	if !ip.IsValid() {
		return nil, E(listRefused, 409)
	}
	r, e := peerfeed.Exchange(ctx, listDialer(tun, snap), ip, peerfeed.Request{Version: 1, Target: id}, listPrefix, listDomain)
	if e != nil {
		return nil, E(listRefused, 409)
	}
	return r.Lists, nil
}
func (s *Service) accessPath(snap M) string {
	return filepath.Join(s.state, "list-readers-"+lanPeerRealm(snap)+".json")
}
func (s *Service) listReaders(snap M) []string {
	a := readJSON(s.accessPath(snap))
	ids, ok := netStrings(a["readers"])
	if !ok || len(ids) > 64 || gs(a, "realm") != lanPeerRealm(snap) {
		return []string{}
	}
	return ids
}
func accessRev(snap M, ids []string) string {
	return policyRevision(M{"realm": lanPeerRealm(snap), "readers": ids})
}
func (s *Service) accessView(snap, view M) {
	ids := s.listReaders(snap)
	view["readers"] = ids
	view["reader_revision"] = accessRev(snap, ids)
	view["list_realm"] = lanPeerRealm(snap)
	ready := s.sharing.listening.Load()
	view["reader_ready"] = ready != nil && *ready == lanPeerRealm(snap)
}
func readAccessIDs(snap, data M, prior []string) ([]string, error) {
	ids, ok := netStrings(data["readers"])
	if !ok || len(data) != 2 || len(ids) > 64 || gs(data, "revision") != accessRev(snap, prior) || idOf(gm(snap, "self")) == "" || gs(gm(snap, "prefs"), "ControlURL") == "" || gs(snap, "backend_state") != "Running" || !gb(snap, "online") {
		return nil, E(listAccessStale, 409)
	}
	peers := map[string]bool{}
	for _, p := range nativeMaps(snap["peers"]) {
		if !gb(p, "Expired") && listIP(p).IsValid() {
			peers[idOf(p)] = true
		}
	}
	for _, id := range ids {
		if !lanPeerID.MatchString(id) || len(id) > 96 || id == idOf(gm(snap, "self")) || !peers[id] && !slices.Contains(prior, id) {
			return nil, E(listAccessStale, 409)
		}
	}
	slices.Sort(ids)
	return append([]string{}, slices.Compact(ids)...), nil
}
func (s *Service) setListReaders(data M) (M, error) {
	if !s.jobs.lock.TryLock() {
		return nil, E(listAccessStale, 409)
	}
	defer s.jobs.lock.Unlock()
	if !s.profileGate.TryLock() {
		return nil, E(listAccessStale, 409)
	}
	defer s.profileGate.Unlock()
	err := withOpLock(s.state, func() error {
		snap, e := s.ts.snapshot(true)
		if e != nil {
			return e
		}
		ids, e := readAccessIDs(snap, data, s.listReaders(snap))
		if e != nil {
			return e
		}
		if s.updateActive() || s.awgPending() {
			return E(listAccessStale, 409)
		}
		if len(ids) == 0 {
			if e = os.Remove(s.accessPath(snap)); e != nil && !os.IsNotExist(e) {
				return e
			}
		} else if e = writeJSON(s.accessPath(snap), M{"realm": lanPeerRealm(snap), "readers": ids}); e != nil {
			return e
		}
		s.event("list_access_changed", M{"count": len(ids)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return M{"ok": true}, nil
}

func (s *Service) fetchListView(ctx context.Context, data M) (M, error) {
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	if len(data) != 2 || gs(data, "realm") != lanPeerRealm(snap) {
		return nil, E(listAccessStale, 409)
	}
	lists, err := remoteLists(ctx, s.tun, snap, gs(data, "source"))
	if err != nil {
		return nil, err
	}
	return M{"lists": lists}, nil
}

// Ask the local daemon which node owns this TCP peer. Never rely on
// caller-supplied headers or names, or on forwarding from the LAN.
func listCaller(ctx context.Context, remote string) string {
	for _, path := range []string{"/var/run/tailscale/tailscaled.sock", "/opt/var/run/tailscale/tailscaled.sock"} {
		if _, e := os.Stat(path); e != nil {
			continue
		}
		t := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}
		req, e := http.NewRequestWithContext(ctx, "GET", "http://local-tailscaled.sock/localapi/v0/whois?addr="+url.QueryEscape(remote), nil)
		if e != nil {
			return ""
		}
		resp, e := t.RoundTrip(req)
		if e != nil {
			return ""
		}
		defer resp.Body.Close()
		var body struct{ Node struct{ StableID string } }
		if resp.StatusCode == 200 && json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&body) == nil {
			return body.Node.StableID
		}
		return ""
	}
	return ""
}
func listScope(cfg M, ids []string) string {
	return policyRevision(M{"realm": cfg["realm"], "entries": cfg["catalog"], "readers": ids})
}
func (s *Service) learnedCatalog(cfg M, scope string) ([]any, bool) {
	out := []any{}
	changed := false
	rows, _ := cfg["catalog"].([]any)
	for _, raw := range rows {
		row, _ := raw.(M)
		if gb(row, "enabled") && gs(row, "kind") == "list" {
			roots := strList(row["entries"])
			merged := slices.Clone(roots)
			for _, host := range s.sharing.discovered.For(scope, peerfeed.Key(gs(row, "name"))) {
				if listDomain(host) && !slices.Contains(merged, host) && slices.ContainsFunc(roots, func(d string) bool { return listDomain(d) && peerfeed.Under(host, d) }) {
					merged = append(merged, host)
				}
			}
			if len(merged) > len(roots) {
				row = maps.Clone(row)
				row["entries"] = publicList(merged)
				changed = true
			}
		}
		out = append(out, row)
	}
	return out, changed
}
