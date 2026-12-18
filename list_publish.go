package main

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"tailscalekeen/internal/peerfeed"
	"time"
)

func (s *Service) listCatalog(snap, cfg M, scope string) []peerfeed.List {
	view := M{}
	s.publicDNS.include(cfg, view)
	addresses, _ := view["dns_addresses"].(publicAnswers)
	rows, _ := cfg["catalog"].([]any)
	merged, _ := s.learnedCatalog(cfg, scope)
	var result []peerfeed.List
	live := publicLive(snap)
	owned := slices.DeleteFunc(slices.Clone(strList(cfg["owned"])), func(v string) bool { return !slices.Contains(live, v) })
	for i, item := range rows {
		row, _ := item.(M)
		if !gb(row, "enabled") || gs(row, "kind") != "list" {
			continue
		}
		roots := strList(row["entries"])
		l := peerfeed.NewList(gs(row, "name"), strList(merged[i].(M)["entries"]), addresses, owned, listPrefix)
		// Never publish other readers' query history.
		l.Domains = slices.DeleteFunc(l.Domains, func(host string) bool { return !slices.Contains(roots, host) })
		result = append(result, l)
	}
	return result
}

func (s *Service) listReply(ctx context.Context, realm string, remote net.Addr, q peerfeed.Request) (peerfeed.Reply, error) {
	none := peerfeed.Reply{}
	a, e := netip.ParseAddrPort(remote.String())
	if e != nil || !a.Addr().Is4() || s.updateActive() {
		return none, peerfeed.Err
	}
	caller := listCaller(ctx, remote.String())
	if caller == "" {
		return none, peerfeed.Err
	}
	snap, e := s.ts.snapshot(false)
	if e != nil || lanPeerRealm(snap) != realm || idOf(gm(snap, "self")) != q.Target || listPeer(snap, caller) != a.Addr() {
		return none, peerfeed.Err
	}
	ids := s.listReaders(snap)
	if !slices.Contains(ids, caller) {
		return none, peerfeed.Err
	}
	cfg, e := s.publicConfig(snap)
	if e != nil || !gb(cfg, "enabled") || cfg["pending"] != nil {
		return none, peerfeed.Err
	}
	scope := listScope(cfg, ids)
	lists := s.listCatalog(snap, cfg, scope)
	reply, e := peerfeed.Respond(ctx, q, q.Target, lists, listPrefix, listDomain, func(ctx context.Context, d string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip4", d)
	}, func(k, d string) {
		if !slices.ContainsFunc(lists, func(l peerfeed.List) bool { return l.Key == k && slices.Contains(l.Domains, d) }) {
			s.sharing.discovered.Learn(scope, k, d)
		}
	})
	if e != nil || ctx.Err() != nil {
		return none, peerfeed.Err
	}
	after, e := s.publicConfig(snap)
	if e != nil || !gb(after, "enabled") || after["pending"] != nil || listScope(after, s.listReaders(snap)) != scope {
		return none, peerfeed.Err
	}
	return reply, nil
}
func (s *Service) shareTarget() (string, string) {
	if files, _ := filepath.Glob(filepath.Join(s.state, "list-readers-*.json")); len(files) == 0 || s.updateActive() {
		return "", ""
	}
	snap, e := s.ts.snapshot(false)
	if e != nil || len(s.listReaders(snap)) == 0 || !gb(snap, "online") || gs(snap, "backend_state") != "Running" {
		return "", ""
	}
	cfg, e := s.publicConfig(snap)
	if e != nil || !gb(cfg, "enabled") || !hasLists(cfg["catalog"]) {
		return "", ""
	}
	ip := listIP(gm(snap, "self"))
	if !ip.IsValid() {
		return "", ""
	}
	return lanPeerRealm(snap), net.JoinHostPort(ip.String(), peerfeed.Port)
}
func (s *Service) watchLists(ctx context.Context) {
	var current string
	var stop context.CancelFunc
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		realm, address := s.shareTarget()
		if current != realm+address || s.sharing.listening.Load() == nil {
			if stop != nil {
				stop()
				stop = nil
			}
			s.sharing.listening.Store(nil)
			current = ""
			if address != "" {
				lc := net.ListenConfig{Control: listSocket(s.tun)}
				if ln, e := lc.Listen(ctx, "tcp4", address); e == nil {
					sub, cancel := context.WithCancel(ctx)
					stop = cancel
					current = realm + address
					marker := &realm
					s.sharing.listening.Store(marker)
					go func() {
						defer s.sharing.listening.CompareAndSwap(marker, nil)
						peerfeed.Serve(sub, ln, func(ctx context.Context, addr net.Addr, q peerfeed.Request) (peerfeed.Reply, error) {
							return s.listReply(ctx, realm, addr, q)
						}, listDomain)
					}()
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
