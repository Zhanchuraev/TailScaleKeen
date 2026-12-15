package main

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Read-only, on-demand client checks. Only one request at a time: DNS launches
// an Entware executable, and a quiet peer can tie up a daemon ping for 5s.
// Results never go into the job log or into the downloadable support report.
var clientToolSlot = make(chan struct{}, 1)

func (s *Service) clientTools(in M) (M, error) {
	kind := gs(in, "kind")
	switch kind {
	case "dns", "suggest":
		if len(in) != 1 {
			return nil, E("Это действие не принимает параметров")
		}
	case "summary", "icmp", "peerapi", "a", "aaaa":
		if len(in) != 3 || gs(in, "id") == "" || gs(in, "target") == "" {
			return nil, E("Выберите известный узел сети")
		}
	default:
		return nil, E("Неизвестная проверка")
	}
	select {
	case clientToolSlot <- struct{}{}:
		defer func() { <-clientToolSlot }()
	default:
		return nil, E("Роутер занят. Повторите запрос.", 503)
	}
	if kind == "dns" {
		return clientDNSReport(s.clientDNSJSON("status", "--json")), nil
	}
	// Each check waits at most 5 s. Preserve partial results and leave time
	// for the HTTP response before the panel's 45 s request timeout, even
	// after a slow socket lookup.
	lastStart := time.Now().Add(35 * time.Second)

	// Read a fresh map even if the dashboard is cached. Never accept a raw
	// hostname, URL, socket path, DNS server or command-line flag from a client.
	r, err := s.ts.run(5*time.Second, false, "status", "--json")
	var status struct {
		Self, CurrentTailnet M
		BackendState         string
		Peer                 map[string]M
	}
	if err != nil || r.Code != 0 || json.Unmarshal([]byte(r.Stdout), &status) != nil || status.BackendState != "Running" || idOf(status.Self) == "" {
		return M{"state": "offline"}, nil
	}
	if kind == "suggest" {
		var suggestion struct{ ID string }
		path, e := awgSocket(idOf(status.Self))
		if e != nil || awgLocal(path, "GET", "suggest-exit-node", nil, &suggestion) != nil {
			return M{"state": "unsupported"}, nil
		}
		return clientSuggestion(status.Peer, suggestion.ID), nil
	}

	target := gs(in, "target")
	peer := clientPeer(status.Peer, gs(in, "id"), target)
	if peer == nil {
		return nil, E("Выберите известный узел сети", 409)
	}
	result := M{"state": "ok", "target": target}
	if kind == "summary" || kind == "icmp" || kind == "peerapi" {
		types := []string{"disco", "TSMP", "ICMP", "peerapi"}
		if kind == "icmp" {
			types = []string{"ICMP"}
		}
		if kind == "peerapi" {
			types = []string{"peerapi"}
		}
		socket, e := awgSocket(idOf(status.Self))
		for _, typ := range types {
			var ping clientPong
			query := url.Values{"type": {typ}, "ip": {target}, "size": {"0"}}
			if e != nil {
				result[typ] = M{"state": "unsupported"}
				continue
			}
			if time.Now().After(lastStart) {
				result[typ] = M{"state": "skipped"}
				continue
			}
			if awgLocal(socket, "POST", "ping?"+query.Encode(), nil, &ping) != nil {
				// LocalAPI did not report a probe. Don't charge an API failure
				// against the peer's ICMP response statistics.
				result[typ] = M{"state": "unsupported"}
				continue
			}
			result[typ] = ping.summary(target)
		}
	}
	if kind == "summary" || kind == "a" || kind == "aaaa" {
		host := clientDNSName(peer, status.CurrentTailnet)
		result["host"] = host
		for _, rr := range []string{"A", "AAAA"} {
			if kind != "summary" && !strings.EqualFold(kind, rr) {
				continue
			}
			if host == "" {
				result[rr] = M{"state": "no-magic"}
				continue
			}
			if time.Now().After(lastStart) {
				result[rr] = M{"state": "skipped"}
				continue
			}
			b := s.clientDNSJSON("query", "--json", host+".", rr)
			result[rr] = clientDNSAnswer(b, host, rr, strList(peer["TailscaleIPs"]))
		}
	}
	return result, nil
}

func clientSuggestion(peers map[string]M, id string) M {
	if id != "" {
		for _, p := range peers {
			if idOf(p) == id && gb(p, "Online") && gb(p, "ExitNodeOption") {
				return M{"state": "ok", "id": id}
			}
		}
	}
	return M{"state": "no-suggestion"}
}

func clientPeer(peers map[string]M, id, ip string) M {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.IsGlobalUnicast() || a.Zone() != "" || a.Is4In6() || id == "" {
		return nil
	}
	for _, p := range peers {
		if idOf(p) == id && contains(strList(p["TailscaleIPs"]), ip) {
			return p
		}
	}
	return nil
}

// The daemon's ping endpoint mirrors the CLI's four ping types. Avoid
// parsing localized console output. A TSMP success does not imply direct UDP.
type clientPong struct {
	IP, Err, Endpoint, PeerRelay string
	IsLocalIP                    bool
	LatencySeconds               *float64
	DERPRegionID                 int
}

func (p clientPong) summary(target string) M {
	if p.Err != "" || p.IsLocalIP || p.IP != target || p.LatencySeconds == nil || *p.LatencySeconds < 0 || *p.LatencySeconds > 60 {
		return M{"state": "no-reply"}
	}
	r := M{"state": "ok", "ms": *p.LatencySeconds * 1000}
	switch {
	case p.PeerRelay != "":
		r["path"] = "relay"
	case p.DERPRegionID > 0:
		r["path"] = "derp"
		r["region"] = p.DERPRegionID
	case p.Endpoint != "":
		r["path"] = "direct"
	}
	return r
}

func (s *Service) clientDNSJSON(args ...string) []byte {
	r, e := s.ts.run(5*time.Second, false, append([]string{"dns"}, args...)...)
	if e != nil || r.Code != 0 || len(r.Stdout) > 1<<20 {
		return nil
	}
	return []byte(r.Stdout)
}

func clientDomain(s string) string {
	s = strings.TrimSuffix(strings.ToLower(s), ".")
	if s == "" || len(s) > 253 {
		return ""
	}
	for _, v := range strings.Split(s, ".") {
		if v == "" || len(v) > 63 || v[0] == '-' || v[len(v)-1] == '-' {
			return ""
		}
		for _, c := range v {
			if c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
				return ""
			}
		}
	}
	return s
}

func clientDNSName(peer, tailnet M) string {
	host := clientDomain(gs(peer, "DNSName"))
	domain := clientDomain(gs(tailnet, "MagicDNSSuffix"))
	if domain == "" || !gb(tailnet, "MagicDNSEnabled") || !strings.HasSuffix(host, "."+domain) {
		return ""
	}
	return host
}

// The JSON schema may grow new fields. In particular do not echo raw errors,
// resolver URL credentials, custom records, device identifiers or DNS tokens.
func clientDNSAnswer(b []byte, host, rr string, expected []string) M {
	var record struct {
		Name, QueryType, ResponseCode string
		Answers                       []struct {
			Name, Class, Type, Body string
			TTL                     uint32
		}
	}
	if json.Unmarshal(b, &record) != nil || clientDomain(record.Name) != host || record.QueryType != rr || record.ResponseCode == "" {
		return M{"state": "unsupported"}
	}
	if record.ResponseCode == "RCodeNameError" {
		return M{"state": "not-found"}
	}
	if record.ResponseCode != "RCodeSuccess" {
		return M{"state": "failed"}
	}
	var answers []string
	var ttl uint32
	matches := true
	for _, answer := range record.Answers {
		if answer.Class != "ClassINET" || answer.Type != "Type"+rr || clientDomain(answer.Name) != host {
			continue
		}
		addr, err := netip.ParseAddr(answer.Body)
		if err != nil || addr.Zone() != "" || addr.Is4() != (rr == "A") {
			continue
		}
		if !contains(expected, addr.String()) {
			matches = false
		}
		if len(answers) == 0 || answer.TTL < ttl {
			ttl = answer.TTL
		}
		if len(answers) < 8 && !contains(answers, addr.String()) {
			answers = append(answers, addr.String())
		}
	}
	if len(answers) == 0 {
		return M{"state": "empty"}
	}
	return M{"state": "ok", "matches": matches, "answers": answers, "ttl": ttl}
}

type clientResolver struct{ Addr string }

func clientResolvers(rs []clientResolver) []string {
	var result []string
	for _, r := range rs {
		addr := ""
		if a, e := netip.ParseAddr(r.Addr); e == nil && a.Zone() == "" {
			addr = a.String()
		} else if a, e := netip.ParseAddrPort(r.Addr); e == nil && a.Addr().Zone() == "" {
			addr = a.String()
		} else if u, e := url.Parse(r.Addr); e == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" {
			// Preserve only the transport and authority. DoH paths often include IDs.
			if a, e := netip.ParseAddr(u.Hostname()); e == nil && a.Zone() == "" || clientDomain(u.Hostname()) != "" {
				addr = u.Scheme + "://" + u.Host
			}
		}
		if addr != "" && !contains(result, addr) {
			result = append(result, addr)
		}
		if len(result) == 16 {
			break
		}
	}
	return result
}

func clientDomainList(vs []string) []string {
	var out []string
	for _, v := range vs {
		if s := clientDomain(v); s != "" && !contains(out, s) {
			out = append(out, s)
		}
		if len(out) == 32 {
			break
		}
	}
	return out
}

func clientDNSReport(b []byte) M {
	var cfg struct {
		TailscaleDNS   *bool
		CurrentTailnet *struct {
			MagicDNSEnabled             bool
			MagicDNSSuffix, SelfDNSName string
		}
		Resolvers, FallbackResolvers []clientResolver
		SearchDomains, CertDomains   []string
		SplitDNSRoutes               map[string][]clientResolver
		SystemDNS                    *struct{ Nameservers []string }
	}
	if json.Unmarshal(b, &cfg) != nil || cfg.TailscaleDNS == nil {
		return M{"state": "unsupported"}
	}
	if cfg.CurrentTailnet == nil {
		return M{"state": "offline"}
	}
	result := M{"state": "ok", "accept_dns": *cfg.TailscaleDNS, "magic": cfg.CurrentTailnet.MagicDNSEnabled,
		"suffix": clientDomain(cfg.CurrentTailnet.MagicDNSSuffix), "name": clientDomain(cfg.CurrentTailnet.SelfDNSName),
		"resolvers": clientResolvers(cfg.Resolvers), "fallback": clientResolvers(cfg.FallbackResolvers),
		"search": clientDomainList(cfg.SearchDomains), "certs": clientDomainList(cfg.CertDomains)}
	if cfg.SystemDNS != nil {
		var rs []clientResolver
		for _, addr := range cfg.SystemDNS.Nameservers {
			rs = append(rs, clientResolver{Addr: addr})
		}
		result["system"] = clientResolvers(rs)
	}
	var keys []string
	for domain := range cfg.SplitDNSRoutes {
		if clientDomain(domain) != "" {
			keys = append(keys, domain)
		}
	}
	sort.Strings(keys)
	result["split_count"] = len(keys)
	var routes []M
	for _, domain := range keys {
		servers := cfg.SplitDNSRoutes[domain]
		routes = append(routes, M{"domain": clientDomain(domain), "resolvers": clientResolvers(servers), "internal": len(servers) == 0})
		if len(routes) == 32 {
			break
		}
	}
	result["split"] = routes
	return result
}
