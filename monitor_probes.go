package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// These are explicit, bounded observations, never a periodic health poll.
// Only status codes, local MTU and numeric DERP region timings leave this file.
// Commands and targets come from the daemon/config, never the request body.
func (s *Service) monitorProbes(snap M) M {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	var control M
	done := make(chan struct{})
	go func() {
		defer close(done)
		control = probeControl(ctx, gs(gm(snap, "prefs"), "ControlURL"), net.DefaultResolver.LookupNetIP, probeHTTPS)
	}()
	result := M{"adguard": "unknown", "adguard_configured": false, "mtu": 0, "mtu_state": "unknown",
		"magic": "unknown", "derp": "unknown", "regions": []M{}}
	if link, err := net.InterfaceByName(s.tun); err == nil && link.MTU > 0 {
		result["mtu"] = link.MTU
		// Linux interface MTU, not a path MTU measurement.
		result["mtu_state"] = "ok"
		if link.MTU < 1280 {
			result["mtu_state"] = "warn"
		}
	}
	if fields := bytes.Fields(probeExec(ctx, time.Second, "pidof", "AdGuardHome")); len(fields) > 0 {
		if pid, err := strconv.Atoi(string(fields[0])); err == nil && pid > 0 {
			result["adguard"] = "ok"
		}
	}
	if gs(snap, "backend_state") == "Running" && s.ts != nil {
		select {
		case clientToolSlot <- struct{}{}:
			defer func() { <-clientToolSlot }()
			probeTailnet(ctx, result, snap, s.ts.bin, probeExec)
		default: // Another foreground check owns the CLI. Keep partial results.
		}
	}
	<-done
	for key, value := range control {
		result[key] = value
	}
	return result
}

type probeCommand func(context.Context, time.Duration, string, ...string) []byte

func probeExec(parent context.Context, timeout time.Duration, program string, args ...string) []byte {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var out monitorCommandBuffer
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil || out.overflow || ctx.Err() != nil {
		return nil
	}
	return []byte(out.text.String())
}

type probeLookup func(context.Context, string, string) ([]netip.Addr, error)
type probeHealth func(context.Context, string, netip.Addr) (string, bool)

func probeControl(ctx context.Context, raw string, lookup probeLookup, health probeHealth) M {
	result := M{"control4": "unknown", "control6": "unknown", "https4": false, "https6": false, "dns": "unknown"}
	validated, err := validateServer(raw)
	if err != nil {
		return result
	}
	u, err := url.Parse(validated)
	if err != nil || u.Path != "" || strings.ContainsAny(validated, "?#") || strings.HasSuffix(u.Host, ":") {
		return result
	}
	if p := u.Port(); p != "" {
		if port, e := strconv.ParseUint(p, 10, 16); e != nil || port == 0 {
			return result
		}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	literal, err := netip.ParseAddr(host)
	if err == nil {
		if literal.Zone() != "" || !literal.IsGlobalUnicast() || literal.Is4In6() {
			return result
		}
		result["dns"] = "na"
	} else if clientDomain(host) == "" {
		return result
	}
	// Tailscale Cloud does not expose a compatible Headscale /health API.
	cloud := host == "controlplane.tailscale.com" || host == "login.tailscale.com" || host == "control.tailscale.com"

	type observation struct {
		family, state   string
		resolved, https bool
	}
	replies := make(chan observation, 2)
	for _, family := range []string{"4", "6"} {
		go func() {
			reply := observation{family: family, state: "na"}
			defer func() { replies <- reply }()
			ips := []netip.Addr{literal}
			if !literal.IsValid() {
				query, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				addresses, e := lookup(query, "ip"+family, host)
				cancel()
				if e != nil {
					var dnsErr *net.DNSError
					if !cloud && (!errors.As(e, &dnsErr) || !dnsErr.IsNotFound) {
						reply.state = "unknown"
					}
					return
				}
				ips = addresses
			}
			attempts := 0
			for _, ip := range ips {
				// LookupNetIP can represent IPv4 from /etc/hosts as a mapped address.
				if family == "4" {
					ip = ip.Unmap()
				}
				if !ip.IsValid() || ip.Is4() != (family == "4") || ip.Is4In6() || ip.Zone() != "" {
					continue
				}
				reply.resolved = true
				if cloud {
					return
				}
				if !ip.IsGlobalUnicast() {
					reply.state = "unknown"
					continue
				}
				// Probe at most two answers per family, keeping the original HTTPS name.
				probe, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
				state, https := health(probe, validated+"/health", ip)
				cancel()
				reply.https = reply.https || https
				if state == "ok" {
					reply.state = "ok"
					return
				}
				if attempts == 0 || state == "warn" || (reply.state == "unreachable" && state != "unreachable") {
					reply.state = state
				}
				attempts++
				if attempts == 2 || ctx.Err() != nil {
					return
				}
			}
		}()
	}
	resolved := false
	for range 2 {
		o := <-replies
		result["control"+o.family] = o.state
		result["https"+o.family] = o.https
		resolved = resolved || o.resolved
	}
	if !literal.IsValid() {
		result["dns"] = "warn"
		if resolved {
			result["dns"] = "ok"
		}
	}
	return result
}

func probeHTTPS(ctx context.Context, target string, ip netip.Addr) (string, bool) {
	// No redirects, credentials, proxy, cookies, or repeat lookup. Go still
	// validates the configured hostname and chain, even for a pinned dial IP.
	transport := &http.Transport{
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		},
	}
	defer transport.CloseIdleConnections()
	return probeHealthHTTP(ctx, target, transport)
}

func probeHealthHTTP(ctx context.Context, target string, transport http.RoundTripper) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "unknown", false
	}
	// RoundTrip makes exactly this request. A redirect is a response, not a
	// new endpoint to contact.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EADDRNOTAVAIL) {
			return "unreachable", false
		}
		return "warn", false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return "warn", true
	}
	if resp.StatusCode != http.StatusOK {
		return "unknown", true
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	var health struct{ Status string }
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &health) != nil {
		return "unknown", true
	}
	switch health.Status {
	case "pass", "ok":
		return "ok", true
	case "fail", "error":
		return "warn", true
	}
	return "unknown", true
}

func probeTailnet(ctx context.Context, result, snap M, bin string, run probeCommand) {
	// Keep CLI processes sequential; on Entware, each uses significant RAM.
	cfg := clientDNSReport(run(ctx, 1500*time.Millisecond, bin, "dns", "status", "--json"))
	if gs(cfg, "state") == "ok" {
		for _, k := range []string{"resolvers", "system", "fallback"} {
			for _, addr := range strList(cfg[k]) {
				if probeAdguardResolver(addr) {
					result["adguard_configured"] = true
				}
			}
		}
		result["magic"] = probeMagic(ctx, snap, cfg, bin, run)
	}

	// Avoid launching netcheck without a current map. The CLI may otherwise
	// fall back to a public DERP map unrelated to this particular tailnet.
	var current struct {
		Regions map[int]struct{ RegionID int }
	}
	raw := run(ctx, 1500*time.Millisecond, bin, "debug", "derp-map")
	if json.Unmarshal(raw, &current) != nil || current.Regions == nil {
		return
	}
	if len(current.Regions) == 0 {
		result["derp"] = "off"
		return
	}
	for id, r := range current.Regions {
		if id < 1 || r.RegionID != id {
			return
		}
	}
	var report struct{ RegionLatency map[int]time.Duration }
	raw = run(ctx, 6*time.Second, bin, "netcheck", "--format=json")
	if json.Unmarshal(raw, &report) != nil || report.RegionLatency == nil {
		return
	}
	if len(report.RegionLatency) == 0 {
		result["derp"] = "warn"
		return
	}
	ids := make([]int, 0, len(report.RegionLatency))
	for id, d := range report.RegionLatency {
		if _, ok := current.Regions[id]; !ok || d <= 0 || d > time.Minute {
			return
		}
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := report.RegionLatency[ids[i]], report.RegionLatency[ids[j]]
		if a == b {
			return ids[i] < ids[j]
		}
		return a < b
	})
	regions := make([]M, min(32, len(ids)))
	for i, id := range ids[:len(regions)] {
		regions[i] = M{"code": strconv.Itoa(id), "ms": float64(report.RegionLatency[id]) / float64(time.Millisecond)}
	}
	result["derp"] = "ok"
	result["regions"] = regions
}

func probeMagic(ctx context.Context, snap, cfg M, bin string, run probeCommand) string {
	// Only ask the daemon about itself. Never pass a private node name to
	// net.LookupIP or query a peer selected by the caller.
	self, tailnet := gm(snap, "self"), gm(snap, "tailnet")
	if !gb(cfg, "magic") {
		if enabled, ok := tailnet["MagicDNSEnabled"].(bool); ok && !enabled {
			return "off"
		}
		return "unknown"
	}
	host := clientDNSName(self, tailnet)
	if host == "" || host != gs(cfg, "name") || clientDomain(gs(tailnet, "MagicDNSSuffix")) != gs(cfg, "suffix") {
		return "unknown"
	}
	expected := strList(self["TailscaleIPs"])
	rr := ""
	for _, addr := range expected {
		if ip, err := netip.ParseAddr(addr); err == nil && ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.Is4In6() {
			if ip.Is4() {
				rr = "A"
				break
			}
			rr = "AAAA"
		}
	}
	if rr == "" {
		return "unknown"
	}
	answer := clientDNSAnswer(run(ctx, 2*time.Second, bin, "dns", "query", "--json", host+".", rr), host, rr, expected)
	if gs(answer, "state") == "unsupported" {
		return "unknown"
	}
	if gb(answer, "matches") {
		return "ok"
	}
	return "warn"
}

// Recognizing a known public endpoint in the configured resolver lists
// does not prove that traffic passes through it or that filtering is active.
func probeAdguardResolver(addr string) bool {
	if a, err := netip.ParseAddrPort(addr); err == nil {
		addr = a.Addr().String()
	} else if u, err := url.Parse(addr); err == nil && u.Hostname() != "" {
		addr = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	}
	switch addr {
	case "dns.adguard-dns.com", "unfiltered.adguard-dns.com", "family.adguard-dns.com",
		"dns.adguard.com", "dns-unfiltered.adguard.com", "dns-family.adguard.com",
		"94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141", "94.140.14.15", "94.140.15.16",
		"2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff", "2a10:50c0::1:ff", "2a10:50c0::2:ff", "2a10:50c0::bad1:ff", "2a10:50c0::bad2:ff":
		return true
	}
	return false
}
