package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// The caller verifies the selected peer ID before and after the probe. Binding
// to TUN alone does not distinguish an exit node from an advertised subnet.
func (s *Service) probeExitInternet(ctx context.Context) string {
	return checkExitInternet(ctx, s.tun, net.DefaultResolver.LookupNetIP, probeExec, exitProbeHTTPS)
}

type exitHTTPCheck func(context.Context, string, string, netip.Addr) string

const (
	exitProbeGoogle     = "www.gstatic.com"
	exitProbeCloudflare = "cp.cloudflare.com"
)

type exitProbeObservation struct {
	ip    netip.Addr
	state string
}

func checkExitInternet(ctx context.Context, tun string, lookup probeLookup, run probeCommand, check exitHTTPCheck) string {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return "timeout"
	}
	if !tunRE.MatchString(tun) {
		return "route"
	}
	table := run(ctx, time.Second, "ip", "-4", "route", "show", "table", "52")
	if ctx.Err() != nil {
		return "timeout"
	}
	if len(table) == 0 {
		return "route"
	}
	routes := keenRoutes(strings.ReplaceAll(string(table), "default ", "0.0.0.0/0 "))
	results := make(chan exitProbeObservation, 2)
	for _, host := range []string{exitProbeGoogle, exitProbeCloudflare} {
		go func() {
			query, done := context.WithTimeout(ctx, 1800*time.Millisecond)
			ips, err := lookup(query, "ip4", host+".")
			done()
			if err != nil || len(ips) == 0 || !exitProbePublic(ips[0].Unmap()) {
				results <- exitProbeObservation{state: "dns"}
				return
			}
			ip := ips[0].Unmap()
			if !exitProbeRoute(ctx, run, routes, tun, ip) {
				results <- exitProbeObservation{state: "route"}
				return
			}
			results <- exitProbeObservation{ip, check(ctx, tun, host, ip)}
		}()
	}
	var pair [2]exitProbeObservation
	for i := range pair {
		select {
		case <-ctx.Done():
			return "timeout"
		case obs := <-results:
			if ctx.Err() != nil {
				return "timeout"
			}
			if obs.state == "ok" {
				return "ok"
			}
			pair[i] = obs
		}
	}
	for _, reason := range []string{"route", "dns"} {
		if pair[0].state == reason || pair[1].state == reason {
			return reason
		}
	}
	if pair[0].state == "failed" && pair[1].state == "failed" && pair[0].ip != pair[1].ip {
		return "failed"
	}
	return "unknown"
}

func exitProbePublic(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(prefix).Contains(ip) {
			return false
		}
	}
	return true
}

func exitProbeRoute(ctx context.Context, run probeCommand, routes []keenRoute, tun string, ip netip.Addr) bool {
	var full, low, high bool
	for _, r := range routes {
		match := r.kind == "unicast" && r.device == tun
		if r.prefix.Contains(ip) && (!match || r.prefix.Bits() > 1) {
			return false
		}
		if !match || !r.prefix.Addr().Is4() {
			continue
		}
		switch r.prefix.Bits() {
		case 0:
			full = true
		case 1:
			if r.prefix.Addr().IsUnspecified() {
				low = true
			} else {
				high = true
			}
		}
	}
	if !full && !(low && high) {
		return false
	}
	// Match the bound socket, not an ordinary local request. Keenetic may
	// intentionally use WAN for unbound sockets and TUN for selected traffic.
	path := run(ctx, time.Second, "ip", "-4", "route", "get", ip.String(), "oif", tun)
	line, _, _ := strings.Cut(string(path), "\n")
	f := strings.Fields(line)
	return len(f) > 0 && f[0] == ip.String() && netArg(f, "dev") == tun && ctx.Err() == nil
}

var errExitProbeBind = errors.New("exit probe could not bind to tunnel")

func exitProbeHTTPS(ctx context.Context, tun, host string, ip netip.Addr) string {
	dialer := net.Dialer{
		Timeout: 3 * time.Second,
		Control: func(_, _ string, raw syscall.RawConn) error {
			var bindErr error
			err := raw.Control(func(fd uintptr) { bindErr = syscall.BindToDevice(int(fd), tun) })
			if err != nil || bindErr != nil {
				return errExitProbeBind
			}
			return nil
		},
	}
	// Single-use transport, no proxy or second resolution. The original host
	// is still checked by the TLS verifier. Never fall back to an unbound dial.
	t := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), "443"))
		},
	}
	defer t.CloseIdleConnections()
	return exitProbe204(ctx, host, t)
}

func exitProbe204(ctx context.Context, host string, transport http.RoundTripper) string {
	ctx, cancel := context.WithTimeout(ctx, 3800*time.Millisecond)
	defer cancel()
	path := "/"
	switch host {
	case exitProbeGoogle:
		path = "/generate_204"
	case exitProbeCloudflare:
		// Cloudflare's connectivity test is at the root of this host.
	default:
		return "unknown"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return "unknown"
	}
	// Exactly one request, ignoring redirect destinations and response bodies.
	resp, err := transport.RoundTrip(req)
	if err != nil {
		switch {
		case errors.Is(err, errExitProbeBind), errors.Is(err, syscall.ENETUNREACH),
			errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.EADDRNOTAVAIL):
			return "route"
		case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT),
			errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNREFUSED):
			return "failed"
		default:
			return "unknown"
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return "ok"
	}
	return "unknown"
}
