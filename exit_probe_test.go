package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestExitProbeEvidence(t *testing.T) {
	const tun = "opkgtun7"
	const table = "default dev opkgtun7 scope link\n100.64.0.0/10 dev opkgtun7"
	const split = "0.0.0.0/1 dev opkgtun7\n128.0.0.0/1 dev opkgtun7"
	for _, tc := range []struct {
		name, table, dev, first, left, right, want string
	}{
		{"one healthy", table, tun, "142.250.1.1", "failed", "ok", "ok"},
		{"two failures", table, tun, "::ffff:142.250.1.1", "failed", "failed", "failed"},
		{"split default", split, tun, "142.250.1.1", "failed", "failed", "failed"},
		{"single half", "128.0.0.0/1 dev opkgtun7", tun, "142.250.1.1", "", "", "route"},
		{"ambiguous", table, tun, "142.250.1.1", "unknown", "failed", "unknown"},
		{"same address", table, tun, "104.16.1.1", "failed", "failed", "unknown"},
		{"dns unavailable", table, tun, "", "", "failed", "dns"},
		{"private answer", table, tun, "192.168.10.1", "", "failed", "dns"},
		{"tailnet answer", table, tun, "100.64.0.3", "", "failed", "dns"},
		{"v6 only", table, tun, "2001:4860:4860::8888", "", "failed", "dns"},
		{"unconfirmed route", table, "eth0", "142.250.1.1", "", "", "route"},
		{"unexpected tunnel", table, "opkgtun0", "142.250.1.1", "", "", "route"},
		{"missing table", "", tun, "142.250.1.1", "", "", "route"},
		{"wrong default", "default dev eth0", tun, "142.250.1.1", "", "", "route"},
		{"specific subnet", table + "\n142.250.0.0/16 dev opkgtun7", tun, "142.250.1.1", "", "failed", "route"},
		{"throw route", table + "\nthrow 142.250.1.1", tun, "142.250.1.1", "", "failed", "route"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(ctx context.Context, family, host string) ([]netip.Addr, error) {
				if family != "ip4" {
					t.Errorf("unexpected lookup %s", family)
				}
				switch host {
				case "www.gstatic.com.":
					if tc.first == "" {
						return nil, &net.DNSError{}
					}
					return []netip.Addr{netip.MustParseAddr(tc.first)}, nil
				case "cp.cloudflare.com.":
					return []netip.Addr{netip.MustParseAddr("104.16.1.1")}, nil
				}
				t.Errorf("unexpected host %s", host)
				return nil, nil
			}
			run := func(ctx context.Context, timeout time.Duration, prog string, args ...string) []byte {
				if _, ok := ctx.Deadline(); !ok || prog != "ip" || timeout > time.Second {
					t.Error("unexpected command or missing timeout")
				}
				if strings.Join(args, " ") == "-4 route show table 52" {
					return []byte(tc.table)
				}
				if len(args) != 6 || strings.Join(args[:3], " ") != "-4 route get" || args[4] != "oif" || args[5] != tun {
					t.Errorf("unexpected args %v", args)
					return nil
				}
				return []byte(args[3] + " dev " + tc.dev + " table 52 src 100.64.0.1\n    cache")
			}
			check := func(ctx context.Context, device, host string, ip netip.Addr) string {
				state := tc.left
				if host == "cp.cloudflare.com" {
					state = tc.right
				}
				if state == "" || device != tun || !ip.Is4() {
					t.Errorf("unexpected check via %s to %s %s", device, host, ip)
				}
				return state
			}
			if got := checkExitInternet(t.Context(), tun, lookup, run, check); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestExitProbeCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	run := func(ctx context.Context, d time.Duration, bin string, args ...string) []byte {
		return []byte("default dev opkgtun2")
	}
	waiting := make(chan struct{}, 2)
	done := make(chan string, 1)
	go func() {
		done <- checkExitInternet(ctx, "opkgtun2", func(ctx context.Context, family, host string) ([]netip.Addr, error) {
			waiting <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}, run, nil)
	}()
	deadline := time.After(time.Second)
	for range 2 {
		select {
		case <-waiting:
		case <-deadline:
			t.Fatal("lookups did not start concurrently")
		}
	}
	cancel()
	select {
	case got := <-done:
		if got != "timeout" {
			t.Fatal(got)
		}
	case <-deadline:
		t.Fatal("cancellation did not stop the probe")
	}
}

func TestExitProbe204(t *testing.T) {
	for _, tc := range []struct {
		code int
		err  error
		want string
	}{
		{204, nil, "ok"},
		{200, nil, "unknown"},
		{302, nil, "unknown"},
		{503, nil, "unknown"},
		{0, errors.New("certificate rejected"), "unknown"},
		{0, syscall.ENETUNREACH, "route"},
		{0, errExitProbeBind, "route"},
		{0, syscall.ETIMEDOUT, "failed"},
		{0, syscall.ECONNREFUSED, "failed"},
	} {
		count := 0
		got := exitProbe204(t.Context(), exitProbeGoogle, probeTestRoundTrip(func(req *http.Request) (*http.Response, error) {
			count++
			if _, ok := req.Context().Deadline(); !ok || req.URL.String() != "https://www.gstatic.com/generate_204" || len(req.Header) != 0 {
				t.Fatal("unexpected probe request")
			}
			if tc.err != nil {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: tc.err}
			}
			return &http.Response{StatusCode: tc.code, Header: http.Header{"Location": []string{"https://example.net"}}, Body: http.NoBody}, nil
		}))
		if got != tc.want || count != 1 {
			t.Errorf("code %d, err %v, got %s after %d requests, want %s", tc.code, tc.err, got, count, tc.want)
		}
	}
	got := exitProbe204(t.Context(), exitProbeCloudflare, probeTestRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://cp.cloudflare.com/" {
			t.Fatal("wrong Cloudflare endpoint")
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	}))
	if got != "ok" || exitProbe204(t.Context(), "example.org", nil) != "unknown" {
		t.Fatal("expected only the two fixed endpoints")
	}
}
