package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMonitorMetricsPaths(t *testing.T) {
	const metrics = `# TYPE tailscaled_inbound_bytes_total counter
tailscaled_inbound_bytes_total{path="direct_ipv6"} 6
tailscaled_inbound_bytes_total{path="direct_ipv4"} 4294967296
tailscaled_inbound_bytes_total{path="derp"} 0
tailscaled_outbound_bytes_total{path="direct_ipv4"} 12
tailscaled_outbound_bytes_total{path="direct_ipv6"} 3
tailscaled_inbound_bytes_total{path="peer_relay_ipv4"} 21
tailscaled_inbound_bytes_total{path="peer_relay_ipv6"} 20
tailscaled_outbound_bytes_total{path="peer_relay_ipv4"} 900
tailscaled_outbound_bytes_total{path="peer_relay_ipv6"} 100
tailscaled_peer_relay_forwarded_bytes_total{transport_in="udp4",transport_out="udp6"} 1234
tailscaled_outbound_packets_total{path="derp"} 3
tailscaled_serve_outbound_bytes_total{path="direct_ipv4"} 70000
tailscaled_outbound_bytes_total{path="unknown"} 400
tailscaled_outbound_bytes_total{path="derp",name="private.example"} 999
`
	want := M{"state": "ok", "paths": []M{
		{"path": "direct", "rx": int64(4294967302), "tx": int64(15)},
		{"path": "derp", "rx": int64(0), "tx": nil},
		{"path": "relay", "rx": int64(41), "tx": int64(1000)},
	}}
	if got := parseMonitorMetrics(metrics); !reflect.DeepEqual(got, want) {
		t.Fatalf("wrong path aggregation: %#v", got)
	}
}

func TestMonitorMetricsMalformed(t *testing.T) {
	const v4 = `tailscaled_inbound_bytes_total{path="direct_ipv4"} `
	const v6 = `tailscaled_inbound_bytes_total{path="direct_ipv6"} `
	for _, invalid := range []string{
		"", "# no supported metrics", v4 + "-42", v4 + "NaN", v4 + "9.2",
		v4 + "30 extra", v4 + "18446744073709551616",
		v4 + "4\n" + v4 + "4", v4 + "4\n" + v6 + "bad", v4 + "9223372036854775807\n" + v6 + "1",
	} {
		got := parseMonitorMetrics(invalid)
		if !reflect.DeepEqual(got, M{"state": "unknown", "paths": []M{}}) {
			t.Errorf("unexpected result for %q: %#v", invalid, got)
		}
	}
	partial := parseMonitorMetrics(v4 + "1\n" + v4 + "1\n" + `tailscaled_outbound_bytes_total{path="derp"}` + "\t44\r\n")
	paths, _ := partial["paths"].([]M)
	if len(paths) != 3 || paths[0]["rx"] != nil || paths[1]["tx"] != int64(44) {
		t.Fatalf("invalid direction should not affect independent counters: %#v", partial)
	}
}

func TestMonitorMetricsLimit(t *testing.T) {
	var out monitorCommandBuffer
	if _, err := out.Write(make([]byte, monitorCommandLimit)); err != nil {
		t.Fatal(err)
	}
	if n, err := out.Write([]byte("X")); !out.overflow || !errors.Is(err, io.ErrShortWrite) || n != 0 || out.text.Len() != monitorCommandLimit {
		t.Fatalf("exceeded output budget: n=%d err=%v size=%d", n, err, out.text.Len())
	}
}

func TestMonitorMetricsCommand(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "mock-tailscale")
	s := Service{ts: &Tailscale{bin: bin}}
	if got := s.monitorMetrics(); !reflect.DeepEqual(got, unknownMonitorMetrics()) {
		t.Fatal("missing executable", got)
	}
	if runtime.GOOS == "windows" {
		t.Skip("the mock CLI uses a POSIX script")
	}
	const script = `#!/bin/sh
[ "$#" = 2 ] && [ "$1" = metrics ] && [ "$2" = print ] || exit 3
echo 'tailscaled_inbound_bytes_total{path="direct_ipv4"} 55'
echo 'private.example' >&2
`
	mock := func(body string) {
		t.Helper()
		if err := os.WriteFile(bin, []byte(script+body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	mock("exit 0\n")
	result := s.monitorMetrics()
	paths, _ := result["paths"].([]M)
	if result["state"] != "ok" || len(paths) != 3 || paths[0]["rx"] != int64(55) {
		t.Fatal("unexpected response", result)
	}
	mock("exit 1\n")
	if got := s.monitorMetrics(); !reflect.DeepEqual(got, unknownMonitorMetrics()) {
		t.Fatal("nonzero exit returned partial result", got)
	}
	mock("echo '" + strings.Repeat("x", monitorCommandLimit) + "'\n")
	if got := s.monitorMetrics(); !reflect.DeepEqual(got, unknownMonitorMetrics()) {
		t.Fatal("oversized output returned partial result", got)
	}
	mock("exec sleep 5\n")
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if got := readMonitorMetrics(ctx, bin); !reflect.DeepEqual(got, unknownMonitorMetrics()) || ctx.Err() != context.DeadlineExceeded {
		t.Fatal("timeout returned partial result", got, ctx.Err())
	}
}
