package main

import (
	"context"
	"io"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Bound each CLI read; callers discard partial output on any cmd.Run error.
const monitorCommandLimit = 128 << 10

type monitorCommandBuffer struct {
	text     strings.Builder
	overflow bool
}

func (b *monitorCommandBuffer) Write(p []byte) (int, error) {
	if b.overflow || len(p) > monitorCommandLimit-b.text.Len() {
		b.overflow = true
		return 0, io.ErrShortWrite
	}
	return b.text.Write(p)
}

func unknownMonitorMetrics() M {
	return M{"state": "unknown", "paths": []M{}}
}

func (s *Service) monitorMetrics() M {
	if s.ts == nil || s.ts.bin == "" {
		return unknownMonitorMetrics()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2800*time.Millisecond)
	defer cancel()
	return readMonitorMetrics(ctx, s.ts.bin)
}

func readMonitorMetrics(ctx context.Context, bin string) M {
	cmd := exec.CommandContext(ctx, bin, "metrics", "print")
	cmd.Env = append(os.Environ(), "NO_PROXY=127.0.0.1,localhost")
	cmd.WaitDelay = 200 * time.Millisecond
	var out monitorCommandBuffer
	cmd.Stdout = &out
	// stderr is discarded. Do not retain client errors in the browser or logs.
	if err := cmd.Run(); err != nil || ctx.Err() != nil {
		return unknownMonitorMetrics()
	}
	return parseMonitorMetrics(out.text.String())
}

// Tailscale emits one integer per path from magicsock.registerMetrics.
// Ignore other label sets, notably the counters for forwarding as a relay.
// Missing directions remain null. Never double-count duplicate series.
func parseMonitorMetrics(text string) M {
	type count struct {
		value   int64
		seen    uint8
		invalid bool
	}
	var totals [3][2]count // direct, DERP, peer relay × inbound, outbound
	for line := range strings.Lines(text) {
		name, rest, ok := strings.Cut(line, `{path="`)
		if !ok {
			continue
		}
		var direction int
		switch name {
		case "tailscaled_inbound_bytes_total":
		case "tailscaled_outbound_bytes_total":
			direction = 1
		default:
			continue
		}
		label, raw, ok := strings.Cut(rest, `"}`)
		if !ok || len(raw) == 0 || (raw[0] != ' ' && raw[0] != '\t') {
			continue
		}
		var index int
		var family uint8 = 1
		switch label {
		case "direct_ipv4":
		case "direct_ipv6":
			family = 2
		case "derp":
			index = 1
		case "peer_relay_ipv4":
			index = 2
		case "peer_relay_ipv6":
			index, family = 2, 2
		default:
			continue
		}
		c := &totals[index][direction]
		n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 63)
		if err != nil || c.seen&family != 0 || int64(n) > math.MaxInt64-c.value {
			c.invalid = true
			continue
		}
		c.seen |= family
		c.value += int64(n)
	}
	paths := make([]M, 0, len(totals))
	available := false
	for i, path := range [...]string{"direct", "derp", "relay"} {
		row := M{"path": path, "rx": nil, "tx": nil}
		for j, key := range [...]string{"rx", "tx"} {
			if c := totals[i][j]; c.seen != 0 && !c.invalid {
				row[key] = c.value
				available = true
			}
		}
		paths = append(paths, row)
	}
	if !available {
		return unknownMonitorMetrics()
	}
	return M{"state": "ok", "paths": paths}
}
