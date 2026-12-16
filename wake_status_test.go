package main

import (
	"maps"
	"testing"
)

func TestWakeSummaryCountsHardwareOnce(t *testing.T) {
	targets := []wakeTarget{
		{MAC: "02:00:00:00:00:01", State: "offline", Bridge: "br0"},
		{MAC: "02:00:00:00:00:01", State: "offline", Bridge: "br1"},
		{MAC: "02:00:00:00:00:02", State: "online", IP: "192.0.2.3", Bridge: "br0"},
		{MAC: "02:00:00:00:00:03", State: "saved", IP: "192.0.2.4", Bridge: "br0"},
	}
	if got := wakeSummary(targets); !maps.Equal(got, map[string]int{"devices": 3, "online": 1, "offline": 1, "saved": 1, "without_ipv4": 1}) {
		t.Fatal(got)
	}
}
