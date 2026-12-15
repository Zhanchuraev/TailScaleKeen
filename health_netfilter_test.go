package main

import (
	"slices"
	"strings"
	"testing"
)

const (
	nfFilter = "-P INPUT ACCEPT\n-P FORWARD DROP\n-N ts-input\n-N ts-forward\n"
	nfHooks  = "-A INPUT -j ts-input\n-A FORWARD -m comment --comment \"router rule\" -j ts-forward\n"
	nfNAT    = "-P POSTROUTING ACCEPT\n-N ts-postrouting\n-A POSTROUTING -j ts-postrouting\n"
)

func nfSnapshot(mode float64, kind string) M {
	return M{"backend_state": "Running", "online": true,
		"self":  M{"TailscaleIPs": []any{"100.64.0.1", "fd7a:115c:a1e0::1"}},
		"prefs": M{"NetfilterMode": mode, "NetfilterKind": kind}}
}

func TestNetfilterSkipsUnknownAndInactive(t *testing.T) {
	stopped, offline := nfSnapshot(2, ""), nfSnapshot(2, "")
	stopped["backend_state"] = "Starting"
	offline["online"] = false
	for _, snap := range []M{nil, stopped, offline, nfSnapshot(0, ""), nfSnapshot(2.5, ""),
		nfSnapshot(2, "auto"), nfSnapshot(2, "nftables"), nfSnapshot(2, "other")} {
		missing, checked := checkNetfilter(snap, false, true, true, nil, nil)
		if checked || len(missing) != 0 {
			t.Errorf("unexpected result for %v: %v, %v", snap, missing, checked)
		}
	}
	if _, checked := checkNetfilter(nfSnapshot(2, ""), true, false, false, nil, nil); checked {
		t.Error("mixed backends without an explicit preference")
	}
}

func TestNetfilterRules(t *testing.T) {
	for _, tt := range []struct {
		name        string
		mode        float64
		filter, nat string
		unknown     bool
		want        []string
	}{
		{"on", 2, nfFilter + nfHooks, nfNAT, false, nil},
		{"nodivert", 1, nfFilter, "-P POSTROUTING ACCEPT\n-N ts-postrouting", false, nil},
		{"nodivert missing chain", 1, nfFilter, "-P POSTROUTING ACCEPT", false, []string{"IPv4 ts-postrouting"}},
		{"all cleared", 2, "-P INPUT DROP\n-P FORWARD DROP", "-P POSTROUTING ACCEPT", false,
			[]string{"IPv4 ts-input", "IPv4 ts-forward", "IPv4 ts-postrouting"}},
		{"similar targets and comments", 2, nfFilter +
			"-A INPUT -m comment --comment \"-j ts-input\" -j ACCEPT\n-A INPUT -j ts-input-old\n-A OUTPUT -j ts-forward",
			nfNAT, false, []string{"IPv4 INPUT → ts-input", "IPv4 FORWARD → ts-forward"}},
		{"conditional jump", 2, nfFilter + nfHooks,
			"-P POSTROUTING ACCEPT\n-N ts-postrouting\n-A POSTROUTING -o wan -j ts-postrouting", false,
			[]string{"IPv4 POSTROUTING → ts-postrouting"}},
		{"partial output", 2, "-P INPUT ACCEPT", nfNAT, true, nil},
		{"command failed", 2, nfFilter + nfHooks, "", true, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			retries := 0
			got, checked := checkNetfilter(nfSnapshot(tt.mode, ""), false, false, false, func(tool, table string) (string, bool) {
				if tool != "iptables" {
					t.Fatal("queried disabled IPv6")
				}
				if table == "filter" {
					return tt.filter, true
				}
				return tt.nat, tt.nat != ""
			}, func() { retries++ })
			if checked == tt.unknown || !slices.Equal(got, tt.want) || (retries == 1) != (len(tt.want) > 0) {
				t.Fatalf("got %v, checked %v, retries %d", got, checked, retries)
			}
		})
	}
}

func TestNetfilterIPv6(t *testing.T) {
	snap := nfSnapshot(2, "")
	gm(snap, "self")["TailscaleIPs"] = []any{"100.64.0.1", "fe80::1"}
	got, checked := checkNetfilter(snap, false, true, true, func(tool, table string) (string, bool) {
		if tool == "ip6tables" {
			t.Fatal("queried IPv6 without a tailnet IPv6 address")
		}
		return nfFilter + nfHooks + nfNAT, true
	}, nil)
	if !checked || len(got) > 0 {
		t.Fatal(got, checked)
	}
	for _, tt := range []struct {
		filter, nat, canRead bool
		want                 []string
	}{
		{false, true, true, nil},
		{true, false, true, []string{"IPv6 ts-input"}},
		{true, true, true, []string{"IPv6 ts-input", "IPv6 ts-postrouting"}},
		{true, true, false, nil},
	} {
		got, checked := checkNetfilter(nfSnapshot(2, "iptables"), true, tt.filter, tt.nat, func(tool, table string) (string, bool) {
			rules := nfFilter + nfHooks
			if table == "nat" {
				rules = nfNAT
			}
			if tool == "ip6tables" {
				if !tt.filter || table == "nat" && (!tt.nat || !tt.canRead) {
					t.Fatalf("queried unsupported IPv6 %s", table)
				}
				return strings.NewReplacer("-N ts-input", "", "-N ts-postrouting", "").Replace(rules), tt.canRead
			}
			return rules, true
		}, func() {})
		if !checked || !slices.Equal(got, tt.want) {
			t.Fatalf("got %v, checked %v, want %v", got, checked, tt.want)
		}
	}
}

func TestNetfilterRebuiltDuringCheck(t *testing.T) {
	for _, restored := range []bool{false, true} {
		retried := false
		got, checked := checkNetfilter(nfSnapshot(2, ""), false, false, false, func(_ string, table string) (string, bool) {
			if table == "nat" {
				return nfNAT, true
			}
			if retried {
				return nfFilter + nfHooks, restored
			}
			return nfFilter, true
		}, func() { retried = true })
		if !retried || checked != restored || len(got) > 0 {
			t.Fatalf("restored %v, retried %v, got %v, checked %v", restored, retried, got, checked)
		}
	}
}
