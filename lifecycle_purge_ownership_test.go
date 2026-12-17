package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPurgeTrackedRoutingLeavesUnmanagedRouterAlone(t *testing.T) {
	root := t.TempDir()
	r := routerAt(&Service{state: root, tun: "opkgtun0"}, root)
	// These strings appeared in user-maintained startup scripts, sometimes
	// alongside unrelated rules and ZeroTier SMB configuration. No journal
	// attests that the panel installed any of them.
	script := "TS_TABLE=52\nip rule add pref 5200 lookup main\n" +
		"for net in 192.0.2.0/24; do ip rule add pref 7 to $net lookup main; done\n" +
		"iptables -C FORWARD -i opkgtun0 -s 100.64.0.0/10 -j thirdparty_redirect 2>/dev/null\n"
	if err := os.MkdirAll(filepath.Dir(r.path(legacyInit)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path(legacyInit), []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	r.exec = func(a []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		t.Fatalf("untracked installation triggered a router command: %q", a)
		return nil, nil
	}
	if err := purgeTrackedRouting(r); err != nil {
		t.Fatal(err)
	}
}

func TestPurgeTrackedRoutingOnlyRemovesExactRecordedRules(t *testing.T) {
	root := t.TempDir()
	r := routerAt(&Service{state: root, tun: "opkgtun0"}, root)
	record := filepath.Join(root, "routing-integration.json")
	rec := keenOwned{Tun: r.s.tun, Rules: [][]string{
		strings.Fields("ip -4 rule add pref 70 to 192.0.2.7/32 lookup 52"),
		strings.Fields("ip -6 rule add pref 70 to 2001:db8::/64 lookup 52"),
	}}
	if err := writeJSON(record, rec); err != nil {
		t.Fatal(err)
	}
	var writes []string
	r.exec = func(a []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		cmd := strings.Join(a, " ")
		switch {
		case cmd == "ip -4 rule show" || cmd == "ip -6 rule show":
			return &RunResult{Stdout: "70: from all iif zt0 lookup 52\n105: from all fwmark 0xcafe lookup 52\n"}, nil
		case strings.Contains(cmd, " route show "):
			return &RunResult{Stdout: "default dev opkgtun0 table 52\n198.51.100.0/24 dev opkgtun0 table 77\n"}, nil
		case slices.Contains(a, "-S"):
			if a[len(a)-1] == "-S" {
				return &RunResult{Stdout: "-N ts-NeoFit\n-A FORWARD -o opkgtun0 -j thirdparty_redirect\n-A INPUT -i opkgtun0 -j HydraRoute\n-A FORWARD -j ts-NeoFit\n"}, nil
			}
			// No panel chains exist in this fixture.
			return &RunResult{Code: 1}, nil
		default:
			writes = append(writes, cmd)
			return &RunResult{Code: 1}, nil
		}
	}
	if err := purgeTrackedRouting(r); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"ip -4 rule del pref 70 to 192.0.2.7/32 lookup 52",
		"ip -6 rule del pref 70 to 2001:db8::/64 lookup 52",
	}
	if !slices.Equal(writes, want) {
		t.Fatalf("unexpected changes to shared routing or firewall: %q", writes)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("journal still present after cleanup: %v", err)
	}
}

func TestPurgeTrackedRoutingRejectsUnscopedJournal(t *testing.T) {
	root := t.TempDir()
	r := routerAt(&Service{state: root, tun: "opkgtun0"}, root)
	r.exec = func(a []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		t.Fatalf("invalid journal led to a command: %q", a)
		return nil, nil
	}
	for _, line := range []string{
		"ip -4 rule add pref 70 lookup 52",
		"ip -4 rule add pref 70 iif zt0 lookup 52",
		"ip -4 route flush table 52",
		"iptables -w -t filter -F ts-NeoFit",
	} {
		rec := keenOwned{Tun: r.s.tun, Rules: [][]string{strings.Fields(line)}}
		if err := writeJSON(filepath.Join(root, "routing-integration.json"), rec); err != nil {
			t.Fatal(err)
		}
		if err := purgeTrackedRouting(r); err == nil {
			t.Fatalf("unscoped record was accepted: %s", line)
		}
	}
}
