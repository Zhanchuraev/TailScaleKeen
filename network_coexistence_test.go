package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOfficialClientRepairNeverDowngrades(t *testing.T) {
	good := M{"latest": "1.2.3", "current": "1.2.3", "daemon_file": "1.2.3", "daemon_running": "1.2.3"}
	if !canRestoreOfficial(good) {
		t.Fatal("same-version repair blocked")
	}
	for _, field := range []string{"current", "daemon_file", "daemon_running"} {
		for _, v := range []string{"", "1.3.0", "unknown"} {
			good[field] = v
			if canRestoreOfficial(good) {
				t.Fatalf("unsafe repair with %s %q", field, v)
			}
		}
		good[field] = "1.2.3"
	}
}

func TestAccessCoexistsWithIntegrationMark(t *testing.T) {
	n := testNet(t)
	wanted, e := n.lanWanted(nativeLANFixture(), M{"backend_state": "Running", "online": true, "prefs": M{}}, lanOff())
	if e != nil {
		t.Fatal(e)
	}
	mark := "69: from all fwmark 0x80000/0xff0000 lookup main"
	lines := []string{mark, "100: from all fwmark 0xfffaaa lookup 4096", "90: from all iif zt0 lookup 500"}
	for row := range lanDesiredRules(wanted, "69") {
		lines = append(lines, "69: "+strings.ReplaceAll(row, "/32 ", " "))
	}
	if len(lines) < 4 {
		t.Fatal("missing guards")
	}
	read := func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		if strings.Join(args, " ") != "ip -4 rule show" {
			t.Fatalf("unexpected mutation %v", args)
		}
		return &RunResult{Stdout: strings.Join(lines, "\n")}, nil
	}
	n.exec = read
	changes, e := n.ruleChanges(wanted, wanted)
	if e != nil {
		t.Fatal(e)
	}
	for _, ch := range changes {
		if ch.priority == "69" && len(ch.add)+len(ch.del) > 0 {
			t.Fatal(ch)
		}
	}
	r := newNativeFixture(t).r
	r.exec = read
	if e = writeJSON(filepath.Join(r.s.state, "lan-access.json"), wanted); e != nil {
		t.Fatal(e)
	}
	key := "ip -4 rule add pref 69 fwmark 0x80000/0xff0000 lookup main"
	owned := map[string]bool{key: true}
	got, e := r.liveRules("-4", owned)
	if e != nil || len(got) != 1 || !slices.Equal(got[0], strings.Fields(key)) {
		t.Fatalf("unexpected integration ownership %v %v", got, e)
	}
	lines = append(lines, "69: from all fwmark 0x777 lookup 400")
	if _, e = n.ruleChanges(wanted, wanted); e == nil {
		t.Fatal("foreign rule silently overwritten")
	}
	if _, e = r.liveRules("-4", owned); e == nil {
		t.Fatal("foreign rule taken by integration")
	}
}

func TestLANForeignReferencesStopBeforeWrite(t *testing.T) {
	for _, ref := range []string{"-j", "-g", "--jump", "--goto"} {
		n := testNet(t)
		n.exec = func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
			if strings.Join(args, " ") != "iptables -w -t mangle -S" {
				t.Fatalf("unexpected mutation %v", args)
			}
			return &RunResult{Stdout: "-N TSKL_PRE\n-N hrneo\n-A hrneo " + ref + " TSKL_PRE\n"}, nil
		}
		if _, e := n.lanPayload(lanOff(), M{"mode": "selected"}); e == nil {
			t.Fatalf("ignored %s", ref)
		}
	}
}
