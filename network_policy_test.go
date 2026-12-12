package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testNet(t *testing.T) *networkRuntime {
	t.Helper()
	state := t.TempDir()
	return &networkRuntime{Service: NewService(state), hookRoot: state, exec: func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		cmd := strings.Join(args, " ")
		switch cmd {
		case "ip -4 -o addr show":
			return &RunResult{Stdout: "1: br0 inet 192.0.2.1/26 scope global\n2: br1 inet 192.0.2.65/26 scope global\n3: zt0 inet 198.51.100.1/24 scope global\n"}, nil
		case "ip -4 neigh show dev br0":
			return &RunResult{Stdout: "192.0.2.2 lladdr 02:00:00:00:00:01 STALE\n"}, nil
		case "ip -4 neigh show dev br1":
			return &RunResult{Stdout: "192.0.2.66 lladdr 02:00:00:00:00:02 REACHABLE\n"}, nil
		case "ip -4 rule show":
			return &RunResult{}, nil
		}
		if strings.HasPrefix(cmd, "iptables -w -t ") && strings.HasSuffix(cmd, " -S") {
			return &RunResult{}, nil
		}
		return nil, fmt.Errorf("unexpected network write or query: %s", cmd)
	}}
}

const testHostA = "192.0.2.2 02:00:00:00:00:01"
const testHostB = "192.0.2.66 02:00:00:00:00:02"

func nativeLANFixture() M {
	return M{"mode": "selected", "bridges": []string{"br0", "br1"}, "devices": []string{testHostA, testHostB},
		"subnets": []string{"203.0.113.16/28", "203.0.113.40/32"}, "grants": M{testHostA: []string{"203.0.113.16/28"}, testHostB: []string{}}}
}

func TestNativeLANRevokesAccessWithMissingSubnet(t *testing.T) {
	n := testNet(t)
	fakeReadClient(t, n.Service)
	writeTestJSON(t, filepath.Join(filepath.Dir(n.ts.bin), "prefs"), M{"RouteAll": true})
	subnet := "203.0.113.16/28"
	settings := nativeLANFixture()
	settings["grants"] = M{testHostA: []string{subnet}, testHostB: []string{subnet}}
	snap, err := n.ts.snapshot(true)
	if err != nil {
		t.Fatal(err)
	}
	before, err := n.lanWanted(settings, snap, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	writeTestJSON(t, n.path("lan-access.json"), before)

	read := n.exec
	n.exec = func(args []string, timeout time.Duration, check bool, input string) (*RunResult, error) {
		command := strings.Join(args, " ")
		switch {
		case command == "ip -4 route show table 52":
			t.Fatal("revoking a permission should not query unavailable routes")
		case args[0] == "iptables-restore", strings.HasPrefix(command, "ip -4 rule add "):
			return &RunResult{}, nil
		}
		return read(args, timeout, check, input)
	}
	settings["devices"] = []string{testHostA}
	settings["grants"] = M{testHostA: []string{subnet}}
	if _, err := n.changeLAN(settings); err != nil {
		t.Fatal(err)
	}
	saved := lanGrants(n.lanCurrent())
	if len(saved) != 1 || !slices.Equal(strList(saved[testHostA]), []string{subnet}) {
		t.Fatalf("unexpected saved grants: %v", saved)
	}
}

func TestNativeLANVerifiesExpandedPermissions(t *testing.T) {
	n := testNet(t)
	snap := M{"backend_state": "Running", "online": true, "prefs": M{}}
	settings := nativeLANFixture()
	before, err := n.lanWanted(settings, snap, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	route := "203.0.113.40/32"
	settings["grants"] = M{testHostA: []string{"203.0.113.16/28"}, testHostB: []string{route}}
	after, err := n.lanWanted(settings, snap, before)
	if err != nil {
		t.Fatal(err)
	}
	if got := lanNewRoutes(after, before); !slices.Equal(got, []string{route}) {
		t.Fatalf("route check should cover only the new grant: %v", got)
	}
	all, err := n.lanWanted(M{"mode": "all", "bridges": []string{"br0", "br1"}, "devices": []string{}, "subnets": settings["subnets"]}, snap, before)
	if err != nil {
		t.Fatal(err)
	}
	if got := lanNewRoutes(after, all); len(got) != 0 {
		t.Fatalf("narrowing segment access should not need route checks: %v", got)
	}
}

func TestNativeLANDestinationAndSegmentIsolation(t *testing.T) {
	n := testNet(t)
	snap := M{"backend_state": "Running", "online": true, "prefs": M{"ExitNodeID": "exit-1", "ExitNodeAllowLANAccess": true}}
	wanted, e := n.lanWanted(nativeLANFixture(), snap, lanOff())
	if e != nil {
		t.Fatal(e)
	}
	if !netEqual(wanted["device_bridges"], M{testHostA: "br0", testHostB: "br1"}) {
		t.Fatal(wanted)
	}
	changes, e := n.ruleChanges(wanted, lanOff())
	if e != nil {
		t.Fatal(e)
	}
	if !slices.Equal(changes[0].add, []string{"from 198.51.100.1 lookup main"}) ||
		!slices.Equal(changes[1].add, []string{"from 192.0.2.2 to 203.0.113.16/28 iif br0 lookup 52 suppress_prefixlength 0"}) ||
		!slices.Equal(changes[2].add, []string{"from 192.0.2.2 to 203.0.113.16/28 iif br0 unreachable"}) {
		t.Fatal(changes)
	}
	body, e := n.lanPayload(wanted, lanOff())
	if e != nil {
		t.Fatal(e)
	}
	for _, line := range []string{"-A TSKL_FWD_ACCESS -i br0 -s 192.0.2.2 -m mac --mac-source 02:00:00:00:00:01 -d 203.0.113.16/28 -o opkgtun0 -j ACCEPT", "-A TSKL_FWD -i br+ -o opkgtun0 -d 203.0.113.40/32 -j DROP", "-A TSKL_NAT -o opkgtun0 -s 192.0.2.2 -d 203.0.113.16/28 -j MASQUERADE"} {
		if !strings.Contains(body, line) {
			t.Fatalf("missing %s", line)
		}
	}
	if strings.Contains(body, "-s 192.0.2.66") {
		t.Fatal("device with empty grant allowed")
	}
}
func TestNativeLANNormalizesManualGrantsLikeSubnetList(t *testing.T) {
	settings := nativeLANFixture()
	settings["subnets"] = []string{"203.0.113.40", "203.0.113.16/255.255.255.240"}
	settings["grants"] = M{
		testHostA: []string{"203.0.113.40", "203.0.113.40/32"},
		testHostB: []string{"203.0.113.16/255.255.255.240"},
	}
	got, err := lanNormalize(settings)
	if err != nil {
		t.Fatal(err)
	}
	if !netEqual(lanGrants(got), M{testHostA: []string{"203.0.113.40/32"}, testHostB: []string{"203.0.113.16/28"}}) {
		t.Fatalf("unexpected normalized grants: %v", got)
	}
	for _, invalid := range []string{"203.0.113.41", "203.0.113.17/28", "invalid"} {
		gm(settings, "grants")[testHostA] = []string{invalid}
		if _, err := lanNormalize(settings); err == nil {
			t.Fatalf("accepted undeclared grant %s", invalid)
		}
	}
}

func TestNativeLANLegacyGrantAndConflicts(t *testing.T) {
	n := testNet(t)
	p := M{"mode": "selected", "bridge": "br0", "devices": []string{testHostA}, "subnets": []string{"203.0.113.39"}}
	c, e := n.lanWanted(p, M{"backend_state": "Running", "online": true, "prefs": M{}}, lanOff())
	if e != nil {
		t.Fatal(e)
	}
	if !netEqual(lanGrants(c)[testHostA], []string{"203.0.113.39/32"}) {
		t.Fatal(c)
	}
	n.exec = func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		if strings.Join(args, " ") != "ip -4 rule show" {
			t.Fatalf("unexpected write %v", args)
		}
		return &RunResult{Stdout: "67: from all lookup 500\n"}, nil
	}
	if e := n.syncLAN(c, lanOff(), false); e == nil {
		t.Fatal("foreign priority overwritten")
	}
	bad := nativeLANFixture()
	bad["subnets"] = []string{"203.0.113.0/24", "203.0.113.16/28"}
	if _, e := lanNormalize(bad); e == nil {
		t.Fatal("overlapping per-device grants")
	}
	bad = nativeLANFixture()
	bad["bridges"] = []string{"br0\nCOMMIT"}
	if _, e := lanNormalize(bad); e == nil {
		t.Fatal("invalid bridge accepted")
	}
}
func TestNativeExitRulesRemainScopedAndFailClosed(t *testing.T) {
	f := exitSpec{Family: "4", Tool: "iptables", Source: "100.64.0.0/10", Proxy: true, Enabled: false, NAT: true, Excluded: []string{"192.168.0.0/16"}}
	out := []string{}
	for _, r := range exitInstallRules(f, "opkgtun0") {
		out = append(out, r.table+" "+r.chain+" "+strings.Join(r.args, " "))
	}
	got := strings.Join(out, "\n")
	for _, text := range []string{"mangle TSP_EXIT_MARK -d 192.168.0.0/16 -j RETURN", "filter TSP_EXIT_FWD -j REJECT", "mangle PREROUTING -i opkgtun0 -s 100.64.0.0/10 -j TSP_EXIT_MARK"} {
		if !strings.Contains(got, text) {
			t.Fatal(text)
		}
	}
	if strings.Contains(got, "xkeen_force") || strings.Contains(got, "MASQUERADE") {
		t.Fatal("unavailable proxy unexpectedly enabled")
	}
	f.Enabled = true
	for _, r := range exitInstallRules(f, "opkgtun0") {
		if r.anchor && r.chain == "PREROUTING" && netArg(r.args, "-i") != "opkgtun0" {
			t.Fatal(r)
		}
	}
}

func TestNativeLANInterruptedRollbackIsRetryable(t *testing.T) {
	n := testNet(t)
	old := lanOff()
	next, err := n.lanWanted(nativeLANFixture(), M{"backend_state": "Running", "online": true, "prefs": M{}}, old)
	if err != nil {
		t.Fatal(err)
	}
	pending := n.path("lan-access-pending.json")
	if err := writeJSON(pending, M{"prior": old, "wanted": next, "accepted": false, "new_accept": false, "had_hook": false}); err != nil {
		t.Fatal(err)
	}
	if err := n.hook(lanHook, lanHookScript, true); err != nil {
		t.Fatal(err)
	}
	failRestore, deletedRule := true, false
	n.exec = func(args []string, _ time.Duration, _ bool, input string) (*RunResult, error) {
		switch strings.Join(args, " ") {
		case "ip -4 rule show":
			return &RunResult{Stdout: "67: from 192.0.2.2 to 203.0.113.16/28 iif br0 lookup 52\n"}, nil
		case "iptables -w -t filter -S":
			return &RunResult{Stdout: "-N TSKL_FWD\n-N TSKL_FWD_ACCESS\n-A FORWARD -j TSKL_FWD\n"}, nil
		case "iptables -w -t nat -S", "iptables -w -t mangle -S":
		case "iptables-restore --noflush --test", "iptables-restore --noflush":
			if !strings.Contains(input, "-D FORWARD -j TSKL_FWD\n") || !strings.Contains(input, "-X TSKL_FWD_ACCESS\n") {
				t.Fatalf("rollback rules: %s", input)
			}
			if failRestore && len(args) == 2 {
				return nil, fmt.Errorf("temporary xtables failure")
			}
		case "ip -4 rule del pref 67 from 192.0.2.2 to 203.0.113.16/28 iif br0 lookup 52":
			deletedRule = true
		default:
			t.Fatalf("unexpected operation: %v", args)
		}
		return &RunResult{}, nil
	}
	if err := n.pendingLAN(); err == nil || deletedRule {
		t.Fatal("lost failed rollback")
	}
	if _, err := os.Stat(pending); err != nil {
		t.Fatal(err)
	}
	failRestore = false
	if err := n.pendingLAN(); err != nil || !deletedRule {
		t.Fatalf("rollback: %v", err)
	}
	for _, path := range []string{pending, filepath.Join(n.hookRoot, lanHook)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("retained %s: %v", path, err)
		}
	}
}
func TestNativeLANDisableRemovesHookAndRollbackRestoresIt(t *testing.T) {
	n := testNet(t)
	fakeReadClient(t, n.Service)
	old, err := n.lanWanted(nativeLANFixture(), M{"backend_state": "Running", "online": true, "prefs": M{}}, lanOff())
	if err != nil {
		t.Fatal(err)
	}
	old["restore_accept_routes"] = true
	writeTestJSON(t, filepath.Join(filepath.Dir(n.ts.bin), "prefs"), M{"RouteAll": true})
	writeTestJSON(t, n.path("lan-access.json"), old)
	hook := filepath.Join(n.hookRoot, lanHook)
	read := n.exec
	n.exec = func(args []string, timeout time.Duration, check bool, input string) (*RunResult, error) {
		if args[0] == "iptables-restore" || strings.HasPrefix(strings.Join(args, " "), "ip -4 rule add ") {
			return &RunResult{}, nil
		}
		return read(args, timeout, check, input)
	}

	if err := n.hook(lanHook, lanHookScript, true); err != nil {
		t.Fatal(err)
	}
	if _, err := n.changeLAN(lanOff()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(hook); !os.IsNotExist(err) || !netEqual(n.lanCurrent(), lanOff()) {
		t.Fatalf("LAN disable did not remove the hook and commit off: %v", err)
	}

	// Interrupt a disable after removing the hook, before committing "off".
	writeTestJSON(t, n.path("lan-access.json"), old)
	writeTestJSON(t, n.path("lan-access-pending.json"), M{
		"prior": old, "wanted": lanOff(), "had_hook": true, "accepted": true, "new_accept": true,
	})
	if err := n.pendingLAN(); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(hook); err != nil || string(data) != lanHookScript {
		t.Fatalf("LAN hook missing after rollback: %v", err)
	}
}

func TestNativeExitRouteOwnership(t *testing.T) {
	n := testNet(t)
	rules := "90: from all fwmark " + exitMark + " iif opkgtun0 lookup 4108\n91: from all fwmark " + exitMark + " iif opkgtun0 unreachable\n"
	n.exec = func(args []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		if strings.Join(args, " ") != "ip -4 rule show" {
			t.Fatalf("unexpected operation %v", args)
		}
		return &RunResult{Stdout: rules}, nil
	}
	rows, e := n.exitRouteRules("4")
	if e != nil || !slices.Equal(rows, []exitRouteRule{{"90", "4108"}, {"91", ""}}) {
		t.Fatalf("rules %v: %v", rows, e)
	}
	for _, foreign := range []string{
		"90: from 192.0.2.5 fwmark " + exitMark + " iif opkgtun0 lookup 4108",
		"91: from all to 198.51.100.31 iif opkgtun0 fwmark " + exitMark + " unreachable",
		"91: from all iif opkgtun0 fwmark " + exitMark + " prohibit",
	} {
		rules = foreign
		if e := n.clearExitRules(); e == nil {
			t.Fatalf("foreign rule accepted: %s", rules)
		}
	}
}
func TestNativeLANForeignHookPreserved(t *testing.T) {
	n := testNet(t)
	name := filepath.Join(n.hookRoot, lanHook)
	if e := os.MkdirAll(filepath.Dir(name), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(name, []byte("foreign"), 0755); e != nil {
		t.Fatal(e)
	}
	if e := n.hook(lanHook, lanHookScript, true); e == nil {
		t.Fatal("foreign hook overwritten")
	}
	if e := n.hook(lanHook, lanHookScript, false); e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(name)
	if string(b) != "foreign" {
		t.Fatal("foreign hook removed")
	}
}

// Executed only inside the disposable Linux namespace set up by tests/lan-netns.sh.
func TestNativeLANPacketNamespace(t *testing.T) {
	if os.Getenv("TSK_PACKET_NAMESPACE") != "1" {
		t.Skip("requires disposable packet namespace")
	}
	if _, e := os.Stat("/run/tailscalekeen-test/.packet-namespace"); e != nil {
		t.Fatal("missing private namespace marker")
	}
	state := "/run/tailscalekeen-test"
	n := networkRuntime{Service: NewService(state), exec: run, hookRoot: state}
	host := "198.51.100.37/32"
	p := M{"mode": "selected", "bridges": []string{"br0"}, "devices": []string{testHostA}, "subnets": []string{host}, "grants": M{testHostA: []string{host}}}
	c, e := n.lanWanted(p, M{"backend_state": "Running", "online": true, "prefs": M{}}, lanOff())
	if e != nil {
		t.Fatal(e)
	}
	// Migrate the rule installed by older versions without touching adjacent rules.
	if e = n.writeRule("add", "67", "from 192.0.2.2 to "+host+" iif br0 lookup 52"); e != nil {
		t.Fatal(e)
	}
	if e = n.syncLAN(c, c, false); e != nil {
		t.Fatal(e)
	}
	if e = writeJSON(n.path("lan-access.json"), c); e != nil {
		t.Fatal(e)
	}
	if e = n.checkLANRoutes([]string{host}); e != nil {
		t.Fatal(e)
	}
	if e = n.reconcileLAN(true); e != nil {
		t.Fatal(e)
	}
	changes, e := n.ruleChanges(c, c)
	if e != nil {
		t.Fatal(e)
	}
	for _, ch := range changes {
		if len(ch.add)+len(ch.del) != 0 {
			t.Fatal(ch)
		}
	}
}
