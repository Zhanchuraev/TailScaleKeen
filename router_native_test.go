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

type nativeFixture struct {
	t                    *testing.T
	r                    *keenRouter
	stanza, changes      []string
	other, saved, failed string
	live, redirectWAN    bool
}

func newNativeFixture(t *testing.T) *nativeFixture {
	t.Helper()
	base := t.TempDir()
	n := &nativeFixture{t: t, other: "hostname router\ninterface ISP\n    security-level public\n    ip global 700\n    up\n!\n"}
	n.saved = n.other
	n.r = routerAt(&Service{state: filepath.Join(base, "state"), tun: "opkgtun0"}, base)
	n.r.exec = n.run
	n.r.tunOwner = func(string) (string, error) {
		if n.live {
			return n.r.s.tun, nil
		}
		return "", nil
	}
	n.setLive(true)
	return n
}
func (n *nativeFixture) setLive(b bool) {
	n.t.Helper()
	p := n.r.path("/sys/class/net/opkgtun0")
	if b {
		if e := os.MkdirAll(p, 0700); e != nil {
			n.t.Fatal(e)
		}
	} else if e := os.Remove(p); e != nil && !os.IsNotExist(e) {
		n.t.Fatal(e)
	}
	n.live = b
}
func (n *nativeFixture) run(a []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
	txt := ""
	ret := new(RunResult)
	current := n.other
	if len(n.stanza) > 0 {
		current += "interface OpkgTun0\n    " + strings.Join(n.stanza, "\n    ") + "\n!\n"
	}
	cmd := a[len(a)-1]
	switch a[0] {
	case "ip":
		txt = "default via 192.0.2.1 dev eth0 metric 1\n"
		if n.redirectWAN && len(n.stanza) > 0 {
			txt = "default dev opkgtun0"
		}
	case tunInit:
		n.changes = append(n.changes, cmd)
		n.setLive(cmd == "start")
	case "/opt/bin/tailscale":
		txt = fmt.Sprintf(`{"BackendState":"Running","Self":{"ID":"same","Online":%v}}`, n.live)
	case "ndmc":
		switch cmd {
		case "show running-config":
			txt = current
		case "more startup-config":
			txt = n.saved
		case "show interface OpkgTun0":
			if len(n.stanza) > 0 {
				txt = "id: OpkgTun0\ntype: OpkgTun\nconnected: yes"
			} else {
				ret.Code = 123
				txt = "\x1b[KCommand::Base error[7405602]: argument parse error."
			}
		default:
			n.changes = append(n.changes, cmd)
			if cmd == n.failed {
				txt = "Command::Base error[22]: rejected"
				break
			}
			switch cmd {
			case "interface OpkgTun0":
				if n.live {
					n.t.Fatal("create while TUN is busy")
				}
				n.stanza = []string{"down"}
			case "no interface OpkgTun0":
				n.stanza = nil
			case "system configuration save":
				n.saved = current
			default:
				if !strings.HasPrefix(cmd, "interface OpkgTun0 ") {
					n.t.Fatalf("unexpected command %q", cmd)
				}
				setting := strings.ReplaceAll(strings.TrimPrefix(cmd, "interface OpkgTun0 "), `"`, "")
				if setting == "up" {
					n.stanza = slices.DeleteFunc(n.stanza, func(s string) bool { return s == "down" })
				}
				n.stanza = append(n.stanza, setting)
			}
		}
	default:
		n.t.Fatalf("unexpected command %q", a)
	}
	ret.Stdout = txt
	return ret, nil
}
func TestNativeCreateHandoffAndIdempotence(t *testing.T) {
	n := newNativeFixture(t)
	opts := M{"save": true, "global": true}
	p, e := n.r.plan(opts)
	if e != nil || !gb(p, "handoff") {
		t.Fatalf("plan %v %v", p, e)
	}
	res, e := n.r.create(opts, gs(p, "native_revision"))
	if e != nil || !gb(res.(M), "managed") {
		t.Fatalf("apply %v %v", res, e)
	}
	if !n.live || n.changes[0] != "stop" || !slices.Equal(n.changes[len(n.changes)-2:], []string{"start", "system configuration save"}) {
		t.Fatalf("changes %q", n.changes)
	}
	n.changes = nil
	p, e = n.r.plan(opts)
	if e != nil || !gb(p, "noop") || gs(p, "native_revision") == "" {
		t.Fatalf("repeat plan %v %v", p, e)
	}
	if _, e = n.r.create(opts, gs(p, "native_revision")); e != nil || len(n.changes) != 0 {
		t.Fatalf("repeat %v %v", n.changes, e)
	}
	n.stanza = nil
	n.saved = n.other
	if _, e = n.r.create(opts, gs(p, "native_revision")); e == nil || len(n.changes) != 0 {
		t.Fatalf("stale preview accepted %v", n.changes)
	}
}
func TestNativeRollbackPreservesDaemonAndWAN(t *testing.T) {
	for _, scenario := range []string{"rejected", "route changed", "foreign daemon", "unsaved changes"} {
		t.Run(scenario, func(t *testing.T) {
			n := newNativeFixture(t)
			switch scenario {
			case "rejected":
				n.failed = "interface OpkgTun0 ip mtu 1280"
			case "route changed":
				n.redirectWAN = true
			case "foreign daemon":
				n.r.tunOwner = func(string) (string, error) { return "opkgtun1", nil }
			case "unsaved changes":
				n.other += "hostname edited\n"
			}
			_, err := n.r.create(M{"global": true, "save": true}, "")
			if err == nil || !n.live || len(n.stanza) != 0 || slices.Contains(n.changes, "system configuration save") {
				t.Fatalf("unsafe outcome %q %v", n.changes, err)
			}
		})
	}
}
func TestNativeResumePendingSave(t *testing.T) {
	n := newNativeFixture(t)
	n.failed = "system configuration save"
	if _, e := n.r.create(M{"global": false}, ""); e == nil || len(n.stanza) == 0 || !n.live {
		t.Fatalf("missing pending state %v", e)
	}
	n.failed = ""
	n.changes = nil
	if _, e := n.r.create(M{}, ""); e != nil || !slices.Equal(n.changes, []string{"system configuration save"}) {
		t.Fatalf("resume %q %v", n.changes, e)
	}
}
func TestNativeOnlyAcceptsFirmwarePolicyDenies(t *testing.T) {
	before := "ip policy Private\n    permit global ISP\n!\n"
	deny := "    no permit global OpkgTun0\n"
	prefix := strings.TrimSuffix(before, "!\n")
	if !equalOutsideNative(before, prefix+deny, "OpkgTun0", true) {
		t.Fatal("rejected automatic policy deny")
	}
	for _, after := range []string{prefix + deny + deny, prefix + "    permit global OpkgTun0", prefix + deny + "hostname other", before + "ip policy Elsewhere\n" + deny} {
		if equalOutsideNative(before, after, "OpkgTun0", true) {
			t.Fatalf("accepted unrelated edit %q", after)
		}
	}
}
func TestIntegrationRouteOwnershipAndGuards(t *testing.T) {
	r := newNativeFixture(t).r
	snap := M{"prefs": M{"RouteAll": true}, "peers": []M{{"TailscaleIPs": []string{"100.64.0.2"}, "AllowedIPs": []string{"192.0.2.0/24", "198.51.100.0/24", "0.0.0.0/0", "0.0.0.0/1"}}}}
	r.exec = func(a []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		var out string
		switch a[len(a)-1] {
		case "main":
			out = "192.0.2.0/24 dev br0"
		case "52":
			out = "100.64.0.2 dev opkgtun0\n192.0.2.0/24 dev opkgtun0\n198.51.100.0/24 dev opkgtun0\n0.0.0.0/1 dev opkgtun0\ndefault dev opkgtun0"
		case "show":
			out = "70: from all to 198.51.100.0/24 iif br1 lookup 52"
		default:
			t.Fatalf("unexpected mutation %q", a)
		}
		return &RunResult{Stdout: out}, nil
	}
	p, e := r.prefixes(snap, "-4")
	if e != nil || !slices.Equal(p, []string{"100.64.0.2/32", "198.51.100.0/24"}) {
		t.Fatalf("prefixes %v %v", p, e)
	}
	if err := writeJSON(filepath.Join(r.s.state, "lan-access.json"), M{"mode": "selected"}); err != nil {
		t.Fatal(err)
	}
	p, e = r.prefixes(snap, "-4")
	if e != nil || !slices.Equal(p, []string{"100.64.0.2/32"}) {
		t.Fatalf("selected access leaked prefixes %v %v", p, e)
	}
	if _, e = r.liveRules("-4", map[string]bool{"ip -4 rule add pref 70 to 198.51.100.0/24 lookup 52": true}); e == nil {
		t.Fatal("foreign selector was treated as owned")
	}
	if afterPolicyGuards("FORWARD", "-P FORWARD ACCEPT\n-A FORWARD -j TSKL_FWD\n-A FORWARD -i opkgtun0 -j TSP_EXIT_FWD\n-A FORWARD -j ACCEPT") != 3 {
		t.Fatal("general forwarding precedes personal access")
	}
}
func TestNativeHooksAndLegacyImports(t *testing.T) {
	r := newNativeFixture(t).r
	if e := r.installHook(); e != nil {
		t.Fatal(e)
	}
	if e := r.removeIntegration(); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(r.path(integrationHook), []byte("foreign"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := r.installHook(); e == nil {
		t.Fatal("overwrote foreign hook")
	}
	if e := r.removeIntegration(); e == nil {
		t.Fatal("removed foreign hook")
	}
	if b, _ := os.ReadFile(r.path(integrationHook)); string(b) != "foreign" {
		t.Fatal("changed foreign hook")
	}
	text := "policy, name = Policy7, description = Headscale:\n mark: aaff\n table4: 7300\npolicy, name = Policy0, description = Other:\n mark: 01\n table4: 1000"
	p, e := legacyNativeMetadata(text, "Policy7")
	if e != nil || p["mark"] != uint64(0xaaff) || p["table4"] != 7300 {
		t.Fatalf("policy %v %v", p, e)
	}
	if _, e = legacyNativeMetadata(text+"\n"+text, "Policy7"); e == nil {
		t.Fatal("accepted duplicate policy")
	}
	v, e := legacyExcluded(" for net in [NET,'192.0.2.0/24','198.51.100.0/24']:rule(7,['to',net],'main')")
	if e != nil || !slices.Equal(v, []string{"192.0.2.0/24", "198.51.100.0/24"}) {
		t.Fatalf("legacy exceptions %v %v", v, e)
	}
	for _, k := range []string{legacyPolicy, legacyInit} {
		if e := os.MkdirAll(filepath.Dir(r.path(k)), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(r.path(k), []byte("unmanaged"), 0700); e != nil {
			t.Fatal(e)
		}
	}
	res, e := r.importLegacy()
	if e != nil || gs(res, "state") != "unrecognized_preserved" {
		t.Fatalf("legacy import %v %v", res, e)
	}
}
