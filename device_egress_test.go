package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const exampleMAC = "02:00:00:00:11:01"
const exampleBinding = "    host " + exampleMAC + " policy Policy3\n"
const exampleConfig = `hostname test
ip policy Policy1
    permit global ISP
    no permit global OpkgTun0
!
ip policy Policy3
    permit global OpkgTun0
    no permit global ISP
!
ip policy Mixed
    permit global OpkgTun0
    permit global ISP
!
ip hotspot
    host 02:00:00:00:11:02 policy Policy1
    host 02:00:00:00:11:01 permit
!
service dhcp
`

type policyFixture struct {
	d                                    deviceRuntime
	running, startup, hosts, route, mode string
	snap, meta                           M
	mutations                            []string
}

func deviceFixture(t *testing.T) *policyFixture {
	t.Helper()
	f := &policyFixture{running: exampleConfig, startup: exampleConfig, hosts: `
 host:
   mac: 02:00:00:00:11:01
   ip: 192.0.2.2
   name: Lab
   registered: yes
   active: yes
 host:
   mac: 02:00:00:00:11:02
   policy: Policy1
   registered: yes
   active: no
 host:
   mac: 02:00:00:00:11:03
   registered: no
   active: yes
`, route: "default dev opkgtun0 metric 10",
		meta: M{"Policy1": M{"table4": 4096, "description": "WAN"}, "Policy3": M{"table4": 4102, "description": "VPN"}, "Mixed": M{"table4": 4104}},
		snap: M{"backend_state": "Running", "online": true, "self": M{"ID": "self"},
			"prefs": M{"ExitNodeID": "remote", "ExitNodeAllowLANAccess": true, "ControlURL": "https://controller.example"},
			"peers": []M{{"ID": "remote", "Online": true, "ExitNode": true, "ExitNodeOption": true}}}}
	f.d = testPanel(t).svc.devicesExit()
	f.d.tunOwner = func(string) (string, error) { return "opkgtun0", nil }
	f.d.exec = func(a []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		result := &RunResult{}
		if a[0] == "ip" {
			switch strings.Join(a, " ") {
			case "ip -4 route show table 4102 default":
				result.Stdout = f.route
			case "ip -4 route show table 4096 default":
				result.Stdout = "default via 192.0.2.1 dev eth0"
			default:
				t.Fatalf("unexpected route call %q", a)
			}
			return result, nil
		}
		if len(a) != 3 || a[0] != "ndmc" || a[1] != "-c" {
			t.Fatalf("unexpected command %q", a)
		}
		switch a[2] {
		case "show running-config":
			result.Stdout = f.running
		case "more startup-config":
			result.Stdout = f.startup
		case "show ip hotspot":
			result.Stdout = f.hosts
		case "system configuration save":
			f.mutations = append(f.mutations, a[2])
			if f.mode == "no persist" {
				return result, nil
			}
			f.startup = f.running
			if f.mode == "reply lost" {
				return nil, errors.New("timeout")
			}
		case "ip hotspot host " + exampleMAC + " policy Policy3", "ip hotspot host " + exampleMAC + " no policy", "ip hotspot host " + exampleMAC + " policy Policy1":
			f.mutations = append(f.mutations, a[2])
			f.running = strings.ReplaceAll(f.running, exampleBinding, "")
			f.running = strings.ReplaceAll(f.running, strings.ReplaceAll(exampleBinding, "Policy3", "Policy1"), "")
			if strings.HasSuffix(a[2], " Policy3") {
				f.running = strings.Replace(f.running, "ip hotspot\n", "ip hotspot\n"+exampleBinding, 1)
				if f.mode == "assignment failed" {
					result.Code = 1
				}
				if f.mode == "concurrent" {
					f.running += "\nservice changed\n"
				}
			} else if strings.HasSuffix(a[2], " Policy1") {
				f.running = strings.Replace(f.running, "ip hotspot\n", "ip hotspot\n    host "+exampleMAC+" policy Policy1\n", 1)
			}
		default:
			t.Fatalf("unexpected call %q", a)
		}
		return result, nil
	}
	f.d.policiesRCI = func() (M, error) { return f.meta, nil }
	f.d.snapshot = func(bool) (M, error) { return f.snap, nil }
	return f
}

func (f *policyFixture) params(t *testing.T, id string) M {
	t.Helper()
	v, _, err := f.d.inspect()
	if err != nil {
		t.Fatal(err)
	}
	return M{"mac": exampleMAC, "revision": v.Revision, "policy_id": id}
}
func (f *policyFixture) plan(t *testing.T, id string) M {
	t.Helper()
	input := f.params(t, id)
	preview := M{}
	change, err := f.d.prepare(input, preview)
	if err != nil || len(nativeMaps(preview["changes"])) != 1 || gs(preview, "message") == "" {
		t.Fatalf("preview %v %v", preview, err)
	}
	return M{"params": input, "device_config": change.original}
}
func TestDeviceEgressAssignmentAndRestore(t *testing.T) {
	for _, target := range []string{"", "Policy1"} {
		f := deviceFixture(t)
		v, _, err := f.d.inspect()
		if err != nil || len(v.Clients) != 2 || len(v.Policies) != 3 || v.Unsaved || !v.Selected || v.summary()["exit_policies"] != 1 || v.summary()["assigned"] != 0 {
			t.Fatalf("bad initial state %v %v", v, err)
		}
		if strings.Contains(string(jsonBytes(v)), "service dhcp") {
			t.Fatal("configuration in UI response")
		}
		plan := f.plan(t, "Policy3")
		if len(f.mutations) != 0 {
			t.Fatal("write in preview")
		}
		f.mode = "reply lost"
		result, err := f.d.apply(plan)
		if err != nil || !gb(result, "reconciled") || len(f.mutations) != 2 || !strings.Contains(f.startup, exampleBinding) {
			t.Fatalf("apply %v %v %v", err, result, f.mutations)
		}
		if _, err = f.d.apply(plan); err == nil || len(f.mutations) != 2 {
			t.Fatal("stale plan replayed")
		}
		f.d.snapshot = func(bool) (M, error) { return nil, errors.New("not running") }
		f.mode = ""
		plan = f.plan(t, target)
		if _, err = f.d.apply(plan); err != nil {
			t.Fatal(err)
		}
		ids, _, err := deviceBindings(f.startup, "")
		if err != nil || ids[exampleMAC] != target || ids["02:00:00:00:11:02"] != "Policy1" || f.running != f.startup || len(f.mutations) != 4 {
			t.Fatalf("restore %v %v", ids, err)
		}
		if target == "" && f.startup != exampleConfig {
			t.Fatal("other configuration changed")
		}
	}
}
func TestDeviceEgressRefusesChangedState(t *testing.T) {
	cases := map[string]func(*policyFixture){
		"wrong daemon": func(f *policyFixture) { f.d.tunOwner = func(string) (string, error) { return "opkgtun7", nil } },
		"unreadable LAN": func(f *policyFixture) {
			if err := os.WriteFile(filepath.Join(f.d.s.state, "lan-access.json"), []byte("{"), 0600); err != nil {
				t.Error(err)
			}
		},
		"pending": func(f *policyFixture) { f.running += "service changes\n" },
		"another saved change": func(f *policyFixture) {
			f.running += "service changes\n"
			f.startup = f.running
		},
		"IP changed":      func(f *policyFixture) { f.hosts = strings.ReplaceAll(f.hosts, "192.0.2.2", "192.0.2.3") },
		"duplicate":       func(f *policyFixture) { f.hosts += f.hosts },
		"missing":         func(f *policyFixture) { f.hosts = strings.Replace(f.hosts, "registered: yes", "registered: no", 1) },
		"new network":     func(f *policyFixture) { gm(f.snap, "self")["ID"] = "other" },
		"no local access": func(f *policyFixture) { gm(f.snap, "prefs")["ExitNodeAllowLANAccess"] = false },
		"offline":         func(f *policyFixture) { peersOf(f.snap)[0]["Online"] = false },
		"ambiguous table": func(f *policyFixture) { gm(f.meta, "Policy1")["table4"] = 4102 },
		"missing route":   func(f *policyFixture) { f.route = "" },
		"WAN fallback":    func(f *policyFixture) { f.route += "\ndefault dev eth0" },
		"down":            func(f *policyFixture) { f.route += " linkdown" },
		"LAN deny": func(f *policyFixture) {
			writeTestJSON(t, filepath.Join(f.d.s.state, "lan-access.json"), M{"mode": "selected", "device_modes": M{"192.0.2.2 " + exampleMAC: "deny"}})
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := deviceFixture(t)
			r := f.plan(t, "Policy3")
			change(f)
			if _, err := f.d.apply(r); err == nil || len(f.mutations) > 0 {
				t.Fatalf("stale %v %v", err, f.mutations)
			}
		})
	}
}

func TestDeviceEgressScope(t *testing.T) {
	f := deviceFixture(t)
	for _, id := range []string{"", "Mixed", "Policy1", "Policy4", "Policy3 extra", "Policy3\n", "Policy3;"} {
		if _, err := f.d.prepare(f.params(t, id), nil); err == nil {
			t.Fatalf("accepted %q", id)
		}
	}
	for _, p := range []M{{"mac": "02:00:00:00:11:03"}, {"mac": exampleMAC + " "}, {"policy_id": nil}, {"extra": "ignored"}, {"revision": "bad"}} {
		input := f.params(t, "Policy3")
		for k, v := range p {
			input[k] = v
		}
		if _, err := f.d.prepare(input, nil); err == nil {
			t.Fatal("bad parameters accepted")
		}
	}
	writeTestJSON(t, filepath.Join(f.d.s.state, "lan-access.json"), M{"mode": "selected", "device_modes": M{"192.0.2.2 " + exampleMAC: "deny"}})
	if _, err := f.d.prepare(f.params(t, "Policy3"), nil); err == nil {
		t.Fatal("blocked client accepted")
	}
	if len(f.mutations) > 0 {
		t.Fatal(f.mutations)
	}
}
func TestDeviceEgressReconcile(t *testing.T) {
	for _, mode := range []string{"assignment failed", "concurrent"} {
		f := deviceFixture(t)
		plan := f.plan(t, "Policy3")
		f.mode = mode
		if _, err := f.d.apply(plan); err == nil || f.startup != exampleConfig {
			t.Fatalf("unexpected save %v", err)
		}
		if mode == "assignment failed" && (f.running != exampleConfig || len(f.mutations) != 2) {
			t.Fatal("missing restore")
		}
		if mode == "concurrent" && (len(f.mutations) != 1 || !strings.Contains(f.running, "service changed")) {
			t.Fatal("overwrote concurrent change")
		}
	}
}

func TestDeviceEgressNamedPolicy(t *testing.T) {
	for _, mode := range []string{"", "assignment failed", "no persist"} {
		t.Run(mode, func(t *testing.T) {
			f := deviceFixture(t)
			prev := strings.ReplaceAll(exampleBinding, "Policy3", "Policy1")
			f.running = strings.Replace(f.running, "ip hotspot\n", "ip hotspot\n"+prev, 1)
			f.startup = f.running
			original := f.running
			f.mode = mode
			r := f.plan(t, "Policy3")
			result, err := f.d.apply(r)
			if len(f.mutations) != 2 {
				t.Fatal(f.mutations)
			}
			switch mode {
			case "assignment failed":
				if err == nil || f.running != original || f.startup != original {
					t.Fatal("failed to restore named policy")
				}
			case "no persist":
				if err == nil || f.running == original || f.startup != original {
					t.Fatal("unconfirmed save treated as final")
				}
			default:
				if err != nil || !gb(result, "saved") || f.startup != strings.Replace(original, prev, exampleBinding, 1) {
					t.Fatalf("unexpected state %v %v", err, result)
				}
			}
		})
	}
}
