package main

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const siteTestDomain = "example.org"
const siteTestConfig = `hostname lab
interface OpkgTun0
    ip global
!
object-group fqdn Operator
    include intranet.example.net
!
dns-proxy
    route object-group Operator ISP auto
!
service dhcp
`

func siteTestRule(cfg, domain string) string {
	id := siteID(domain)
	group := "object-group fqdn " + id + "\n    description TailscaleKeen\n    include " + domain + "\n"
	route := "    route object-group " + id + " OpkgTun0 auto reject\n"
	return strings.Replace(cfg, "dns-proxy\n", group+"dns-proxy\n"+route, 1)
}

// Model only the native CLI used by site routes. An unexpected command or a
// write to any other DNS group must fail even when the final state looks right.
func siteFixture(t *testing.T) (*policyFixture, siteRuntime) {
	t.Helper()
	f := deviceFixture(t)
	f.running, f.startup = siteTestConfig, siteTestConfig
	f.d.policiesRCI = func() (M, error) {
		t.Fatal("site routes must use the native CLI only")
		return nil, nil
	}
	id := siteID(siteTestDomain)
	group := "object-group fqdn " + id
	route := "dns-proxy route object-group " + id + " OpkgTun0"
	routeLine := "    route object-group " + id + " OpkgTun0 auto reject\n"
	f.d.exec = func(a []string, _ time.Duration, _ bool, _ string) (*RunResult, error) {
		t.Helper()
		if slices.Equal(a, []string{"ip", "-4", "route", "show", "table", "52", "default"}) {
			return &RunResult{Stdout: f.route}, nil
		}
		if len(a) != 3 || a[0] != "ndmc" || a[1] != "-c" {
			t.Fatalf("unexpected command %q", a)
		}
		cmd := a[2]
		switch cmd {
		case "show running-config":
			return &RunResult{Stdout: f.running}, nil
		case "more startup-config":
			return &RunResult{Stdout: f.startup}, nil
		case "show version":
			if f.mode == "legacy" {
				return &RunResult{Stdout: "  title: 5.0.9\n"}, nil
			}
			return &RunResult{Stdout: "  title: 5.2.2\n"}, nil
		case "show interface OpkgTun0":
			if f.mode == "disconnected" {
				return &RunResult{Stdout: "  connected: no\n"}, nil
			}
			return &RunResult{Stdout: "  connected: yes\n"}, nil
		case "show object-group fqdn stats":
			if f.mode == "no stats" {
				return &RunResult{Code: 1}, nil
			}
			stats := "group-name: Operator\nipv4-addresses-count: 20\nipv6-addresses-count: 5\n"
			if strings.Contains(f.running, group+"\n") {
				stats += "group-name: " + id + "\nipv4-addresses-count: 3\nipv6-addresses-count: 1\n"
			}
			return &RunResult{Stdout: stats}, nil
		}
		f.mutations = append(f.mutations, cmd)
		switch cmd {
		case group, group + " description TailscaleKeen", group + " include " + siteTestDomain:
			line := cmd
			if cmd != group {
				line = "    " + strings.TrimPrefix(cmd, group+" ")
			}
			f.running = strings.Replace(f.running, "dns-proxy\n", line+"\ndns-proxy\n", 1)
			if f.mode == "concurrent" && cmd == group {
				f.running += "service operator-change\n"
			}
		case route + " auto reject":
			if f.mode == "failed route" {
				return &RunResult{Code: 1}, nil
			}
			f.running = strings.Replace(f.running, "dns-proxy\n", "dns-proxy\n"+routeLine, 1)
		case "no " + route:
			f.running = strings.Replace(f.running, routeLine, "", 1)
		case "no " + group:
			start := strings.Index(f.running, group+"\n")
			if start < 0 || strings.Contains(f.running, routeLine) {
				t.Fatal("group missing or still referenced")
			}
			f.running = f.running[:start] + f.running[strings.Index(f.running, "dns-proxy\n"):]
		case "system configuration save":
			f.startup = f.running
			if f.mode == "unexpected save" {
				f.startup += "service operator-change\n"
			}
			if f.mode == "reply lost" {
				return nil, errors.New("save reply timed out")
			}
		default:
			t.Fatalf("unexpected write %q", cmd)
		}
		return &RunResult{}, nil
	}
	return f, siteRuntime{f.d}
}

func siteTestParams(t *testing.T, x siteRuntime, op string) M {
	t.Helper()
	v, _, err := x.inspect()
	if err != nil || v.Revision == "" {
		t.Fatalf("inspect: %+v %v", v, err)
	}
	return M{"revision": v.Revision, "operation": op, "domain": siteTestDomain}
}

func TestSiteRoutesRoundTrip(t *testing.T) {
	f, x := siteFixture(t)
	v, _, err := x.inspect()
	if err != nil || !v.Supported || v.Unsaved || !v.Ready || !v.Selected || v.Tun != "OpkgTun0" || v.OtherGroups != 1 || len(v.Rules) != 0 {
		t.Fatalf("initial view %+v %v", v, err)
	}
	for _, op := range []string{"add", "pause", "resume", "remove"} {
		input := siteTestParams(t, x, op)
		preview := M{}
		before := len(f.mutations)
		if _, err := x.prepare(input, preview); err != nil || len(f.mutations) != before || len(nativeMaps(preview["changes"])) != 1 {
			t.Fatalf("bad preview: %v %v %v", preview, f.mutations, err)
		}
		want := siteTestRule(siteTestConfig, siteTestDomain)
		f.mode = ""
		switch op {
		case "add":
			f.mode = "reply lost"
		case "pause":
			want = strings.Replace(want, "    route object-group "+siteID(siteTestDomain)+" OpkgTun0 auto reject\n", "", 1)
		case "remove":
			want = siteTestConfig
		}
		request := M{"params": input}
		if res, err := x.apply(request); err != nil || !gb(res, "saved") || gb(res, "reconciled") != (op == "add") || f.running != want || f.startup != want {
			t.Fatalf("%s: %v %v\n%s", op, err, f.mutations, f.running)
		}
		if op == "pause" || op == "resume" {
			v, _, err := x.inspect()
			if err != nil || len(v.Rules) != 1 || !v.Rules[0].Editable || v.Rules[0].Paused != (op == "pause") || len(f.mutations) != before+2 {
				t.Fatalf("%s changed the group: %+v %v %v", op, v, err, f.mutations)
			}
		}
		writes := len(f.mutations)
		if _, err := x.apply(request); err == nil || len(f.mutations) != writes {
			t.Fatal("stale revision replayed")
		}
	}
}

func TestSiteRoutesPauseOffline(t *testing.T) {
	f, x := siteFixture(t)
	f.running = siteTestRule(f.running, siteTestDomain)
	f.startup = f.running
	peersOf(f.snap)[0]["Online"] = false
	if _, err := x.apply(M{"params": siteTestParams(t, x, "pause")}); err != nil {
		t.Fatal(err)
	}
	if _, err := x.apply(M{"params": siteTestParams(t, x, "resume")}); err == nil || len(f.mutations) != 2 {
		t.Fatalf("enabled unavailable exit: %v", f.mutations)
	}
	if _, err := x.apply(M{"params": siteTestParams(t, x, "remove")}); err != nil || f.running != siteTestConfig || f.startup != siteTestConfig {
		t.Fatalf("paused group removal: %v %v", err, f.mutations)
	}
}

func TestSiteRoutesStatsAndPrivacy(t *testing.T) {
	f, x := siteFixture(t)
	f.running = siteTestRule(f.running, siteTestDomain)
	f.startup = f.running
	v, _, err := x.inspect()
	if err != nil || !v.StatsKnown || len(v.Rules) != 1 || v.OtherGroups != 1 {
		t.Fatalf("bad counters: %+v %v", v, err)
	}
	r := v.Rules[0]
	if r.Domain != siteTestDomain || !r.Editable || r.IPv4 != 3 || r.IPv6 != 1 {
		t.Fatalf("wrong group: %+v", r)
	}
	if strings.Contains(string(jsonBytes(v.summary())), siteTestDomain) || strings.Contains(string(jsonBytes(v)), "intranet.example.net") {
		t.Fatal("summary or API exposed private names")
	}
	f.mode = "no stats"
	v, _, err = x.inspect()
	if err != nil || v.StatsKnown || len(v.Rules) != 1 || len(f.mutations) != 0 {
		t.Fatalf("counter failure hid configuration: %+v %v", v, err)
	}
}

func TestSiteRoutesRequirements(t *testing.T) {
	for name, modify := range map[string]func(*policyFixture){
		"old OS":        func(f *policyFixture) { f.mode = "legacy" },
		"disconnected":  func(f *policyFixture) { f.mode = "disconnected" },
		"wrong daemon":  func(f *policyFixture) { f.d.tunOwner = func(string) (string, error) { return "opkgtun7", nil } },
		"no LAN access": func(f *policyFixture) { gm(f.snap, "prefs")["ExitNodeAllowLANAccess"] = false },
		"offline exit":  func(f *policyFixture) { peersOf(f.snap)[0]["Online"] = false },
		"WAN":           func(f *policyFixture) { f.route = "default dev eth0" },
		"no global":     func(f *policyFixture) { f.running = strings.Replace(f.running, "    ip global\n", "", 1) },
		"no DNS": func(f *policyFixture) {
			f.running = strings.Replace(f.running, "dns-proxy\n    route object-group Operator ISP auto\n", "", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, x := siteFixture(t)
			modify(f)
			f.startup = f.running
			v, _, err := x.inspect()
			if err != nil || v.Ready {
				t.Fatalf("readiness %+v %v", v, err)
			}
			if _, err := x.prepare(siteTestParams(t, x, "add"), M{}); err == nil || len(f.mutations) > 0 {
				t.Fatalf("unsafe change: %v", f.mutations)
			}
		})
	}
}

func TestSiteRoutesScope(t *testing.T) {
	for _, domain := range []string{"", "localhost", "*.example.org", "example.org:443", "https://example.org", "a..example.org", "-bad.example.org", "192.0.2.1", "example.org\nother.org", "example.org;"} {
		if siteDomain(domain) != "" {
			t.Fatalf("invalid domain %q", domain)
		}
	}
	for _, domain := range []string{"intranet.example.net", "x.intranet.example.net", "example.net", siteTestDomain, "sub.example.org"} {
		f, x := siteFixture(t)
		f.running = siteTestRule(f.running, siteTestDomain)
		f.startup = f.running
		input := siteTestParams(t, x, "add")
		input["domain"] = domain
		if _, err := x.prepare(input, M{}); err == nil || len(f.mutations) > 0 {
			t.Fatalf("accepted overlapping domain %q", domain)
		}
	}
	f, x := siteFixture(t)
	for _, invalid := range []M{{"operation": "update"}, {"domain": "example.org\nother.org"}, {"revision": ""}, {"interface": "ISP"}} {
		input := siteTestParams(t, x, "add")
		for key, value := range invalid {
			input[key] = value
		}
		if _, err := x.prepare(input, M{}); err == nil || len(f.mutations) > 0 {
			t.Fatalf("accepted invalid request %q", invalid)
		}
	}
	for i := 0; i < 32; i++ {
		f.running = siteTestRule(f.running, fmt.Sprintf("site%d.example.com", i))
	}
	f.startup = f.running
	if _, err := x.prepare(siteTestParams(t, x, "add"), M{}); err == nil || len(f.mutations) > 0 {
		t.Fatal("exceeded 32 rules")
	}
}

func TestSiteRoutesProtectExistingChanges(t *testing.T) {
	for _, mode := range []string{"manual edit", "unsaved", "stale"} {
		t.Run(mode, func(t *testing.T) {
			f, x := siteFixture(t)
			f.running = siteTestRule(f.running, siteTestDomain)
			f.startup = f.running
			params := siteTestParams(t, x, "remove")
			if mode == "manual edit" {
				f.running = strings.Replace(f.running, "    include example.org\n", "    include example.org\n    include other.example.com\n", 1)
			} else {
				f.running += "service changes\n"
			}
			if mode != "unsaved" {
				f.startup = f.running
			}
			v, _, err := x.inspect()
			if err != nil || v.Unsaved != (mode == "unsaved") {
				t.Fatalf("view: %+v %v", v, err)
			}
			if mode != "stale" {
				params["revision"] = v.Revision
			}
			if _, err := x.apply(M{"params": params}); err == nil || len(f.mutations) > 0 {
				t.Fatalf("unexpected writes: %v", f.mutations)
			}
		})
	}
}

func TestSiteRoutesRollback(t *testing.T) {
	f, x := siteFixture(t)
	f.mode = "failed route"
	_, err := x.apply(M{"params": siteTestParams(t, x, "add")})
	if err == nil || f.running != siteTestConfig || f.startup != siteTestConfig || !slices.Contains(f.mutations, "no object-group fqdn "+siteID(siteTestDomain)) {
		t.Fatalf("failed to restore: %v %v\n%s", err, f.mutations, f.running)
	}
}

func TestSiteRoutesConcurrentChange(t *testing.T) {
	for _, mode := range []string{"concurrent", "unexpected save"} {
		t.Run(mode, func(t *testing.T) {
			f, x := siteFixture(t)
			f.mode = mode
			_, err := x.apply(M{"params": siteTestParams(t, x, "add")})
			if err == nil {
				t.Fatal("foreign change reported as successful")
			}
			if mode == "concurrent" {
				if len(f.mutations) != 1 || f.startup != siteTestConfig || !strings.Contains(f.running, "operator-change") {
					t.Fatalf("overwrote a parallel edit: %v", f.mutations)
				}
			} else if len(f.mutations) != 5 || !strings.Contains(f.startup, "operator-change") {
				t.Fatalf("retried or reverted an uncertain save: %v", f.mutations)
			}
		})
	}
}
