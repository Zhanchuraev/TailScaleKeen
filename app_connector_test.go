package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type connectorFixture struct {
	rt          appConnectorRuntime
	snap        M
	forward     bool
	help        string
	routes      string
	writes      []string
	routeReads  int
	afterRoutes func()
	afterSet    func() error
}

func newConnectorFixture(t *testing.T, enabled bool) *connectorFixture {
	t.Helper()
	f := &connectorFixture{
		snap: M{
			"backend_state": "Running", "online": true, "version": "1.106.6",
			"self": M{"ID": "node-a", "Tags": []any{"tag:connector"}},
			"prefs": M{"ControlURL": "https://controlplane.tailscale.com", "CorpDNS": true,
				"AppConnector": M{"Advertise": enabled}, "AdvertiseRoutes": []any{"192.0.2.0/24"}},
		},
		forward: true,
		help:    "FLAGS\n  --advertise-connector, --advertise-connector=false\n",
		routes:  `{"shop.test":["192.0.2.10","2001:db8::1"],"other.test":null}`,
	}
	f.rt.forwarding = func() bool { return f.forward }
	f.rt.snapshot = func(fresh bool) (M, error) {
		if !fresh {
			t.Fatal("cached snapshot")
		}
		return f.snap, nil
	}
	f.rt.run = func(_ time.Duration, _ bool, args ...string) (*RunResult, error) {
		cmd := strings.Join(args, " ")
		switch cmd {
		case "set --help":
			return &RunResult{Stderr: f.help}, nil
		case "appc-routes --map":
			f.routeReads++
			if f.afterRoutes != nil {
				f.afterRoutes()
			}
			return &RunResult{Stdout: f.routes}, nil
		case "set --advertise-connector=true", "set --advertise-connector=false":
			f.writes = append(f.writes, cmd)
			if f.afterSet != nil {
				return nil, f.afterSet()
			}
			gm(gm(f.snap, "prefs"), "AppConnector")["Advertise"] = strings.HasSuffix(cmd, "=true")
			return &RunResult{}, nil
		default:
			t.Fatalf("unexpected CLI operation %q", cmd)
			return nil, nil
		}
	}
	return f
}

func TestAppConnectorRoundTrip(t *testing.T) {
	f := newConnectorFixture(t, false)
	for _, want := range []bool{true, false} {
		v, err := f.rt.inspect()
		if err != nil || !v.Available || v.Enabled == want || v.CanEnable != want || v.CanDisable == want ||
			len(v.Revision) != 64 || v.Domains == nil || v.RoutesKnown == want {
			t.Fatalf("before %v: %+v %v", want, v, err)
		}
		if want && f.routeReads != 0 {
			t.Fatal("read routes on a non-connector")
		}
		if !want && (len(v.Domains) != 2 || v.Domains[0].Name != "other.test" || v.Domains[0].Routes != 0 ||
			v.Domains[1].Name != "shop.test" || v.Domains[1].Routes != 2) {
			t.Fatalf("unexpected learned domains: %v", v.Domains)
		}
		params := M{"revision": v.Revision, "enabled": want}
		preview := M{}
		n := len(f.writes)
		if err := f.rt.prepare(params, preview); err != nil || len(f.writes) != n {
			t.Fatalf("preview mutated state or failed: %v", err)
		}
		cmd := "set --advertise-connector=" + fmt.Sprint(want)
		changes := preview["changes"].([]M)
		if len(changes) != 1 || changes[0]["after"] != want || changes[0]["before"] == want ||
			strings.Join(preview["commands"].([][]string)[0], " ") != "tailscale "+cmd {
			t.Fatalf("wrong preview: %v", preview)
		}
		result, err := f.rt.apply(M{"params": params})
		if err != nil || len(f.writes) != n+1 || f.writes[n] != cmd || result["enabled"] != want {
			t.Fatalf("write %v: %v %v", want, f.writes, err)
		}
		if _, err := f.rt.apply(M{"params": params}); err == nil || len(f.writes) != n+1 {
			t.Fatal("replayed stale revision")
		}
	}
}

func TestAppConnectorRequirements(t *testing.T) {
	for _, tc := range []struct {
		name   string
		modify func(*connectorFixture)
	}{
		{"custom controller", func(f *connectorFixture) { gm(f.snap, "prefs")["ControlURL"] = "https://headscale.test" }},
		{"wrong host", func(f *connectorFixture) {
			gm(f.snap, "prefs")["ControlURL"] = "https://controlplane.tailscale.com.invalid"
		}},
		{"missing controller", func(f *connectorFixture) { delete(gm(f.snap, "prefs"), "ControlURL") }},
		{"invalid tag", func(f *connectorFixture) { gm(f.snap, "self")["Tags"] = []any{"tag:", "unassigned"} }},
		{"tag requested only", func(f *connectorFixture) {
			delete(gm(f.snap, "self"), "Tags")
			gm(f.snap, "prefs")["AdvertiseTags"] = []any{"tag:connector"}
		}},
		{"offline", func(f *connectorFixture) { f.snap["online"] = false }},
		{"expired", func(f *connectorFixture) { gm(f.snap, "self")["Expired"] = true }},
		{"no identity", func(f *connectorFixture) { delete(gm(f.snap, "self"), "ID") }},
		{"missing pref", func(f *connectorFixture) { delete(gm(f.snap, "prefs"), "AppConnector") }},
		{"malformed pref", func(f *connectorFixture) { gm(f.snap, "prefs")["AppConnector"] = M{"Advertise": "false"} }},
		{"unsupported", func(f *connectorFixture) { f.help = "  --advertise-connector-extra\n" }},
		{"forwarding off", func(f *connectorFixture) { f.forward = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newConnectorFixture(t, false)
			tc.modify(f)
			v, err := f.rt.inspect()
			if err != nil || v.CanEnable || v.CanDisable || v.Domains == nil || len(v.Revision) != 64 {
				t.Fatalf("expected read-only view: %+v, %v", v, err)
			}
			if _, err := f.rt.apply(M{"params": M{"enabled": true, "revision": v.Revision}}); err == nil || len(f.writes) != 0 {
				t.Fatal("changed settings despite missing requirements")
			}
		})
	}
}

func TestAppConnectorCustomDisable(t *testing.T) {
	f := newConnectorFixture(t, true)
	gm(f.snap, "prefs")["ControlURL"] = "https://headscale.test"
	delete(gm(f.snap, "self"), "Tags")
	f.forward, f.snap["online"], f.routes = false, false, "not a connector\n"
	v, err := f.rt.inspect()
	if err != nil || v.Cloud || v.CanEnable || !v.CanDisable || v.RoutesKnown {
		t.Fatalf("custom connector: %+v, %v", v, err)
	}
	if _, err := f.rt.apply(M{"params": M{"enabled": false, "revision": v.Revision}}); err != nil ||
		len(f.writes) != 1 || f.writes[0] != "set --advertise-connector=false" {
		t.Fatalf("could not disable on custom controller: %v, %v", err, f.writes)
	}
}

func TestAppConnectorNoProfileCrossing(t *testing.T) {
	f := newConnectorFixture(t, true)
	v, _ := f.rt.inspect()
	params := M{"enabled": false, "revision": v.Revision}
	for _, invalid := range []M{nil, {"enabled": "false", "revision": v.Revision},
		{"enabled": false, "revision": v.Revision, "tags": []string{"tag:test"}},
		{"enabled": true, "revision": v.Revision}, {"enabled": false}} {
		if err := f.rt.prepare(invalid, M{}); err == nil {
			t.Fatalf("accepted invalid request %v", invalid)
		}
	}
	if err := f.rt.prepare(params, M{}); err != nil {
		t.Fatal(err)
	}
	f.afterRoutes = func() { gm(f.snap, "self")["ID"] = "node-b" }
	if stale, err := f.rt.inspect(); err == nil || len(stale.Domains) != 0 {
		t.Fatal("exposed domains after profile change")
	}
	if _, err := f.rt.apply(M{"params": params}); err == nil || len(f.writes) > 0 {
		t.Fatal("applied stale profile or mutated on preview")
	}
}

func TestAppConnectorReadback(t *testing.T) {
	for _, mode := range []string{"unconfirmed", "lost reply", "wrong profile", "unknown preference"} {
		t.Run(mode, func(t *testing.T) {
			f := newConnectorFixture(t, false)
			f.afterSet = func() error {
				flag := gm(gm(f.snap, "prefs"), "AppConnector")
				switch mode {
				case "unconfirmed":
					return nil
				case "lost reply":
					flag["Advertise"] = true
					return errors.New("connection closed")
				case "wrong profile":
					flag["Advertise"] = true
					gm(f.snap, "self")["ID"] = "node-b"
				case "unknown preference":
					delete(flag, "Advertise")
				}
				return nil
			}
			v, _ := f.rt.inspect()
			_, err := f.rt.apply(M{"params": M{"enabled": true, "revision": v.Revision}})
			if (err == nil) != (mode == "lost reply") || len(f.writes) != 1 {
				t.Fatalf("writes %v, result %v", f.writes, err)
			}
		})
	}
}

func TestAppConnectorRoutePrivacy(t *testing.T) {
	f := newConnectorFixture(t, true)
	for _, data := range []string{"not a connector", "<fatal output>", `{"test.invalid":["bad"]}`,
		`{"test.invalid":[null]}`, `{"test.invalid":[""]}`, strings.Repeat("x", 1<<20+1)} {
		f.routes = data
		if v, err := f.rt.inspect(); err != nil || v.RoutesKnown || len(v.Domains) != 0 || !v.CanDisable {
			t.Fatalf("invalid CLI output exposed: %+v %v", v, err)
		}
	}
	f.routes = `{"test.invalid":["192.0.2.100"],"127.0.0.1":null,"tskey-example.test":null,"<html>.test":null}`
	v, err := f.rt.inspect()
	if err != nil || len(v.Domains) != 1 || !v.Truncated || v.Domains[0].Name != "test.invalid" {
		t.Fatalf("unexpected filtered view: %+v %v", v, err)
	}
	viewJSON, _ := json.Marshal(v)
	summaryJSON, _ := json.Marshal(v.summary())
	if strings.Contains(string(viewJSON), "192.0.2.100") || strings.Contains(string(summaryJSON), "test.invalid") {
		t.Fatal("unexpected data in report")
	}
	input := M{}
	for n := range 101 {
		input[fmt.Sprintf("site-%03d.test", n)] = []string{}
	}
	raw, _ := json.Marshal(input)
	f.routes = string(raw)
	v, err = f.rt.inspect()
	if err != nil || !v.Truncated || len(v.Domains) != 100 || v.Domains[99].Name != "site-099.test" {
		t.Fatalf("unexpected display limit: %d, %v", len(v.Domains), err)
	}
}
