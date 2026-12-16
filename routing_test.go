package main

import (
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func routingFixture() (M, M, M) {
	snap := M{"online": true, "backend_state": "Running", "version": "1.106.6", "self": M{"ID": "self"},
		"peers": []M{{"ID": "peer", "HostName": "Branch"}},
		"prefs": M{"ControlURL": "https://controller.test", "NoSNAT": false, "RouteAll": false,
			"AdvertiseRoutes": []any{"192.168.30.0/24", "0.0.0.0/0", "::/0"}}}
	routes := M{"complete": true, "routes": []M{
		{"source": "peer", "prefix": "10.10.20.0/24", "via": "peer", "online": true, "installed": true, "primary": true},
		{"source": "local", "prefix": "192.168.10.0/24", "online": true, "via": "br0"},
	}}
	return snap, routes, M{"mode": "via", "local": "192.168.10.0/24", "site": "7", "host": "192.168.10.25"}
}

func TestRoutingSiteAndVia(t *testing.T) {
	for _, mode := range []string{"site", "via"} {
		t.Run(mode, func(t *testing.T) {
			snap, routes, input := routingFixture()
			if mode == "site" {
				input = M{"mode": "site", "local": "192.168.10.0/24", "remote": "10.10.20.0/24"}
			}
			v, e := makeRoutingView(input, snap, routes, true, nil)
			if e != nil || v.Block != "" || len(v.Groups) != 2 || len(v.LAN) != 1 {
				t.Fatalf("%+v %v", v, e)
			}
			settings, e := routeSettings(v, snap)
			if e != nil {
				t.Fatal(e)
			}
			args, _, e := setArgs(settings, snap)
			if e != nil {
				t.Fatal(e)
			}
			expected := []string{"192.168.30.0/24", "::/0", "0.0.0.0/0"}
			if mode == "site" {
				if !v.RemoteSeen || !v.RemoteInstalled || !slices.Contains(args, "--accept-routes=true") || !slices.Contains(args, "--snat-subnet-routes=false") || len(args) != 3 {
					t.Fatal(args)
				}
				expected = append(expected, v.Local)
			} else {
				if v.Address != "fd7a:115c:a1e0:b1a:0:7:c0a8:a19" || v.Via != "fd7a:115c:a1e0:b1a:0:7:c0a8:a00/120" || len(args) != 1 {
					t.Fatal(v, args)
				}
				expected = append(expected, v.Via)
			}
			for _, a := range args {
				if strings.HasPrefix(a, "--advertise-routes=") {
					got := strings.Split(strings.TrimPrefix(a, "--advertise-routes="), ",")
					slices.Sort(got)
					slices.Sort(expected)
					if !slices.Equal(got, expected) {
						t.Fatal(got)
					}
				}
			}
			if confirmRouting(snap, snap, settings) == nil {
				t.Fatal("unconfirmed change reported successful")
			}
			after := maps.Clone(snap)
			after["prefs"] = maps.Clone(gm(snap, "prefs"))
			gm(after, "prefs")["AdvertiseRoutes"] = expected
			if mode == "site" {
				gm(after, "prefs")["RouteAll"] = true
				gm(after, "prefs")["NoSNAT"] = true
			}
			if e := confirmRouting(snap, after, settings); e != nil {
				t.Fatal(e)
			}
			after["self"] = M{"ID": "other"}
			if confirmRouting(snap, after, settings) == nil {
				t.Fatal("wrong node accepted")
			}
		})
	}
}
func TestRoutingBoundsAndRevision(t *testing.T) {
	snap, routes, p := routingFixture()
	view := func() (routingView, error) { return makeRoutingView(p, snap, routes, true, nil) }
	v, e := view()
	if e != nil {
		t.Fatal(e)
	}
	for _, q := range []url.Values{{"mode": {"via", "site"}}, {"force": {"yes"}}, {"mode": {"site"}, "ha": {"1"}}, {"mode": {"via"}, "site": {strings.Repeat("9", 65)}}, {"lang": {"fr"}}, {"revision": {"1"}}} {
		if _, e := routingInputs(q); e == nil {
			t.Error(q)
		}
	}
	for _, field := range []struct{ k, value string }{
		{"host", "192.168.11.1"}, {"site", "65536"}, {"site", "-1"}, {"site", ""}, {"local", "192.168.10.1/24"}, {"local", "0.0.0.0/0"}, {"local", "100.64.0.0/10"}, {"local", "::/0"},
	} {
		input := maps.Clone(p)
		input[field.k] = field.value
		if _, e := makeRoutingView(input, snap, routes, true, nil); e == nil {
			t.Fatal(field)
		}
	}
	snap["self"] = M{"ID": "another"}
	if other, e := view(); e != nil || other.Revision == v.Revision {
		t.Fatal("profile change")
	}
	snap["self"] = M{"ID": "self"}
	if blocked, e := makeRoutingView(p, snap, routes, false, nil); e != nil || blocked.Block == "" {
		t.Fatal("forwarding")
	}
	routes["complete"] = false
	if blocked, e := view(); e != nil || blocked.Block == "" {
		t.Fatal("incomplete topology")
	}
	routes["complete"] = true
	p["local"] = "192.168.8.0/24"
	delete(p, "host")
	if blocked, e := view(); e != nil || blocked.Block == "" {
		t.Fatal("unattached LAN")
	}
	p["local"] = v.Local
	routes["routes"] = append(nativeMaps(routes["routes"]), M{"source": "peer", "prefix": v.Via, "via": "peer", "online": true})
	conflict, e := view()
	if e != nil || !conflict.Conflict || conflict.Block == "" {
		t.Fatal("missing same-site guard", e)
	}
	if _, e := routeSettings(conflict, snap); e == nil {
		t.Fatal("unconfirmed HA accepted")
	}
	p["ha"] = "1"
	backup, e := view()
	if e != nil || backup.Block != "" || !backup.HA || backup.Revision == conflict.Revision {
		t.Fatal("confirmation not bound", e)
	}
	if _, e := routeSettings(backup, snap); e != nil {
		t.Fatal(e)
	}
	snap["version"] = "1.56.1"
	p["site"] = "256"
	delete(p, "ha")
	if old, e := view(); e != nil || old.Block == "" {
		t.Fatal("old client")
	}
}
func TestRoutingOverlapSafety(t *testing.T) {
	snap, routes, _ := routingFixture()
	p := M{"mode": "site", "local": "192.168.10.0/24", "remote": "192.168.10.128/25"}
	if _, e := makeRoutingView(p, snap, routes, true, nil); e == nil {
		t.Fatal("nested sites")
	}
	p["remote"] = "10.10.20.0/24"
	original := nativeMaps(routes["routes"])
	for _, other := range []M{
		{"prefix": "10.10.0.0/16", "source": "local", "via": "zt0"},
		{"prefix": "10.10.20.0/24", "source": "advertised"},
		{"prefix": "192.168.10.0/24", "source": "peer", "via": "peer"},
	} {
		routes["routes"] = append(slices.Clone(original), other)
		if v, e := makeRoutingView(p, snap, routes, true, nil); e != nil || v.Block == "" {
			t.Fatal(other, e)
		}
	}
}
