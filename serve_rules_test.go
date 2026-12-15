package main

import (
	"strings"
	"testing"
)

const serveTestHelp = "--bg --set-path value --http value --https value --tcp value --tls-terminated-tcp value --service value drain advertise"

func serveTestSnapshot() M {
	return M{
		"self":          M{"ID": "123", "DNSName": "router.example.test.", "Tags": []any{"tag:server"}},
		"tailnet":       M{"MagicDNSSuffix": "example.test"},
		"prefs":         M{"ControlURL": "https://controller.example.test", "AdvertiseServices": []any{"svc:web"}},
		"backend_state": "Running", "cert_domains": []any{"router.example.test"},
		"service_hosts": []any{M{"svc:web": []any{"100.65.0.1"}}},
	}
}

func serveTestWeb(host string) M {
	return M{
		"TCP": M{"80": M{"HTTP": true}},
		"Web": M{host + ":80": M{"Handlers": M{
			"/":       M{"Proxy": "http://127.0.0.1:8000"},
			"/files/": M{"Proxy": "http://localhost:8001/prefix/"},
		}}},
	}
}

func TestServeUnknownSchemaAndMixedHandlers(t *testing.T) {
	snap := serveTestSnapshot()
	if parseServeState(M{"TCP": []any{}}, snap, serveTestHelp).enabled {
		t.Fatal("unknown configuration treated as empty")
	}
	cfg := serveTestWeb("web.example.test")
	h := gm(gm(gm(cfg, "Web"), "web.example.test:80"), "Handlers")
	h["/third/"] = M{"Text": "manual content"}
	st := parseServeState(M{"Services": M{"svc:web": cfg}}, snap, serveTestHelp)
	if len(st.rules) != 3 || gb(st.vips["svc:web"], "editable") {
		t.Fatal("mixed service must remain read-only", st.view())
	}
	for _, row := range st.rules {
		if row.Editable || strings.Contains(row.Target, "manual content") {
			t.Fatal("unsafe row", row)
		}
	}
}

func TestServeDeviceAndServicesMultipleHosts(t *testing.T) {
	cfg := serveTestWeb("router.example.test")
	cfg["Services"] = M{
		"svc:web":   serveTestWeb("web.example.test"),
		"svc:other": M{"TCP": M{"80": M{"TCPForward": "127.0.0.1:8002"}}},
	}
	snap := serveTestSnapshot()
	st := parseServeState(cfg, snap, serveTestHelp)
	if len(st.rules) != 5 || !st.enabled || !st.services || !st.tls || !st.tagged || !gb(st.vips["svc:web"], "approved") || gb(st.vips["svc:other"], "approved") {
		t.Fatalf("bad state %v", st.view())
	}
	if st.rules[1].Address != "http://router.example.test/files/" || st.rules[4].Address != "http://web.example.test/files/" || st.rules[2].Target != "tcp://127.0.0.1:8002" {
		t.Fatal(st.rules)
	}
	request := M{"operation": "remove", "revision": st.revision, "service": "svc:web", "protocol": "http", "port": float64(80), "path": "/"}
	change, err := st.change(request)
	if err != nil || strings.Join(change.args, " ") != "serve --bg --service=svc:web --http=80 --set-path=/ off" {
		t.Fatal(change.args, err)
	}
	if change.confirmed(st) {
		t.Fatal("removal falsely confirmed")
	}
	web := gm(gm(gm(gm(cfg, "Services"), "svc:web"), "Web"), "web.example.test:80")
	delete(gm(web, "Handlers"), "/")
	next := parseServeState(cfg, snap, serveTestHelp)
	if !change.confirmed(next) {
		t.Fatal("removal not confirmed")
	}
	if _, err = next.change(request); err == nil {
		t.Fatal("stale revision accepted")
	}
	request["revision"] = next.revision
	request["path"] = "/files/"
	if _, err = next.change(request); err == nil || err.Error() != serveDrainFirst {
		t.Fatal("last endpoint of an active service needs drain", err)
	}
	drain := M{"operation": "drain", "revision": next.revision, "service": "svc:web"}
	change, err = next.change(drain)
	if err != nil || strings.Join(change.args, " ") != "serve drain svc:web" {
		t.Fatal(err)
	}
	gm(snap, "prefs")["AdvertiseServices"] = []any{}
	drained := parseServeState(cfg, snap, serveTestHelp)
	if !change.confirmed(drained) {
		t.Fatal("not drained")
	}
	request["revision"] = drained.revision
	if _, err = drained.change(request); err != nil {
		t.Fatal(err)
	}
	request["operation"] = "update"
	request["target"] = "8003"
	if _, err = drained.change(request); err == nil || err.Error() != serveDrained {
		t.Fatal("reactivated a drained service", err)
	}
	change, err = drained.change(M{"operation": "advertise", "revision": drained.revision, "service": "svc:web"})
	if err != nil || strings.Join(change.args, " ") != "serve advertise svc:web" || !change.confirmed(next) {
		t.Fatal(err)
	}
}

func TestServeCapabilityGatesAndProtocols(t *testing.T) {
	snap := serveTestSnapshot()
	delete(gm(snap, "self"), "Tags")
	delete(snap, "cert_domains")
	st := parseServeState(nil, snap, serveTestHelp)
	if !st.enabled || st.tagged || st.tls {
		t.Fatal(st.view())
	}
	req := M{"operation": "add", "revision": st.revision, "protocol": "http", "port": 8080, "target": "3000"}
	c, err := st.change(req)
	if err != nil || strings.Join(c.args, " ") != "serve --bg --http=8080 --set-path=/ http://127.0.0.1:3000" {
		t.Fatal(c, err)
	}
	req["service"] = "svc:web"
	if _, err = st.change(req); err == nil {
		t.Fatal("untagged service accepted")
	}
	delete(req, "service")
	req["protocol"] = "https"
	if _, err = st.change(req); err == nil {
		t.Fatal("HTTPS accepted without certs")
	}
	if parseServeState(nil, snap, "--http value").enabled {
		t.Fatal("legacy client supported")
	}
	st = parseServeState(nil, serveTestSnapshot(), serveTestHelp)
	for _, tc := range []struct{ protocol, target, want string }{
		{"http", "8080", "serve --bg --service=svc:new --http=443 --set-path=/ http://127.0.0.1:8080"},
		{"https", "https://localhost:8443/path", "serve --bg --service=svc:new --https=443 --set-path=/ https://localhost:8443/path"},
		{"tcp", "[::1]:5432", "serve --bg --service=svc:new --tcp=443 tcp://[::1]:5432"},
		{"tls-terminated-tcp", "tcp://127.0.0.1:993", "serve --bg --service=svc:new --tls-terminated-tcp=443 tcp://127.0.0.1:993"},
	} {
		req := M{"operation": "add", "revision": st.revision, "service": "svc:new", "protocol": tc.protocol, "port": 443, "target": tc.target}
		c, err = st.change(req)
		if err != nil || strings.Join(c.args, " ") != tc.want {
			t.Fatal(c, err)
		}
	}
}

func TestServeRejectsUnsafeInputAndAliasedMounts(t *testing.T) {
	st := parseServeState(serveTestWeb("router.example.test"), serveTestSnapshot(), serveTestHelp)
	for _, invalid := range []M{
		{"target": "/tmp/path"}, {"target": "unix:/tmp/sock"}, {"target": "--yes"}, {"target": "https+insecure://localhost:443"},
		{"target": "http://127.0.0.1:3000?x=3"}, {"target": "localhost:0"}, {"target": "localhost:65536"},
		{"target": "http://localhost:8080/../another"}, {"target": "http://user:pass@localhost:80"}, {"target": "http://127.0.0.1.example:80"},
		{"target": "192.0.2.1:80"}, {"target": "127.0.0.1:80\n"}, {"target": "http://[::1]:8000/#fragment"},
		{"path": "/a/../b"}, {"path": "/a//b"}, {"path": "relative"}, {"path": "/%2e%2e/"},
		{"service": "svc:example.com"}, {"service": "svc:-a"}, {"service": "--tcp=22"}, {"service": true}, {"service": "svc:"},
		{"protocol": "funnel"}, {"protocol": "--tcp"}, {"protocol": "tcp"}, {"protocol": "https"},
		{"port": 80.1}, {"port": "80"}, {"port": 65536}, {"port": 0}, {"operation": "clear"}, {"operation": "reset"}, {"args": []any{"--yes"}},
		{"path": "/files"}, {"path": "/files/"}, {"path": "/"}, {"operation": "update"}, {"revision": "stale"}, {"revision": nil},
	} {
		req := M{"revision": st.revision, "operation": "add", "protocol": "http", "port": 80, "path": "/app", "target": "4000"}
		for k, v := range invalid {
			req[k] = v
		}
		if _, err := st.change(req); err == nil {
			t.Errorf("accepted %v", invalid)
		}
	}
	c, err := st.change(M{"revision": st.revision, "operation": "update", "protocol": "http", "port": 80, "path": "/files/", "target": "4000"})
	if err != nil || strings.Join(c.args, " ") != "serve --bg --http=80 --set-path=/files/ http://127.0.0.1:4000" || c.before != "http://localhost:8001/prefix/" {
		t.Fatal(c, err)
	}
}

func TestServePreservesManualFunnelAndForeground(t *testing.T) {
	cfg := serveTestWeb("router.example.test")
	cfg["AllowFunnel"] = M{"router.example.test:80": true, "router.example.test:443": true}
	gm(cfg, "TCP")["8000"] = M{"TCPForward": "localhost:9000", "ProxyProtocol": float64(2)}
	gm(cfg, "TCP")["8001"] = M{"TCPForward": "unix:/private/socket"}
	gm(cfg, "TCP")["8002"] = M{"HTTPS": true}
	gm(cfg, "Web")["router.example.test:8002"] = M{"Handlers": M{
		"/a": M{"Path": "/private/path"}, "/b": M{"Text": "private body"},
		"/c": M{"Proxy": "http://user:private@localhost:3000"},
		"/d": M{"Proxy": "http://localhost:3000", "AcceptAppCaps": []any{"private"}},
	}}
	cfg["Services"] = M{"svc:other": M{"Tun": true}}
	cfg["Foreground"] = M{"private-id": M{"TCP": M{"8003": M{"TCPForward": "localhost:3001"}}}}
	st := parseServeState(cfg, serveTestSnapshot(), serveTestHelp)
	if !st.rules[0].Public || strings.Contains(string(jsonBytes(st.view())), "private") {
		t.Fatal("leaked handler material or missed Funnel")
	}
	for _, r := range st.rules {
		if r.Editable {
			t.Fatalf("editable %v", r)
		}
	}
	for _, tc := range []M{
		{"operation": "add", "protocol": "https", "port": 443, "target": "1000"},
		{"operation": "add", "protocol": "http", "port": 80, "path": "/new", "target": "1000"},
		{"operation": "remove", "protocol": "http", "port": 80},
		{"operation": "remove", "protocol": "tcp", "port": 8003},
		{"operation": "update", "protocol": "tcp", "port": 8000, "target": "1000"},
		{"operation": "add", "service": "svc:other", "protocol": "http", "port": 80, "target": "1000"},
	} {
		tc["revision"] = st.revision
		if _, err := st.change(tc); err == nil {
			t.Errorf("overwrote %v", tc)
		}
	}
}
