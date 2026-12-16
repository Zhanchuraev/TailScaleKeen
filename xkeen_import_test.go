package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const xkeenTestIn = `{
	# XKeen inputs
	"inbounds": [
		{"tag":"socks","protocol":"socks"},
		{"tag":"redirect","protocol":"tunnel","settings":{"network":"tcp","followRedirect":true}},
		{"tag":"tproxy","protocol":"dokodemo-door","settings":{"network":"udp","followRedirect":true}},
		{"tag":"xk_policy_redirect","protocol":"tunnel"},
		{"tag":"force-proxy-tproxy","protocol":"tunnel"}
	]
}`

const xkeenTestOut = `{"outbounds":[
	{"tag":"local","protocol":"freedom"},
	/* credentials are unrelated to the selected routes */
	{"tag":"pool-1","protocol":"vless","settings":{"password":"secret-sentinel","url":"https://host.example/#q\"/*//","id":"secret-id"}},
	{"tag":"pool-2","protocol":"trojan"},
	{"tag":"mix","protocol":"vmess"},
	{"tag":"mix-free","protocol":"freedom"},
	{"tag":"unknown","protocol":"new-protocol"},
	{"tag":"loop","protocol":"loopback"},
	{"tag":"deny","protocol":"blackhole"}
]}`

func xkeenTestFile(t *testing.T, dir, file, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func xkeenTestDir(t *testing.T, routing string) string {
	t.Helper()
	dir := t.TempDir()
	xkeenTestFile(t, dir, "03_inbounds.json", xkeenTestIn)
	xkeenTestFile(t, dir, "04_outbounds.json", xkeenTestOut)
	xkeenTestFile(t, dir, "05_routing.json", routing)
	return dir
}

func TestXkeenImport(t *testing.T) {
	dir := xkeenTestDir(t, `{"routing":{
		"balancers":[{"tag":"auto","selector":["pool-"]}],
		"rules":[
			// Port-specific catch-all must not suppress all subsequent rules.
			{"port":53,"outboundTag":"local"},
			{"inboundTag":["socks","xk_policy_redirect","force-proxy-tproxy"],"outboundTag":"local","domain":["domain:example.org"]},
			{"ruleTag":"secret-rule","type":"field","inboundTag":["redirect","tproxy"],"network":"tcp,udp","balancerTag":"auto",
			 "domain":["domain:EXAMPLE.org.","full:App.EXAMPLE.org","domain:app.example.org","full:app.example.org",
			 "geosite:apps","ext:a:b","regexp:.*","keyword:x","example.org","domain:*.example.org","full:host.local","full:tskey-synthetic.example.org"]},
			{"outboundTag":"pool-1","network":"udp, tcp","ip":["8.8.8.8","8.8.8.8/32","1.1.1.0/24","1.1.1.3/24","0.0.0.0/0","8.0.0.0/8",
			 "100.64.0.1","127.0.0.1","10.0.0.0/24","203.0.113.1","192.168.1.0/24","::1","geoip:local","ext:file:tag"]}
		]
	}}`)
	want := []string{"1.1.1.0/24", "8.8.8.8/32", "app.example.org", "example.org"}
	for range 3 {
		got, err := readXkeenImport(dir)
		if err != nil || !slices.Equal(got.Entries, want) || got.Apex != 1 || got.Rules != 4 || got.Skipped != 20 {
			t.Fatalf("unexpected import %+v, %v", got, err)
		}
		data, err := json.Marshal(got)
		if err != nil || strings.Contains(string(data), "secret") || strings.Contains(string(data), "pool-") {
			t.Fatal("returned configuration details")
		}
	}
}

func TestXkeenImportOrderAndScope(t *testing.T) {
	dir := xkeenTestDir(t, `{"routing":{"rules":[
		{"domain":["full:early.example.com"],"outboundTag":"pool-1"},
		{"domain":["domain:example.com","full:single.example.org"],"outboundTag":"deny"},
		{"ip":["1.1.1.5","8.8.0.0/16"],"outboundTag":"local"},
		{"inboundTag":["tproxy"],"domain":["full:conditional.example.org"],"outboundTag":"local"},
		{"domain":["full:early.example.com","domain:example.com","full:other.example.com","full:notexample.com","full:single.example.org",
		 "full:sub.single.example.org","full:conditional.example.org"],"outboundTag":"pool-1"},
		{"ip":["1.1.1.0/24","1.1.1.5","1.1.1.6","8.8.8.8"],"outboundTag":"pool-1"},
		{"inboundTag":["redirect"],"domain":["full:one.example.org"],"outboundTag":"pool-1"},
		{"network":"tcp","domain":["full:two.example.org"],"outboundTag":"pool-1"},
		{"protocol":["http"],"domain":["full:three.example.org"],"outboundTag":"pool-1"},
		{"port":"443","domain":["full:four.example.org"],"outboundTag":"pool-1"},
		{"ip":["9.9.9.9"],"domain":["full:five.example.org"],"outboundTag":"pool-1"},
		{"unknown":true,"domain":["full:six.example.org"],"outboundTag":"pool-1"},
		{"network":"tcp,udp","outboundTag":"local"},
		{"ip":["9.9.9.10"],"outboundTag":"pool-1"}
	]}}`)
	got, err := readXkeenImport(dir)
	if err != nil || !slices.Equal(got.Entries, []string{"1.1.1.6/32", "early.example.com", "notexample.com", "sub.single.example.org"}) {
		t.Fatalf("priority lost %+v %v", got, err)
	}
}

func TestXkeenImportBalance(t *testing.T) {
	dir := xkeenTestDir(t, `{"routing":{"balancers":[
		{"tag":"valid","selector":["pool-","mix"],"fallbackTag":"pool-1"},
		{"tag":"healthy","selector":["pool-"],"strategy":{"type":"leastPing"},"fallbackTag":"pool-1"},
		{"tag":"unresolved","selector":["pool-","absent"]},
		{"tag":"bad","selector":["pool-"],"fallbackTag":"local"},
		{"tag":"missingFallback","selector":["pool-"],"strategy":{"type":"leastLoad"}},
		{"tag":"unknown","selector":["pool-"],"strategy":{"type":"other"}},
		{"tag":"empty","selector":[]}
	],"rules":[
		{"ip":["8.8.8.1"],"balancerTag":"valid"},
		{"ip":["8.8.8.2"],"balancerTag":"healthy"},
		{"ip":["8.8.8.3"],"balancerTag":"unresolved"},
		{"ip":["8.8.8.4"],"balancerTag":"bad"},
		{"ip":["8.8.8.5"],"balancerTag":"missingFallback"},
		{"ip":["8.8.8.6"],"balancerTag":"empty"},
		{"ip":["8.8.8.7"],"balancerTag":"unknown"},
		{"ip":["8.8.8.8"],"outboundTag":"loop"},
		{"ip":["8.8.8.9"],"outboundTag":"unknown"},
		{"ip":["8.8.8.10"],"outboundTag":"absent"},
		{"ip":["8.8.8.11"],"outboundTag":"local","balancerTag":"healthy"},
		{"ip":["8.8.8.12"],"balancerTag":"missing"}
	]}}`)
	got, err := readXkeenImport(dir)
	if err != nil || !slices.Equal(got.Entries, []string{"8.8.8.2/32"}) || got.Skipped != 11 {
		t.Fatalf("unsafe selector or fallback %+v %v", got, err)
	}
}

func TestXkeenImportLoopback(t *testing.T) {
	const n = 6
	out := []string{
		`{"tag":"local","protocol":"freedom"}`,
		`{"tag":"node-a","protocol":"vless"}`,
		`{"tag":"stop","protocol":"blackhole"}`,
	}
	rules := []string{
		`{"domain":["full:skip.example.org"],"outboundTag":"local"}`,
		`{"domain":["full:skip2.example.org"],"port":"443","network":"tcp","outboundTag":"local"}`,
		`{"ip":["8.8.8.8"],"port":"443","network":"tcp","outboundTag":"local"}`,
	}
	var balances []string
	for i := 0; i <= n; i++ {
		fallback := "stop"
		if i < n {
			fallback = fmt.Sprintf("loop%d", i)
			out = append(out, fmt.Sprintf(`{"tag":"%s","protocol":"loopback","settings":{"inboundTag":"failover%d"}}`, fallback, i))
			rules = append(rules, fmt.Sprintf(`{"type":"field","inboundTag":["failover%d"],"ruleTag":"hop","balancerTag":"pool%d"}`, i, i+1))
		}
		balances = append(balances, fmt.Sprintf(`{"tag":"pool%d","selector":["node-"],"strategy":{"type":"leastPing"},"fallbackTag":"%s"}`, i, fallback))
	}
	rules = append(rules,
		`{"inboundTag":["redirect","tproxy"],"network":"tcp,udp","domain":["full:skip.example.org","full:skip2.example.org","domain:ok.example.org"],"balancerTag":"pool0"}`,
		`{"inboundTag":["redirect","tproxy"],"ip":["8.8.8.8","1.1.1.1"],"balancerTag":"pool0"}`,
		`{"outboundTag":"loop0","ip":["9.9.9.9"]}`,
		`{"outboundTag":"stop","ip":["9.9.9.10"]}`,
	)
	outputs := `{"outbounds":[` + strings.Join(out, ",") + `]}`
	routing := `{"routing":{"balancers":[` + strings.Join(balances, ",") + `],"rules":[` + strings.Join(rules, ",") + `]}}`
	for _, tt := range []struct {
		name, from, to string
		ok             bool
	}{
		{"six hops to blackhole", "", "", true},
		{"six hops to proxy", `"fallbackTag":"stop"`, `"fallbackTag":"node-a"`, true},
		{"direct terminal", `"fallbackTag":"stop"`, `"fallbackTag":"local"`, false},
		{"unknown terminal", `"fallbackTag":"stop"`, `"fallbackTag":"absent"`, false},
		{"cycle", `"fallbackTag":"stop"`, `"fallbackTag":"loop2"`, false},
		{"intermediate freedom", `"fallbackTag":"loop4"`, `"fallbackTag":"local"`, false},
		{"missing handoff", `"inboundTag":"failover2"`, `"inboundTag":"unknown"`, false},
		{"conditional handoff", `"inboundTag":["failover2"]`, `"inboundTag":["failover2"],"port":"80"`, false},
		{"conditional competitor", rules[5], rules[5] + `,{"inboundTag":["failover2"],"outboundTag":"local","port":53}`, false},
		{"duplicate handoff", rules[5], rules[5] + "," + rules[5], false},
		{"real input collision", "failover2", "socks", false},
		{"catch-all before handoff", rules[5], `{"network":"tcp,udp","outboundTag":"local"},` + rules[5], false},
		{"mixed selector", `"tag":"pool4","selector":["node-"]`, `"tag":"pool4","selector":["node-","local"]`, false},
		{"blackhole selector", `"tag":"pool4","selector":["node-"]`, `"tag":"pool4","selector":["stop"]`, false},
		{"loopback selector", `"tag":"pool4","selector":["node-"]`, `"tag":"pool4","selector":["loop0"]`, false},
		{"duplicate fallback", out[2], out[2] + "," + out[2], false},
		{"duplicate balancer", balances[3], balances[3] + "," + balances[3], false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := xkeenTestDir(t, strings.ReplaceAll(routing, tt.from, tt.to))
			xkeenTestFile(t, dir, "04_outbounds.json", strings.ReplaceAll(outputs, tt.from, tt.to))
			got, err := readXkeenImport(dir)
			var want []string
			if tt.ok {
				want = []string{"1.1.1.1/32", "ok.example.org"}
			}
			if err != nil || !slices.Equal(got.Entries, want) {
				t.Fatalf("unexpected chain approval %+v %v", got, err)
			}
		})
	}
}

func TestXkeenImportIPExclusions(t *testing.T) {
	// Compare the index with a linear reference for partially overlapping
	// ranges and successively wider exclusions in the same /24.
	excluded := xkeenExclusions{}
	var reference []netip.Prefix
	for _, s := range []string{"1.1.1.6/32", "1.1.1.151/32", "1.1.1.0/28", "8.0.0.0/8", "1.1.1.0/24", "0.0.0.0/0"} {
		p := netip.MustParsePrefix(s)
		excluded.add(p)
		reference = append(reference, p)
		for _, ip := range []string{"1.1.1.0", "1.1.1.6", "1.1.1.7", "1.1.1.16", "1.1.1.151", "1.1.1.222", "8.8.8.8", "9.9.9.9"} {
			for bits := 24; bits <= 32; bits++ {
				q := netip.PrefixFrom(netip.MustParseAddr(ip), bits).Masked()
				if excluded.overlaps(q) != slices.ContainsFunc(reference, q.Overlaps) {
					t.Fatalf("incorrect exclusion for %v after %v", q, reference)
				}
			}
		}
	}
}

func TestXkeenImportOnlyOrdinaryProxyTargets(t *testing.T) {
	dir := xkeenTestDir(t, `{"routing":{"rules":[
		{"domain":["full:bad.example.org"],"outboundTag":"mix"},
		{"domain":["full: good.example.org","full:good.example.org ","full:plain.example.org"],"outboundTag":"pool-1"},
		{"domain":["full:skipped.example.org"],"inboundTag":["socks","xk_policy_redirect","force-proxy-tproxy"],"outboundTag":"pool-1"},
		{"domain":["full:both.example.org"],"inboundTag":["tproxy","socks","redirect"],"outboundTag":"pool-2"}
	]}}`)
	xkeenTestFile(t, dir, "04_outbounds.json", strings.Replace(xkeenTestOut, `"mix-free"`, `"mix"`, 1))
	got, err := readXkeenImport(dir)
	if err != nil || !slices.Equal(got.Entries, []string{"both.example.org", "plain.example.org"}) {
		t.Fatalf("incorrect input/output matching %+v %v", got, err)
	}
}

func TestXkeenImportReadsOnlyCompleteConfig(t *testing.T) {
	for _, invalid := range []struct{ file, text string }{
		{"03_inbounds.json", strings.Replace(xkeenTestIn, `"redirect"`, `"missing"`, 1)},
		{"03_inbounds.json", strings.Replace(xkeenTestIn, `"tunnel"`, `"socks"`, 1)},
		{"03_inbounds.json", strings.Replace(xkeenTestIn, `"udp"`, `"tcp"`, 1)},
		{"03_inbounds.json", strings.Replace(xkeenTestIn, "true", "false", 1)},
		{"04_outbounds.json", `{"outbounds":[]}`},
		{"04_outbounds.json", `{"secret-sentinel": 1} /*`},
		{"05_routing.json", `{"routing":{}}`},
		{"05_routing.json", `{"routing":{"rules":[{"outboundTag":"pool-1","domain":["full:good.example.org",null]}]}}`},
		{"05_routing.json", `{"routing":{"rules":[null]}}`},
		{"05_routing.json", strings.Repeat(" ", 1<<20+1)},
	} {
		dir := xkeenTestDir(t, `{"routing":{"rules":[]}}`)
		xkeenTestFile(t, dir, invalid.file, invalid.text)
		if got, err := readXkeenImport(dir); err == nil || err.Error() != xkeenImportInvalid || len(got.Entries) != 0 {
			t.Fatalf("should reject invalid config %s", invalid.file)
		}
	}
	dir := t.TempDir()
	if _, err := readXkeenImport(dir); err == nil {
		t.Fatal("missing files accepted")
	}
}

func TestXkeenImportNoSymlinks(t *testing.T) {
	dir := t.TempDir()
	xkeenTestFile(t, dir, "03_inbounds.json", xkeenTestIn)
	xkeenTestFile(t, dir, "04_outbounds.json", xkeenTestOut)
	xkeenTestFile(t, dir, "other.json", `{"routing":{"rules":[]}}`)
	if err := os.Symlink("other.json", filepath.Join(dir, "05_routing.json")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, err := readXkeenImport(dir); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestXkeenImportLimit(t *testing.T) {
	domains := make([]string, 513)
	for i := range domains {
		domains[i] = fmt.Sprintf(`"full:a%d.example.org"`, i)
	}
	for _, n := range []int{512, 513} {
		dir := xkeenTestDir(t, `{"routing":{"rules":[{"outboundTag":"pool-1","domain":[`+strings.Join(domains[:n], ",")+`]}]}}`)
		got, err := readXkeenImport(dir)
		if n == 512 && (err != nil || len(got.Entries) != 512) || n == 513 && (err == nil || err.Error() != xkeenImportLimit || len(got.Entries) != 0) {
			t.Fatalf("partial or excessive import %d, got %d entries, %v", n, len(got.Entries), err)
		}
	}
}
