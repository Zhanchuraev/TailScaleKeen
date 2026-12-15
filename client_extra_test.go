package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClientToolInputs(t *testing.T) {
	// Invalid requests must return before accessing any daemon or executing a process.
	for _, q := range []M{
		{}, {"kind": "exit"}, {"kind": "ping", "id": "n1", "target": "100.64.0.12"},
		{"kind": "suggest", "target": "100.64.0.12"}, {"kind": "dns", "command": "--all"},
		{"kind": "icmp", "id": 123, "target": "100.64.0.12"}, {"kind": "summary", "id": "n1"},
		{"kind": "a", "id": "n1", "target": "x", "name": "example.com"},
	} {
		if _, err := new(Service).clientTools(q); err == nil {
			t.Errorf("accepted %v", q)
		}
	}
}

func TestClientToolPeerAndRecommendation(t *testing.T) {
	p := M{"ID": "n1", "TailscaleIPs": []any{"100.64.0.12", "fd7a:115c:a1e0::12"}, "AllowedIPs": []string{"192.0.2.0/24"}, "Online": true, "ExitNodeOption": true}
	peers := map[string]M{"nodekey": p}
	for _, a := range strList(p["TailscaleIPs"]) {
		if clientPeer(peers, "n1", a) == nil {
			t.Fatal("valid address", a)
		}
	}
	for _, a := range []string{"127.0.0.1", "--help", "192.0.2.1", "192.0.2.0/24", "100.64.0.120", "fd7a:115c:a1e0::12%lo", "n1"} {
		if clientPeer(peers, "n1", a) != nil {
			t.Error("allowed unknown target", a)
		}
	}
	if clientPeer(peers, "n2", "100.64.0.12") != nil {
		t.Fatal("allowed a reassigned IP")
	}
	if clientSuggestion(peers, "n1")["id"] != "n1" {
		t.Fatal("expected online exit node")
	}
	for _, id := range []string{"n2", ""} {
		if clientSuggestion(peers, id)["state"] != "no-suggestion" {
			t.Fatal("accepted unknown suggestion")
		}
	}
	for _, k := range []string{"ExitNodeOption", "Online"} {
		p[k] = false
		if clientSuggestion(peers, "n1")["state"] != "no-suggestion" {
			t.Fatal("accepted disabled suggestion")
		}
		p[k] = true
	}
}

func TestClientToolPong(t *testing.T) {
	seconds := 0.012
	p := clientPong{IP: "100.64.0.12", LatencySeconds: &seconds}
	r := p.summary(p.IP)
	if r["ms"] != float64(12) || r["path"] != nil {
		t.Fatal("TSMP must not imply direct connectivity", r)
	}
	p.Endpoint = "192.0.2.1:4141"
	if p.summary(p.IP)["path"] != "direct" {
		t.Fatal("direct")
	}
	p.DERPRegionID = 999
	if p.summary(p.IP)["path"] != "derp" {
		t.Fatal("DERP")
	}
	p.PeerRelay = "private"
	if p.summary(p.IP)["path"] != "relay" {
		t.Fatal("peer relay")
	}
	if p.summary("100.64.0.10")["state"] != "no-reply" {
		t.Fatal("unrelated response")
	}
	p.Err = "unexpected message"
	if p.summary(p.IP)["state"] != "no-reply" {
		t.Fatal("daemon error")
	}
	p.Err = ""
	p.LatencySeconds = nil
	if p.summary(p.IP)["state"] != "no-reply" {
		t.Fatal("partial data")
	}
}

func TestClientToolDNSName(t *testing.T) {
	tailnet := M{"MagicDNSEnabled": true, "MagicDNSSuffix": "Example.net"}
	if clientDNSName(M{"DNSName": "One.Example.net."}, tailnet) != "one.example.net" {
		t.Fatal("valid host rejected")
	}
	for _, name := range []string{"--help.example.net", "a.bexample.net", "example.net", "a...example.net", "a.example.net.attacker.org", "a-;rm.example.net", "a\\n.example.net", strings.Repeat("x", 64) + ".example.net"} {
		if clientDNSName(M{"DNSName": name}, tailnet) != "" {
			t.Fatal("unsafe name", name)
		}
	}
	tailnet["MagicDNSEnabled"] = false
	if clientDNSName(M{"DNSName": "one.example.net."}, tailnet) != "" {
		t.Fatal("no MagicDNS")
	}
}

func TestClientToolDNSAnswers(t *testing.T) {
	host := "one.example.net"
	resp := []byte(`{
		"Name":"one.example.net.", "QueryType":"A", "ResponseCode":"RCodeSuccess",
		"Answers":[
			{"Class":"ClassINET", "Type":"TypeA", "Name":"one.example.net.", "TTL":600, "Body":"100.64.0.12"},
			{"Class":"ClassINET", "Type":"TypeA", "Name":"unrelated.example.net.", "TTL":120, "Body":"192.0.2.1"}
		]
	}`)
	for _, match := range []bool{false, true} {
		expected := []string{"fd7a:115c:a1e0::12"}
		if match {
			expected = append(expected, "100.64.0.12")
		}
		r := clientDNSAnswer(resp, host, "A", expected)
		if r["matches"] != match || r["ttl"] != uint32(600) || len(strList(r["answers"])) != 1 {
			t.Fatal(r)
		}
	}
	if clientDNSAnswer(resp, host, "AAAA", nil)["state"] != "unsupported" {
		t.Fatal("wrong query")
	}
	if clientDNSAnswer(resp, "other.example.net", "A", nil)["state"] != "unsupported" {
		t.Fatal("wrong host")
	}
	for code, want := range map[string]string{"RCodeNameError": "not-found", "RCodeSuccess": "empty", "RCodeServerFailure": "failed"} {
		resp, _ := json.Marshal(M{"QueryType": "AAAA", "Name": host, "ResponseCode": code})
		if r := clientDNSAnswer(resp, host, "AAAA", nil); r["state"] != want {
			t.Fatal(r)
		}
	}
}

func TestClientToolDNSPrivacy(t *testing.T) {
	b, _ := json.Marshal(M{
		"TailscaleDNS": false, "CurrentTailnet": M{"MagicDNSEnabled": true, "SelfDNSName": "router.example.net."},
		"Resolvers":      []M{{"Addr": "100.64.0.1"}, {"Addr": "https://SECRET@dns.example.net:443/private/SECRET?k=SECRET"}, {"Addr": "https://bad host/SECRET"}},
		"SystemDNS":      M{"Nameservers": []string{"1.1.1.1:53"}},
		"SystemDNSError": "SECRET", "ExtraRecords": []M{{"Value": "SECRET"}},
		"SplitDNSRoutes": M{"internal.example.net": []M{}, "example.net": []M{{"Addr": "fd7a:115c:a1e0::12"}}},
	})
	r := clientDNSReport(b)
	result, _ := json.Marshal(r)
	if strings.Contains(string(result), "SECRET") || !strings.Contains(string(result), "dns.example.net:443") || !strings.Contains(string(result), "fd7a:115c:a1e0::12") {
		t.Fatal(string(result))
	}
	if r["accept_dns"] != false || r["magic"] != true || r["split_count"] != 2 {
		t.Fatal(r)
	}
	if clientDNSReport(nil)["state"] != "unsupported" || clientDNSReport([]byte("{}"))["state"] != "unsupported" {
		t.Fatal("unknown schema")
	}
}
