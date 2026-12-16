package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestRouterClientsRequiresLogin(t *testing.T) {
	app := testPanel(t)
	if code := panelRequest(app, "GET", "/api/router-clients", nil, nil, "").Code; code != 401 {
		t.Fatal(code)
	}
}

// Right-aligned NDMC separators and names are deliberately different at
// each level. The second host has no lease or attached interface.
const routerClientsFixture = `
             host:
                  mac: 02:00:00:00:00:0A
                  via: 02:00:00:00:00:FF
                   ip: 192.0.2.1
             hostname: host-a
                 name: Ноутбук
            interface:
                       id: Bridge2
                     name: Home
              description: Дом
                 dhcp:
                  expires: 3600
           registered: yes
               policy: Policy1
             priority: 6
               active: yes
              rxbytes: 0
              txbytes: 4294967299
                 link: up
                speed: 2500
                 port: 0
        traffic-shape:
                       rx: 100
                       tx: 50
             host:
                  mac: 02:00:00:00:00:0b
                 name: Планшет
           registered: yes
               policy:
             priority: 0
               active: no
                 link: down
             host:
                  mac: 02:00:00:00:00:0c
                   ip: 192.0.2.2
             hostname: host-c
            interface:
                       id: Bridge3
                     name: Guest
           registered: no
               policy:
               active: yes
                 ssid: PRIVATE-SSID
                   ap: PRIVATE-AP
               txrate: 866.5
                 rssi: -66
`

func TestRouterClientsInventory(t *testing.T) {
	rows, err := parseRouterClients(strings.ReplaceAll(routerClientsFixture, "\n", "\r\n"))
	if err != nil || len(rows) != 3 {
		t.Fatalf("expected all three clients, got %d: %v", len(rows), err)
	}
	a, b, c := rows[0], rows[1], rows[2]
	if a.MAC != "02:00:00:00:00:0a" || a.IP != "192.0.2.1" || a.Name != "Ноутбук" || a.Bridge != "br2" || a.Segment != "Дом" || !a.Registered || !a.Online || a.Policy != "Policy1" || a.Priority == nil || *a.Priority != 6 {
		t.Fatal("wired client identification")
	}
	if a.Connection != "Ethernet" || a.Port == nil || *a.Port != 0 || a.SpeedMbps == nil || *a.SpeedMbps != 2500 || a.RXBytes == nil || *a.RXBytes != 0 || a.TXBytes == nil || *a.TXBytes != 4294967299 {
		t.Fatal("link rate and traffic counters")
	}
	if b.Name != "Планшет" || !b.Registered || b.Online || b.Bridge != "" || b.IP != "" || b.Policy != "" || b.Priority == nil || *b.Priority != 0 {
		t.Fatal("offline client must not inherit fields from another client")
	}
	if c.Registered || !c.Online || c.Name != "host-c" || c.Segment != "Guest" || c.Connection != "Wi-Fi" || c.TXRateMbps == nil || *c.TXRateMbps != 866.5 || c.RSSI == nil || *c.RSSI != -66 {
		t.Fatal("guest client without registration")
	}
	body, err := json.Marshal(rows)
	if err != nil || strings.Contains(string(body), "PRIVATE") || strings.Contains(string(body), "00:FF") || strings.Count(string(body), `"rx_bytes"`) != 1 {
		t.Fatal("exposed extra fields or lost a zero counter")
	}
	if strings.Count(string(body), `"port":`) != 1 || !strings.Contains(string(body), `"port":0`) {
		t.Fatal("Ethernet port zero must survive JSON without adding ports to unrelated rows")
	}
}

func TestRouterClientNDMCColumns(t *testing.T) {
	// Host fields align at column 21, interface fields at 25. The long
	// description key starts to the left of interface's colon.
	const sample = `             host:
                  mac: 02:00:00:00:01:0a
                  via: 02:00:00:00:01:0a
                   ip: 192.0.2.7
                  ip6:
             hostname: test-wifi
                 name:
         mws-backhaul: no
            interface:
                       id: Bridge12
                     name: Guest
              description: Гостевой сегмент
                 dhcp:
                  expires: 3600
           registered: no
               access: permit
             schedule:
               policy: Policy3
             priority: 6
               active: yes
              rxbytes: 123456789
              txbytes: 9876543
                 link: up
                 port: WiFi0
               uptime: 12
        traffic-shape:
                       rx: 100
                       tx: 50
                     mode: off
                 schedule:
                 ssid: PRIVATE
                   ap: PRIVATE
               txrate: 866
                 rssi: -65
             security: `
	for raw, expected := range map[string]string{
		"wpa2-psk": "WPA2", "wpa3-psk": "WPA3", "WPA3-SAE": "WPA3",
		"wpa2-psk PRIVATE": "", "wpa3-something": "", "": "",
	} {
		rows, err := parseRouterClients(sample + raw + "\n")
		if err != nil || len(rows) != 1 {
			t.Fatal("expected a single wireless client")
		}
		row := rows[0]
		if row.Name != "test-wifi" || row.Bridge != "br12" || row.Segment != "Гостевой сегмент" || !row.Online || row.Policy != "Policy3" {
			t.Fatal("nested fields displaced a host or segment label")
		}
		if row.Security != expected || row.Port != nil || row.Connection != "Wi-Fi" {
			t.Fatal("wireless protocol or Ethernet port classification")
		}
		body, err := json.Marshal(row)
		if err != nil || strings.Contains(string(body), "PRIVATE") || strings.Contains(string(body), `"security":`) != (expected != "") ||
			!strings.Contains(string(body), `"rx_bytes":123456789`) || !strings.Contains(string(body), `"tx_bytes":9876543`) {
			t.Fatal("counter directions or optional Wi-Fi fields changed in JSON")
		}
	}
}

func TestRouterClientFallbacks(t *testing.T) {
	text := `host:
    mac: 02:00:00:00:01:01
    ip: 0.0.0.0
    interface:
        id: SomeTunnel
        name: Lab
    active: no
    rxbytes: -1
    txbytes: unknown
    speed: NaN
    txrate: +Inf
    rssi: 65
host:
    mac: 02:00:00:00:01:02
    ip: 192.0.2.5
    registered: no
    port: WiFi0
host:
    mac: invalid
`
	rows, err := parseRouterClients(text)
	if err != nil || len(rows) != 2 {
		t.Fatal("failed to isolate malformed record")
	}
	a, b := rows[0], rows[1]
	if b.Connection != "Wi-Fi" || b.TXRateMbps != nil {
		t.Fatal("wireless client with no link rate")
	}
	if a.Name != a.MAC || a.IP != "" || a.Segment != "Lab" || a.Bridge != "" || a.RXBytes != nil || a.TXBytes != nil || a.SpeedMbps != nil || a.TXRateMbps != nil || a.RSSI != nil || b.Name != "192.0.2.5" {
		t.Fatal("fallback values and missing fields")
	}
	if label := routerClientLabel("x\u202e\n" + strings.Repeat("Я", 90)); len([]rune(label)) > 80 || strings.ContainsAny(label, "\u202e\n") {
		t.Fatal("unsafe or unbounded label")
	}
}

func TestRouterClientsBounds(t *testing.T) {
	rows, err := parseRouterClients("")
	if err != nil || rows == nil || len(rows) != 0 {
		t.Fatal("expected JSON array on empty hotspot")
	}
	for _, input := range []string{"error[1]: PRIVATE", strings.Repeat("x", maxHotspotOutput+1), strings.Repeat("host:\n    mac: 02:00:00:00:00:01\n", maxRouterClients+1)} {
		if _, err := parseRouterClients(input); err == nil || strings.Contains(err.Error(), "PRIVATE") {
			t.Fatal("failed to reject excess or invalid output safely")
		}
	}
	var out hotspotOutput
	if _, err := out.Write(make([]byte, maxHotspotOutput+1)); err == nil || out.text.Len() != 0 {
		t.Fatal("unbounded ndmc output")
	}
}

func TestRouterClientsPolicyLabels(t *testing.T) {
	calls := 0
	lookup := func() (M, error) {
		calls++
		return M{"Policy1": M{"description": "Office"}}, nil
	}
	rows := []routerClient{{}, {Policy: "Policy1"}, {Policy: "Policy2"}}
	routerClientPolicies(rows[:1], lookup)
	if calls != 0 {
		t.Fatal("queried RCI for default policy")
	}
	routerClientPolicies(rows, func() (M, error) { return nil, errors.New("offline") })
	if rows[1].Policy != "Policy1" {
		t.Fatal("policy ID lost when RCI offline")
	}
	routerClientPolicies(rows, lookup)
	if calls != 1 || rows[1].Policy != "Office" || rows[2].Policy != "Policy2" {
		t.Fatal("expected one optional lookup and ID fallback")
	}
}
