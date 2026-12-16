package main

import (
	"cmp"
	"context"
	"io"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	maxRouterClients         = 1024
	maxHotspotOutput         = 2 << 20
	routerClientsUnavailable = "Не удалось получить список клиентов Keenetic."
)

// Inventory is deliberately separate from LAN grants and Wake-on-LAN. A
// hotspot record alone is not proof that we can route to or wake the host.
type routerClient struct {
	Name       string   `json:"name"`
	IP         string   `json:"ip"`
	MAC        string   `json:"mac"`
	Bridge     string   `json:"bridge"`
	Segment    string   `json:"segment"`
	Registered bool     `json:"registered"`
	Online     bool     `json:"online"`
	Connection string   `json:"connection"`
	Port       *uint16  `json:"port,omitempty"`
	Security   string   `json:"security,omitempty"`
	RXBytes    *uint64  `json:"rx_bytes,omitempty"`
	TXBytes    *uint64  `json:"tx_bytes,omitempty"`
	SpeedMbps  *float64 `json:"speed_mbps,omitempty"`
	TXRateMbps *float64 `json:"txrate_mbps,omitempty"`
	RSSI       *int     `json:"rssi_dbm,omitempty"`
	Policy     string   `json:"policy"`
	Priority   *uint64  `json:"priority,omitempty"`
}

// Avoid buffering arbitrary ndmc output or exposing its diagnostics to the
// caller. Read the hotspot table once, with no neighbour or per-device calls.
type hotspotOutput struct{ text strings.Builder }

func (o *hotspotOutput) Write(p []byte) (int, error) {
	if len(p) > maxHotspotOutput-o.text.Len() {
		return 0, io.ErrShortWrite
	}
	return o.text.Write(p)
}

func (s *Service) routerClients() ([]routerClient, error) {
	select {
	case routerReads <- struct{}{}:
		defer func() { <-routerReads }()
	case <-time.After(2 * time.Second):
		return nil, E("Роутер занят. Повторите запрос.", 503)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ndmc", "-c", "show ip hotspot")
	cmd.WaitDelay = time.Second
	var output hotspotOutput
	cmd.Stdout = &output
	if err := cmd.Run(); err != nil {
		return nil, E(routerClientsUnavailable, 503)
	}
	rows, err := parseRouterClients(output.text.String())
	if err != nil {
		return nil, err
	}
	routerClientPolicies(rows, nativeExitPolicies)
	return rows, nil
}

// The default policy has no ID. Look up all non-default names in one local
// RCI request and keep the original IDs if the optional endpoint is absent.
func routerClientPolicies(rows []routerClient, lookup func() (M, error)) {
	var policies M
	for i := range rows {
		id := rows[i].Policy
		if id == "" {
			continue
		}
		if policies == nil {
			var err error
			policies, err = lookup()
			if err != nil || policies == nil {
				return
			}
		}
		if label := routerClientLabel(gs(gm(policies, id), "description")); label != "" {
			rows[i].Policy = label
		}
	}
}

func routerClientLabel(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, lanLabel(s)))
}

func routerClientNumber(s string) *uint64 {
	value, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return nil
	}
	return &value
}

func parseRouterClients(text string) ([]routerClient, error) {
	if len(text) > maxHotspotOutput {
		return nil, E(routerClientsUnavailable, 503)
	}
	if strings.ContainsRune(text, '\x1b') {
		text = ansiSequence.ReplaceAllString(text, "")
	}
	if cliFailure.MatchString(text) {
		return nil, E(routerClientsUnavailable, 503)
	}
	sections := wakeHostSection.Split(text, maxRouterClients+2)[1:]
	if len(sections) > maxRouterClients {
		return nil, E(routerClientsUnavailable, 503)
	}
	rows := make([]routerClient, 0, len(sections))
	for _, section := range sections {
		if row, ok := parseRouterClient(section); ok {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 && strings.TrimSpace(text) != "" {
		return nil, E(routerClientsUnavailable, 503)
	}
	return rows, nil
}

// NDMC versions align either the keys themselves or the ':' separators.
// Keep interface.name and other nested fields out of host identity.
func parseRouterClient(section string) (routerClient, bool) {
	var row routerClient
	var hostname, segmentName, group string
	var groupStart, groupColon int
	for line := range strings.SplitSeq(section, "\n") {
		left, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(left)
		start := len(left) - len(strings.TrimLeft(left, " \t"))
		value = strings.TrimSpace(value)
		if group != "" {
			if start > groupStart && len(left) != groupColon {
				if group == "interface" {
					switch key {
					case "id":
						if suffix, ok := strings.CutPrefix(value, "Bridge"); ok && lanBridgeRE.MatchString("br"+suffix) {
							row.Bridge = "br" + suffix
						}
					case "name":
						segmentName = routerClientLabel(value)
					case "description":
						row.Segment = routerClientLabel(value)
					}
				}
				continue
			}
			group = ""
		}
		if value == "" {
			group, groupStart, groupColon = key, start, len(left)
			continue
		}
		switch key {
		case "mac":
			row.MAC = strings.ToLower(value)
		case "ip":
			if a, err := netip.ParseAddr(value); err == nil && a.Is4() && a.IsGlobalUnicast() {
				row.IP = a.String()
			}
		case "name":
			row.Name = routerClientLabel(value)
		case "hostname":
			hostname = routerClientLabel(value)
		case "registered":
			row.Registered = value == "yes"
		case "active":
			row.Online = value == "yes"
		case "ssid", "ap":
			row.Connection = "Wi-Fi"
		case "port":
			if strings.HasPrefix(value, "WiFi") {
				row.Connection = "Wi-Fi"
			} else if v, err := strconv.ParseUint(value, 10, 16); err == nil && row.Connection != "Wi-Fi" {
				port := uint16(v)
				row.Port = &port
				row.Connection = "Ethernet"
			}
		case "security":
			// Only return a recognised authentication family. Never expose the
			// original value or infer a radio band from a Wi-Fi port number.
			switch strings.ToLower(value) {
			case "wpa2", "wpa2-psk", "wpa2-eap", "wpa2-enterprise":
				row.Security = "WPA2"
			case "wpa3", "wpa3-sae", "wpa3-psk", "wpa3-eap", "wpa3-enterprise":
				row.Security = "WPA3"
			}
		case "speed":
			row.SpeedMbps = routerClientSpeed(value)
			if row.SpeedMbps != nil && row.Connection == "" {
				row.Connection = "Ethernet"
			}
		case "txrate":
			row.Connection = "Wi-Fi"
			row.TXRateMbps = routerClientSpeed(value)
		case "rssi":
			if level, err := strconv.Atoi(value); err == nil && level < 0 && level >= -127 {
				row.RSSI = &level
			}
		case "rxbytes":
			row.RXBytes = routerClientNumber(value)
		case "txbytes":
			row.TXBytes = routerClientNumber(value)
		case "policy":
			if exitPolicyName.MatchString(value) {
				row.Policy = value
			}
		case "priority":
			row.Priority = routerClientNumber(value)
		}
	}
	if validWakeMAC(row.MAC) == nil {
		return routerClient{}, false
	}
	if row.Connection == "Wi-Fi" {
		row.Port = nil
		row.SpeedMbps = nil
	} else {
		row.Security = ""
	}
	row.Name = cmp.Or(row.Name, hostname, row.IP, row.MAC)
	row.Segment = cmp.Or(row.Segment, segmentName)
	return row, true
}

func routerClientSpeed(value string) *float64 {
	rate, err := strconv.ParseFloat(value, 64)
	if err == nil && rate > 0 && rate <= 100000 {
		return &rate
	}
	return nil
}
