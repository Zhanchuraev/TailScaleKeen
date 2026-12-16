package main

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
)

func wakeTestBridge(name string, index int, prefix string) wakeBridge {
	return wakeBridge{
		iface:   net.Interface{Index: index, Name: name, Flags: net.FlagBroadcast | net.FlagUp, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 1, byte(index)}},
		subnets: []netip.Prefix{netip.MustParsePrefix(prefix)},
	}
}

func TestWakePacket(t *testing.T) {
	p, ok := wakePacket("02:0a:0b:00:00:04")
	if !ok || len(p) != 102 || !bytes.Equal(p[:6], bytes.Repeat([]byte{0xff}, 6)) || !bytes.Equal(p[6:], bytes.Repeat([]byte{2, 10, 11, 0, 0, 4}, 16)) {
		t.Fatal("incorrect magic packet")
	}
	for _, bad := range []string{"", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "03:aa:bb:cc:dd:ee", "02-00-00-00-00-04", "02:00:00:00:00:04:00:05", "02:00:00:00:00:04\n"} {
		if p, ok := wakePacket(bad); ok || p != nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestWakeKnownClientsAndStableIdentity(t *testing.T) {
	bridges := map[string]wakeBridge{"br0": wakeTestBridge("br0", 3, "192.0.2.1/26"), "br1": wakeTestBridge("br1", 4, "192.0.2.65/26")}
	a := wakeHost{ip: "192.0.2.4", mac: "02:00:00:00:00:04", name: "PC", registered: "yes", active: "no"}
	b := wakeHost{ip: "192.0.2.72", mac: "02:00:00:00:00:05", name: "PC", registered: "yes", active: "yes", bridge: "br1"}
	unregistered := wakeHost{ip: "192.0.2.8", mac: "02:00:00:00:00:08", registered: "no", active: "no"}
	got := wakeTargets([]wakeHost{a, b, unregistered}, nil, nil, bridges)
	if len(got) != 2 || got[0].State != "offline" || got[1].State != "online" || got[0].ID == got[1].ID || got[0].Bridge != "br0" || got[1].Bridge != "br1" {
		t.Fatal(got)
	}
	id := got[0].ID
	a.active = "yes"
	if rows := wakeTargets([]wakeHost{a}, nil, nil, bridges); len(rows) != 1 || rows[0].ID != id {
		t.Fatal("cannot track reappearance")
	}
	saved := wakeHost{ip: a.ip, mac: a.mac, bridge: "br0"}
	if rows := wakeTargets(nil, []wakeHost{saved}, nil, bridges); len(rows) != 1 || rows[0].State != "saved" {
		t.Fatal("saved client without ARP missing", rows)
	}
	a.ip = "0.0.0.0"
	if rows := wakeTargets([]wakeHost{a}, []wakeHost{saved}, nil, bridges); len(rows) != 1 || rows[0].IP != saved.ip {
		t.Fatal("lost known address", rows)
	}
}

func TestWakeRejectAmbiguousAndInvalidTargets(t *testing.T) {
	br := wakeTestBridge("br0", 3, "192.0.2.1/26")
	a := wakeHost{ip: "192.0.2.4", mac: "02:00:00:00:00:04", name: "PC", registered: "yes", active: "no"}
	b := wakeHost{ip: a.ip, mac: "02:00:00:00:00:09", registered: "no", active: "yes"}
	check := func(label string, hosts, saved, arp []wakeHost, bridge wakeBridge) {
		t.Helper()
		if rows := wakeTargets(hosts, saved, arp, map[string]wakeBridge{"br0": bridge}); len(rows) != 0 {
			t.Errorf("%s matched %v", label, rows)
		}
	}
	check("same IP", []wakeHost{a, b}, nil, nil, br)
	check("same MAC", []wakeHost{a, a}, nil, nil, br)
	check("ARP conflict", []wakeHost{a}, nil, []wakeHost{b}, br)
	check("ARP moved", []wakeHost{a}, nil, []wakeHost{{ip: a.ip, mac: a.mac, bridge: "br1"}}, br)
	check("saved address changed", []wakeHost{a}, []wakeHost{{mac: a.mac, ip: "192.0.2.5", bridge: "br0"}}, nil, br)
	check("saved VLAN changed", []wakeHost{a}, []wakeHost{{mac: a.mac, ip: a.ip, bridge: "br1"}}, nil, br)
	check("no source", nil, nil, []wakeHost{a}, br)
	for _, ip := range []string{"", "x", "0.0.0.0", "192.0.2.0", "192.0.2.1", "192.0.2.63", "192.0.2.96", "255.255.255.255", "::1"} {
		bad := a
		bad.ip = ip
		check("bad IP "+ip, []wakeHost{bad}, nil, nil, br)
	}
	if rows := wakeTargets([]wakeHost{a}, nil, nil, map[string]wakeBridge{"br0": br, "br1": wakeTestBridge("br1", 4, "192.0.2.129/24")}); len(rows) != 0 {
		t.Fatal("ambiguous segment", rows)
	}
	for _, flags := range []net.Flags{0, net.FlagUp, net.FlagBroadcast, net.FlagUp | net.FlagBroadcast | net.FlagPointToPoint} {
		down := br
		down.iface.Flags = flags
		check("bad bridge", []wakeHost{a}, nil, nil, down)
	}
	bad := a
	bad.bridge = "br1"
	check("wrong VLAN", []wakeHost{bad}, nil, nil, br)
	bad = a
	bad.mac = br.iface.HardwareAddr.String()
	check("own MAC", []wakeHost{bad}, nil, nil, br)
	bad = a
	bad.active = ""
	check("unknown status", []wakeHost{bad}, nil, nil, br)
}
