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
	for _, ip := range []string{"x", "192.0.2.0", "192.0.2.1", "192.0.2.63", "192.0.2.96", "255.255.255.255", "::1"} {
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

func TestWakeRegisteredWithoutIP(t *testing.T) {
	br0 := wakeTestBridge("br0", 3, "192.0.2.1/26")
	br1 := wakeTestBridge("br1", 4, "192.0.2.65/26")
	bridges := map[string]wakeBridge{"br0": br0, "br1": br1}
	a := wakeHost{mac: "02:00:00:00:00:04", registered: "yes", active: "no"}
	b := wakeHost{mac: "02:00:00:00:00:05", ip: "0.0.0.0", registered: "yes", active: "no"}
	known := wakeHost{mac: "02:00:00:00:00:06", registered: "yes", active: "no", bridge: "br1"}
	rows := wakeTargets([]wakeHost{a, b, known}, nil, nil, bridges)
	if len(rows) != 5 {
		t.Fatal(rows)
	}
	seen := map[string]bool{}
	for _, d := range rows {
		if d.IP != "" || d.State != "offline" || d.Name != d.MAC || len(d.ID) != 64 || len(d.Identity) != 64 || d.ID == d.Identity || seen[d.ID] || seen[d.Identity] {
			t.Fatalf("invalid choice %+v", d)
		}
		if d.MAC == known.mac {
			if d.ManualBridge || d.Bridge != "br1" {
				t.Fatal("ignored known interface", d)
			}
		} else if !d.ManualBridge {
			t.Fatal("manual choice required", d)
		}
		if d.Bridge == "br0" && d.Subnet != "192.0.2.0/26" || d.Bridge == "br1" && d.Subnet != "192.0.2.64/26" {
			t.Fatal("wrong network", d)
		}
		seen[d.ID], seen[d.Identity] = true, true
	}
	one := wakeTargets([]wakeHost{a}, nil, nil, map[string]wakeBridge{"br0": br0})
	if len(one) != 1 || !one[0].ManualBridge || one[0].ID != rows[0].ID {
		t.Fatal("a single available LAN is still a manual choice", one)
	}
	a.bridge = "br0"
	linked := wakeTargets([]wakeHost{a}, nil, nil, bridges)
	if len(linked) != 1 || linked[0].ManualBridge || linked[0].ID == one[0].ID {
		t.Fatal("binding must be reviewed again", linked)
	}
	a.ip, a.active, a.name = "192.0.2.5", "yes", "Office"
	live := wakeTargets([]wakeHost{a}, nil, nil, bridges)
	if len(live) != 1 || live[0].State != "online" || live[0].ID == one[0].ID || live[0].Identity != one[0].Identity {
		t.Fatal("cannot track later DHCP assignment", live)
	}
}

func TestWakeNoManualFallbackOnConflict(t *testing.T) {
	br := wakeTestBridge("br0", 3, "192.0.2.1/26")
	bridges := map[string]wakeBridge{"br0": br}
	a := wakeHost{mac: "02:00:00:00:00:04", registered: "yes", active: "no"}
	reject := func(h wakeHost, saved, arp []wakeHost) {
		t.Helper()
		if rows := wakeTargets([]wakeHost{h}, saved, arp, bridges); len(rows) != 0 {
			t.Fatal(rows)
		}
	}
	reject(a, nil, []wakeHost{{mac: a.mac, bridge: "br0", ip: "192.0.2.8"}})
	reject(a, []wakeHost{{mac: a.mac, bridge: "br0", ip: "192.0.2.255"}}, nil)
	reject(a, []wakeHost{{mac: a.mac, bridge: "br0", ip: "0.0.0.0"}}, nil)
	for _, mac := range []string{"", "00:00:00:00:00:00", "03:aa:bb:cc:dd:ee", br.iface.HardwareAddr.String()} {
		invalid := a
		invalid.mac = mac
		reject(invalid, nil, nil)
	}
	for _, bridge := range []string{"unsupported", "br1", "eth0", "zt0", "tailscale0"} {
		invalid := a
		invalid.bridge = bridge
		reject(invalid, nil, nil)
	}
	invalid := a
	invalid.registered = "no"
	reject(invalid, nil, nil)
	invalid = a
	invalid.active = "yes"
	reject(invalid, nil, nil)
	invalid = a
	invalid.active = ""
	reject(invalid, nil, nil)
	if rows := wakeTargets([]wakeHost{a, a}, nil, nil, bridges); len(rows) != 0 {
		t.Fatal("duplicate MAC", rows)
	}
	for _, prefix := range []string{"192.0.2.1/32", "2001:db8::1/64", "127.0.0.1/8", "169.254.1.1/24", "0.0.0.0/0", "192.0.2.255/24"} {
		bridges["br0"] = wakeTestBridge("br0", 3, prefix)
		reject(a, nil, nil)
	}
	for _, name := range []string{"zt0", "eth0", "br01", "br0.1", "brA", "tailscale0"} {
		bridges = map[string]wakeBridge{name: wakeTestBridge(name, 3, "192.0.2.1/26")}
		reject(a, nil, nil)
	}
}
