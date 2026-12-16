package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// A client outside the current Tailscale access policy can still be registered
// on this router. A saved LAN policy is a second, explicit source of identity.
// ARP is only used to reject conflicts: a sleeping PC normally has no entry.
type wakeHost struct {
	mac, ip, name, bridge string
	registered, active    string
}
type wakeBridge struct {
	iface   net.Interface
	subnets []netip.Prefix
}

type wakeTarget struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	IP           string `json:"ip"`
	MAC          string `json:"mac"`
	Bridge       string `json:"bridge"`
	State        string `json:"state"`
	ManualBridge bool   `json:"manual_bridge,omitempty"`
	Subnet       string `json:"subnet"`
	Identity     string `json:"identity"`
	index        int
}

func validWakeMAC(mac string) net.HardwareAddr {
	addr, err := net.ParseMAC(mac)
	if err != nil || len(addr) != 6 || addr[0]&1 != 0 || addr.String() == "00:00:00:00:00:00" || addr.String() != mac {
		return nil
	}
	return addr
}

func wakePacket(mac string) ([]byte, bool) {
	addr := validWakeMAC(mac)
	if addr == nil {
		return nil, false
	}
	buf := make([]byte, 6+16*len(addr))
	for i := range 6 {
		buf[i] = 0xff
	}
	for i := 6; i < len(buf); i += len(addr) {
		copy(buf[i:], addr)
	}
	return buf, true
}

func wakeBridgeReady(i net.Interface) bool {
	want := net.FlagUp | net.FlagBroadcast
	id, err := strconv.Atoi(strings.TrimPrefix(i.Name, "br"))
	return err == nil && id >= 0 && id <= 999 && i.Name == "br"+strconv.Itoa(id) && i.Index > 0 &&
		validWakeMAC(i.HardwareAddr.String()) != nil && i.Flags&want == want && i.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0
}

func wakeHostAddress(ip netip.Addr, p netip.Prefix) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.As4()[0] == 0 || !p.Contains(ip) || p.Bits() == 0 || p.Bits() >= 31 || p.Masked().Addr() == ip {
		return false
	}
	v := ip.As4()
	mask := ^uint32(0) >> p.Bits()
	return binary.BigEndian.Uint32(v[:])&mask != mask
}

// Bind the reviewed choice to the displayed LAN prefixes so a changed
// subnet cannot silently reuse an earlier plan.
func wakeNetworks(br wakeBridge) string {
	var networks []string
	for _, p := range br.subnets {
		if wakeHostAddress(p.Addr(), p) {
			networks = append(networks, p.Masked().String())
		}
	}
	sort.Strings(networks)
	return strings.Join(slices.Compact(networks), ", ")
}

// If a previous address is present on two bridges, never guess which LAN to use.
// Also reject the router itself and network/broadcast addresses.
func wakeSegment(ip netip.Addr, bridges map[string]wakeBridge) (wakeBridge, bool) {
	var match wakeBridge
	for _, br := range bridges {
		for _, p := range br.subnets {
			if !p.Contains(ip) {
				continue
			}
			if p.Addr() == ip || !wakeHostAddress(ip, p) || !wakeHostAddress(p.Addr(), p) {
				return match, false
			}
			if match.iface.Name != "" && match.iface.Name != br.iface.Name {
				return match, false
			}
			match = br
		}
	}
	return match, wakeBridgeReady(match.iface)
}

func wakeChoice(h wakeHost, br wakeBridge, networks string, manual bool) wakeTarget {
	t := wakeTarget{Name: h.name, IP: h.ip, MAC: h.mac, Bridge: br.iface.Name, Subnet: networks, ManualBridge: manual, State: "saved", index: br.iface.Index}
	switch h.active {
	case "yes":
		t.State = "online"
	case "no":
		t.State = "offline"
	}
	if t.Name == "" {
		t.Name = t.IP
	}
	if t.Name == "" {
		t.Name = t.MAC
	}
	// Identity is for status checks only. The same adapter may acquire an
	// address and hostname after waking. Sending always requires the exact ID.
	key := strings.Join([]string{t.MAC, t.Bridge, br.iface.HardwareAddr.String()}, "\x00")
	identity := sha256.Sum256(binary.BigEndian.AppendUint64([]byte(key), uint64(t.index)))
	t.Identity = hex.EncodeToString(identity[:])
	choice := strings.Join([]string{t.Identity, t.IP, t.Subnet, strconv.FormatBool(manual), t.Name}, "\x00")
	id := sha256.Sum256([]byte(choice))
	t.ID = hex.EncodeToString(id[:])
	return t
}

func wakeTargets(hotspot, saved, neighbors []wakeHost, bridges map[string]wakeBridge) []wakeTarget {
	out := []wakeTarget{}
	known := map[string]wakeHost{}
	blocked := map[string]bool{}
	segments := map[string]string{}
	for name, br := range bridges {
		blocked[br.iface.HardwareAddr.String()] = true
		if name == br.iface.Name && wakeBridgeReady(br.iface) {
			if networks := wakeNetworks(br); networks != "" {
				segments[name] = networks
			}
		}
	}
	for _, h := range saved {
		if _, duplicate := known[h.mac]; duplicate || h.bridge == "" || h.ip == "" || h.ip == "0.0.0.0" {
			blocked[h.mac] = true
		}
		known[h.mac] = h
	}
	seen := map[string]bool{}
	for _, h := range hotspot {
		if seen[h.mac] {
			blocked[h.mac] = true
		}
		seen[h.mac] = true
		old, saved := known[h.mac]
		if !saved && h.registered != "yes" {
			blocked[h.mac] = true
		}
		if h.active != "no" && h.active != "yes" {
			blocked[h.mac] = true
		}
		if h.ip == "0.0.0.0" {
			h.ip = ""
		}
		if saved {
			if h.ip == "" {
				h.ip = old.ip
			}
			if h.ip != old.ip || (h.bridge != "" && h.bridge != old.bridge) {
				blocked[h.mac] = true
			}
			h.bridge = old.bridge
		}
		known[h.mac] = h
	}
	owners := map[string]string{}
	for mac, h := range known {
		if h.ip == "" {
			continue
		}
		if other, exists := owners[h.ip]; exists && other != mac {
			blocked[other], blocked[mac] = true, true
		}
		owners[h.ip] = mac
	}
	for _, n := range neighbors {
		if mac, exists := owners[n.ip]; exists && mac != n.mac {
			blocked[mac] = true
		}
		if h, exists := known[n.mac]; exists {
			if h.ip == "" || n.ip != h.ip || n.bridge != h.bridge && h.bridge != "" {
				blocked[n.mac] = true
			}
			h.bridge = n.bridge
			known[n.mac] = h
		}
	}
	for mac, h := range known {
		if blocked[mac] || validWakeMAC(mac) == nil {
			continue
		}
		if h.ip == "" {
			// A registered offline NIC can outlive its DHCP lease. No ARP entry,
			// duplicate, conflicting saved binding, or unsupported VLAN is allowed.
			if h.registered != "yes" || h.active != "no" {
				continue
			}
			for name, networks := range segments {
				if h.bridge == "" || h.bridge == name {
					out = append(out, wakeChoice(h, bridges[name], networks, h.bridge == ""))
				}
			}
			continue
		}
		// An invalid, foreign or conflicting IP must never fall back to manual L2.
		ip, _ := netip.ParseAddr(h.ip)
		br, ok := wakeSegment(ip, bridges)
		if ok && (h.bridge == "" || h.bridge == br.iface.Name) && segments[br.iface.Name] != "" {
			out = append(out, wakeChoice(h, br, segments[br.iface.Name], false))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.State == "online") != (b.State == "online") {
			return a.State != "online"
		}
		if a.MAC == b.MAC {
			return a.Bridge < b.Bridge
		}
		if a.Name == b.Name {
			return a.MAC < b.MAC
		}
		return a.Name < b.Name
	})
	return out
}
