package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"sort"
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
	ID     string `json:"id"`
	Name   string `json:"name"`
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Bridge string `json:"bridge"`
	State  string `json:"state"`
	index  int
}

func wakePacket(mac string) ([]byte, bool) {
	addr, err := net.ParseMAC(mac)
	if err != nil || len(addr) != 6 || addr[0]&1 != 0 || addr.String() == "00:00:00:00:00:00" || addr.String() != mac {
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
	return i.Index > 0 && len(i.HardwareAddr) == 6 && i.Flags&want == want && i.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0
}

// If a previous address is present on two bridges, never guess which LAN to use.
// Also reject the router itself and network/broadcast addresses.
func wakeSegment(ip netip.Addr, mac string, bridges map[string]wakeBridge) (wakeBridge, bool) {
	var match wakeBridge
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.As4()[0] == 0 {
		return match, false
	}
	for _, br := range bridges {
		if br.iface.HardwareAddr.String() == mac {
			return match, false
		}
		for _, p := range br.subnets {
			if !p.Contains(ip) {
				continue
			}
			v := ip.As4()
			mask := ^uint32(0) >> p.Bits()
			if p.Bits() == 0 || p.Bits() >= 31 || p.Addr() == ip || p.Masked().Addr() == ip || binary.BigEndian.Uint32(v[:])&mask == mask {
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

func wakeTargets(hotspot, saved, neighbors []wakeHost, bridges map[string]wakeBridge) []wakeTarget {
	out := []wakeTarget{}
	known := map[string]wakeHost{}
	blocked := map[string]bool{}
	for _, h := range saved {
		if _, duplicate := known[h.mac]; duplicate || h.bridge == "" {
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
		if saved {
			if h.ip == "" || h.ip == "0.0.0.0" {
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
			if n.ip != h.ip || n.bridge != h.bridge && h.bridge != "" {
				blocked[n.mac] = true
			}
			h.bridge = n.bridge
			known[n.mac] = h
		}
	}
	for mac, h := range known {
		if blocked[mac] {
			continue
		}
		if _, ok := wakePacket(mac); !ok {
			continue
		}
		ip, _ := netip.ParseAddr(h.ip)
		br, ok := wakeSegment(ip, mac, bridges)
		if !ok || (h.bridge != "" && h.bridge != br.iface.Name) {
			continue
		}
		state := "saved"
		if h.active == "yes" {
			state = "online"
		} else if h.active == "no" {
			state = "offline"
		}
		if h.name == "" {
			h.name = h.ip
		}
		// Online status may change while a job is running. It never grants
		// permission to send; check it separately at preview and apply.
		signature := strings.Join([]string{mac, h.ip, h.name, br.iface.Name, br.iface.HardwareAddr.String()}, "\x00")
		hash := sha256.Sum256(binary.BigEndian.AppendUint64([]byte(signature), uint64(br.iface.Index)))
		out = append(out, wakeTarget{ID: hex.EncodeToString(hash[:]), Name: h.name, IP: h.ip, MAC: mac, Bridge: br.iface.Name, State: state, index: br.iface.Index})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.State == "online") != (b.State == "online") {
			return a.State != "online"
		}
		if a.Name == b.Name {
			return a.MAC < b.MAC
		}
		return a.Name < b.Name
	})
	return out
}
