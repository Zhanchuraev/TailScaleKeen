// Package via translates Tailscale 4via6 prefixes. It deliberately does not
// install a route, infer site IDs or require an IPv6 uplink.
package via

import (
	"encoding/binary"
	"net/netip"
)

// The high half of the 32-bit translator ID is reserved by Tailscale.
var space = netip.MustParsePrefix("fd7a:115c:a1e0:b1a::/80")

// Encode converts an IPv4 subnet or individual host to a 4via6 prefix.
func Encode(v4 netip.Prefix, site uint16) (netip.Prefix, bool) {
	if !v4.IsValid() || !v4.Addr().Is4() || v4 != v4.Masked() || v4.Bits() == 0 {
		return netip.Prefix{}, false
	}
	b := space.Addr().As16()
	binary.BigEndian.PutUint16(b[10:12], site)
	ip := v4.Addr().As4()
	copy(b[12:], ip[:])
	return netip.PrefixFrom(netip.AddrFrom16(b), 96+v4.Bits()), true
}

// Decode returns the original network and site for a canonical 4via6 route.
func Decode(p netip.Prefix) (netip.Prefix, uint16, bool) {
	if !p.IsValid() || p.Bits() <= 96 || p != p.Masked() || !space.Contains(p.Addr()) {
		return netip.Prefix{}, 0, false
	}
	b := p.Addr().As16()
	return netip.PrefixFrom(netip.AddrFrom4([4]byte(b[12:])), p.Bits()-96), binary.BigEndian.Uint16(b[10:12]), true
}
