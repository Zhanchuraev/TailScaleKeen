package via

import (
	"net/netip"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		v4   string
		site uint16
		want string
	}{
		{"10.1.1.0/24", 7, "fd7a:115c:a1e0:b1a:0:7:a01:100/120"},
		{"10.1.1.16/32", 7, "fd7a:115c:a1e0:b1a:0:7:a01:110/128"},
		{"192.0.2.0/24", 0, "fd7a:115c:a1e0:b1a::c000:200/120"},
		{"172.16.0.0/12", 65535, "fd7a:115c:a1e0:b1a:0:ffff:ac10:0/108"},
	} {
		t.Run(tc.v4, func(t *testing.T) {
			p := netip.MustParsePrefix(tc.v4)
			enc, ok := Encode(p, tc.site)
			if !ok || enc.String() != tc.want {
				t.Fatal(enc)
			}
			dec, site, ok := Decode(enc)
			if !ok || dec != p || site != tc.site {
				t.Fatal(dec, site)
			}
		})
	}
}
func TestInvalid(t *testing.T) {
	for _, s := range []string{"0.0.0.0/0", "::/0", "::ffff:192.0.2.0/120", "fd7a:115c:a1e0:b1a:1:1:abcd:0/112", "192.0.2.1/24", "fd7a:115c:a1e0:b1a:0:1::/96", "fd7a:115c:a1e0:b1a:0:1:0:1/120"} {
		p := netip.MustParsePrefix(s)
		if _, ok := Encode(p, 0); ok {
			t.Errorf("encoded %v", p)
		}
		if _, _, ok := Decode(p); ok {
			t.Errorf("decoded %v", p)
		}
	}
}
