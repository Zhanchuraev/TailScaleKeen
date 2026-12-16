package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// PPPoE on Keenetic reports the mask on the other endpoint. A valid PPP
// link must not prevent a LAN client list, even if it is the first row.
func TestLANAddressesWithPointToPointWAN(t *testing.T) {
	n := testNet(t)
	orig := n.exec
	ppp := "5: ppp0 inet 198.18.0.2 peer 198.19.0.1/32 scope global ppp0"
	n.exec = func(a []string, timeout time.Duration, check bool, input string) (*RunResult, error) {
		switch strings.Join(a, " ") {
		case "ip -4 -o addr show":
			r, err := orig(a, timeout, check, input)
			r.Stdout = ppp + "\n" + r.Stdout
			return r, err
		case "ndmc -c show interface":
			return &RunResult{}, nil
		}
		return orig(a, timeout, check, input)
	}
	got, err := n.addresses()
	if err != nil || len(got) != 5 || got[0].addr.String() != "198.18.0.2/32" || got[1].addr.String() != "198.19.0.1/32" || got[1].dev != "" {
		t.Fatal(got, err)
	}
	segments, err := n.segments()
	if err != nil || len(segments) != 2 || segments[0]["id"] != "br0" || segments[1]["id"] != "br1" {
		t.Fatal(segments, err)
	}
	p := deviceLANParams("all")
	c, err := n.lanWanted(p, peerLANSnapshot("router", "198.18.0.2/32", "198.19.0.1/32", "203.0.113.12/32"), lanOff())
	if err != nil || !netEqual(lanPeerDestinations(c, testHostA), []string{"203.0.113.12/32"}) {
		t.Fatal(c, err)
	}
	ppp = "5: ppp0 inet 198.18.0.2 peer 198.19.0.1 scope global ppp0"
	if rows, err := n.addresses(); err != nil || rows[1].addr != netip.MustParsePrefix("198.19.0.1/32") {
		t.Fatal(rows, err)
	}
	for _, bad := range []string{"ppp0 inet 198.18.0.2 peer", "ppp0 inet 198.18.0.2 peer missing", "ppp0 inet broken peer 198.19.0.1/32", "br0 inet 192.0.2.1", "ppp0 inet 198.18.0.2 peer ::1/128"} {
		ppp = "5: " + bad
		if _, err := n.addresses(); err == nil {
			t.Fatal("invalid address accepted", bad)
		}
	}
}
