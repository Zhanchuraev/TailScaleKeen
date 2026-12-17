package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func siteMsg(host string, kind uint16) []byte {
	q := []byte{124, 6, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, part := range strings.Split(host, ".") {
		q = append(q, byte(len(part)))
		q = append(q, part...)
	}
	return append(binary.BigEndian.AppendUint16(append(q, 0), kind), 0, 1)
}
func TestSiteDomainBoundary(t *testing.T) {
	for _, test := range []struct {
		name  string
		mask  int
		allow bool
	}{
		{"rr2.googlevideo.com", 1, true}, {"youtube.com", 2, false}, {"notyoutube.com", 1, false}, {"youtube.com.evil.example", 7, false}, {"a.cdninstagram.com", 2, true}, {"chatgpt.com", 4, true}, {"auth.openai.com", 4, true}, {"auth.openai.com", 2, false}, {"-1.youtube.com", 7, false}, {"localhost", 7, false}, {"music.youtube.com", 0, false}, {"accounts.google.com", 7, false}, {"example.com", 7, false}, {"192.168.1.1", 7, false}, {"youtube.com\x00.example.com", 1, false},
	} {
		if siteAllowed(test.name, test.mask) != test.allow {
			t.Fatal(test)
		}
	}
}
func TestSiteDNSLease(t *testing.T) {
	b := new(siteBook)
	now := time.Now()
	q := siteMsg("WWW.YouTube.com", 1)
	for n := range len(q) {
		if b.answer(q[:n], 1, now) != nil {
			t.Fatal("truncated", n)
		}
	}
	a := b.answer(q, 1, now)
	if len(a) != len(q)+16 || a[7] != 1 || a[3] != 128 || !bytes.Equal(a[:2], q[:2]) {
		t.Fatal(a)
	}
	ip := netip.AddrFrom4([4]byte(a[len(a)-4:]))
	if !netip.MustParsePrefix(sitePool).Contains(ip) || ip.String() == siteDNS || b.lookup(ip, now) != "www.youtube.com" || b.lookup(ip, now.Add(time.Hour)) != "" {
		t.Fatal(ip)
	}
	if !bytes.Equal(b.answer(q, 7, now), a) {
		t.Fatal("unstable mapping")
	}
	if b.answer(q, 2, now)[3]&15 != 5 {
		t.Fatal("must refuse")
	}
	for _, kind := range []uint16{28, 65, 64, 255} {
		if r := b.answer(siteMsg("youtube.com", kind), 1, now); r[7] != 0 || r[3]&15 != 0 {
			t.Fatal("NODATA", kind)
		}
	}
	q[12] = 0xc0
	if b.answer(q, 7, now) != nil {
		t.Fatal("pointer")
	}
}
func TestSitePolicyIsolation(t *testing.T) {
	p := siteSpec{Mode: "share", Bind: "100.64.1.1", Tun: "opkgtun0", Client: "100.64.1.2"}
	for _, mode := range []string{"share", "use"} {
		p.Mode = mode
		if mode == "use" {
			p.Tun = "br0"
			p.MAC = "02:00:00:00:00:02"
			p.Client = "192.168.10.2"
			p.Bind = "192.168.10.1"
		}
		for _, r := range xkFilterRules(p) {
			if !strings.Contains(r.args, "-i "+p.Tun+" ") || !strings.Contains(r.args, " -d ") || strings.Contains(r.args, "0.0.0.0/0") {
				t.Fatal(r)
			}
			if strings.Contains(r.args, "DNAT") && !strings.Contains(r.args, "-s "+p.Client+"/32") {
				t.Fatal(r)
			}
			if mode == "use" && !strings.Contains(r.args, "--mac-source "+p.MAC) {
				t.Fatal(r)
			}
		}
	}
	snap := M{"online": true, "backend_state": "Running", "prefs": M{"ControlURL": "https://mesh.example"}, "self": M{"ID": "self"},
		"peers": []M{{"ID": "phone", "Online": true, "TailscaleIPs": []string{"100.64.1.2"}, "PrimaryRoutes": []string{sitePool, "192.168.1.0/24"}}}}
	if !siteCollision(snap, "share", "phone", false) || siteCollision(snap, "use", "phone", false) {
		t.Fatal("wrong owner")
	}
	c := M{"peer_realm": lanPeerRealm(snap), "mode": "all", "peer_grants": M{"row": []string{"phone"}}}
	for _, v := range lanResolvePeers(c, snap, nil) {
		if slices.Contains(strList(v), sitePool) {
			t.Fatal("unexpected LAN grant")
		}
	}
	if _, e := siteSocks(context.Background(), "youtube.com", 22, 7); e == nil {
		t.Fatal("unexpected port")
	}
}
func TestSiteFrame(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	q := siteMsg("chatgpt.com", 1)
	go b.Write(siteFrame(q))
	got, e := siteReadFrame(a)
	if e != nil || !bytes.Equal(got, q) {
		t.Fatal(e)
	}
}
func FuzzSiteQuestion(f *testing.F) {
	f.Add(siteMsg("www.youtube.com", 1))
	f.Add([]byte{0, 3, 4, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := new(siteBook).answer(b, 7, time.Now())
		if len(r) > len(b)+16 {
			t.Fatal("oversize")
		}
	})
}
