//go:build linux && !386

package main

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Runs before LAN policy tests, with synthetic addresses in a disposable netns.
func TestSitePacketNamespace(t *testing.T) {
	if os.Getenv("TSK_PACKET_NAMESPACE") != "1" {
		t.Skip("requires isolated packet namespace")
	}
	if _, err := os.Stat("/run/tailscalekeen-test/.packet-namespace"); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("TSK_SITE_CLIENT") == "1" {
		c, e := net.DialTimeout("udp4", siteDNS+":53", 2*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, e = c.Write(siteMsg("i.ytimg.com", 1)); e != nil {
			t.Fatal(e)
		}
		b := make([]byte, 512)
		n, e := c.Read(b)
		if e != nil || n < 16 {
			t.Fatal(n, e)
		}
		ip := netip.AddrFrom4([4]byte(b[n-4 : n]))
		if !netip.MustParsePrefix(sitePool).Contains(ip) {
			t.Fatal(ip)
		}
		web, e := net.DialTimeout("tcp4", ip.String()+":443", 3*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		defer web.Close()
		web.SetDeadline(time.Now().Add(5 * time.Second))
		if _, e = web.Write([]byte("test")); e != nil {
			t.Fatal(e)
		}
		if got, e := siteRead(web, 4); e != nil || string(got) != "echo" {
			t.Fatal(e, string(got))
		}
		return
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:1080")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	go func() {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(7 * time.Second))
		if hello, e := siteRead(c, 3); e != nil || !bytes.Equal(hello, []byte{5, 1, 0}) {
			return
		}
		c.Write([]byte{5, 0})
		want := append([]byte{5, 1, 0, 3, 11}, []byte("i.ytimg.com")...)
		want = append(want, 1, 187)
		if req, e := siteRead(c, len(want)); e != nil || !bytes.Equal(req, want) {
			return
		}
		c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
		if got, e := siteRead(c, 4); e == nil && string(got) == "test" {
			io.WriteString(c, "echo")
		}
	}()
	p := siteSpec{Mode: "share", Bind: "203.0.113.1", Client: "203.0.113.2", Tun: "opkgtun0", Mask: 7}
	s, e := siteStart(p)
	if e != nil {
		t.Fatal(e)
	}
	defer s.stop()
	defer func() {
		if e := siteFilter(p, false); e != nil {
			t.Error(e)
		}
	}()
	if e = siteFilter(p, true); e != nil {
		t.Fatal(e)
	}
	if e = siteFilter(p, true); e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	out, e := exec.Command("ip", "netns", "exec", "remote", "env", "TSK_SITE_CLIENT=1", exe, "-test.run", "^TestSitePacketNamespace$").CombinedOutput()
	if e != nil || s.connections.Load() != 1 || s.queries.Load() != 1 {
		t.Fatalf("%v %s", e, out)
	}
}
