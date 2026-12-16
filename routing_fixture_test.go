package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRoutingBrowserFixtures lets Playwright test the actual Go template
// on a developer workstation without access to a router or Linux namespaces.
func TestRoutingBrowserFixtures(t *testing.T) {
	dir := os.Getenv("TSK_ROUTING_FIXTURES")
	if dir == "" {
		return
	}
	for _, lang := range []string{"ru", "en"} {
		for _, mode := range []string{"map", "site", "via", "conflict", "backup", "blocked"} {
			v := routingView{English: lang == "en", Complete: true, Online: true, Forwarding: true, Accept: true,
				LAN: []string{"192.168.10.0/24"}, Groups: []routingGroup{
					{Prefix: "10.10.20.0/24", Issues: []string{"duplicate"}, Sources: []routingSource{
						{Kind: "peer", Name: "Branch North", ID: "101", Online: true, Primary: true, Installed: "yes"},
						{Kind: "peer", Name: "Branch Reserve", ID: "102", Online: false, Installed: "yes"}}},
					{Prefix: "192.168.10.0/24", Sources: []routingSource{{Kind: "local", Name: "br0", Online: true}}},
					{Prefix: "fd7a:115c:a1e0:b1a:0:1:c0a8:a00/120", ViaSite: "1", IPv4: "192.168.10.0/24", Sources: []routingSource{{Kind: "advertised", Name: "Office", Online: true}}}}}
			if mode != "map" {
				v.Local = v.LAN[0]
				v.Revision = strings.Repeat("a", 64)
				if mode == "site" {
					v.Mode = "site"
					v.Remote = "10.10.20.0/24"
					v.RemoteSeen = true
					v.RemoteInstalled = true
				} else {
					v.Mode = "via"
					v.Site = "7"
					v.Host = "192.168.10.25"
					v.Via = "fd7a:115c:a1e0:b1a:0:7:c0a8:a00/120"
					v.Address = "fd7a:115c:a1e0:b1a:0:7:c0a8:a19"
					v.Conflict = mode == "conflict" || mode == "backup"
					v.HA = mode == "backup"
					if mode == "blocked" || mode == "conflict" {
						v.Block = "Review the selected subnet."
					}
				}
			}
			page, e := renderRoutingView(v)
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(dir, lang+"-"+mode+".html"), []byte(page), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
}
