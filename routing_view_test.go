package main

import (
	"strings"
	"testing"
)

func TestRoutingViewEscapesNamesAndInputs(t *testing.T) {
	const input = `"><img src=x onerror="bad()">`
	v := routingView{
		Mode: "via", Site: "7", Local: input, Via: input, Address: input, Revision: input,
		LAN: []string{input},
		Groups: []routingGroup{{
			Prefix: input, ViaSite: "7", IPv4: input, Issues: []string{"local-overlap", input},
			Sources: []routingSource{{Kind: "peer", Name: input, Online: true, Primary: true, Installed: "yes"}},
		}},
	}
	for _, english := range []bool{false, true} {
		v.English = english
		html, err := renderRoutingView(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			`data-prefix="&#34;&gt;&lt;img`, `value="&#34;&gt;&lt;img`, `data-revision="&#34;&gt;&lt;img`,
			`<bdi>&#34;&gt;&lt;img`, `data-copy-address="&#34;&gt;&lt;img`,
			v.Text("Пересечение с LAN", "LAN overlap"), v.Text("Основной", "Primary"), v.Text("Есть в таблице 52", "In table 52"),
		} {
			if !strings.Contains(html, want) {
				t.Errorf("routing view missing %q", want)
			}
		}
		if strings.Contains(html, "<img") || strings.Contains(html, "ZgotmplZ") {
			t.Fatal("unescaped or invalid template context")
		}
	}
}

func TestRoutingViewReview(t *testing.T) {
	via := routingView{Mode: "via", Site: "1", Local: "192.168.10.0/24", Via: "fd7a:115c:a1e0:b1a:0:1:c0a8:a00/120", Revision: "revision"}
	site := routingView{Mode: "site", Local: via.Local, Remote: "192.168.20.0/24", Revision: via.Revision}
	for _, tc := range []struct {
		name       string
		view       routingView
		modify     func(*routingView)
		review, ha bool
	}{
		{"empty", routingView{}, nil, false, false},
		{"via", via, nil, true, false},
		{"no revision", via, func(v *routingView) { v.Revision = "" }, false, false},
		{"advertised", via, func(v *routingView) { v.Already = true }, false, false},
		{"blocked", via, func(v *routingView) { v.Block = "Stop" }, false, false},
		{"conflict", via, func(v *routingView) { v.Conflict = true }, false, true},
		{"confirmed", via, func(v *routingView) { v.Conflict = true; v.HA = true }, true, true},
		{"site", site, nil, true, false},
		{"site existing", site, func(v *routingView) { v.Already = true }, true, false},
		{"site complete", site, func(v *routingView) { v.Already = true; v.Accept = true; v.NoSNAT = true }, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := tc.view
			if tc.modify != nil {
				tc.modify(&v)
			}
			html, err := renderRoutingView(v)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(html, `id="routing-review"`) != tc.review || strings.Contains(html, `name="ha"`) != tc.ha {
				t.Fatal("unexpected action or redundancy prompt")
			}
			if v.Mode == "site" && (!strings.Contains(html, v.Remote) || !strings.Contains(html, "SNAT")) {
				t.Fatal("missing local or remote instructions")
			}
		})
	}
}
