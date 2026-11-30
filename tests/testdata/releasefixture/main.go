// The disposable test router resolves the three vendor hostnames to this fixture.
// Release URLs in the application remain unchanged.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: releasefixture <fixture-dir> <certificate> <key>")
	}
	root := os.Args[1]
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		dir := filepath.Join(root, "next")
		if r.Host == "pkgs.tailscale.com" {
			dir = filepath.Join(root, "client")
		}
		raw, err := os.ReadFile(filepath.Join(dir, "VERSION"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		version := strings.TrimSpace(string(raw))
		prefix := "/Zhanchuraev/TailScaleKeen/releases/download/v" + version + "/"
		panel := []string{"tailscalekeen-linux-arm64", "tailscalekeen-linux-arm64.sha256", "tailscalekeen.tar.gz", "tailscalekeen.tar.gz.sha256"}
		client := "tailscale_" + version + "_arm64.tgz"
		serve := func(name string) { http.ServeFile(w, r, filepath.Join(dir, name)) }
		switch r.Host {
		case "api.github.com":
			if r.URL.Path == "/repos/Zhanchuraev/TailScaleKeen/releases/latest" {
				var assets []map[string]string
				for _, n := range panel {
					assets = append(assets, map[string]string{"name": n, "browser_download_url": "https://github.com" + prefix + n})
				}
				json.NewEncoder(w).Encode(map[string]any{"tag_name": "v" + version, "assets": assets})
				return
			}
		case "github.com":
			for _, n := range panel {
				if r.URL.Path == prefix+n {
					serve(n)
					return
				}
			}
		case "pkgs.tailscale.com":
			if r.URL.Path == "/stable/" && r.URL.Query().Get("mode") == "json" {
				json.NewEncoder(w).Encode(map[string]any{"TarballsVersion": version, "Tarballs": map[string]string{"arm64": client}})
				return
			}
			if r.URL.Path == "/stable/"+client {
				serve(client)
				return
			}
			if r.URL.Path == "/stable/"+client+".sha256" {
				serve(client + ".sha256")
				return
			}
		}
		http.Error(w, fmt.Sprintf("fixture path missing: %s%s", r.Host, r.URL.Path), 404)
	})
	s := http.Server{Addr: "127.0.0.1:443", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(s.ListenAndServeTLS(os.Args[2], os.Args[3]))
}
