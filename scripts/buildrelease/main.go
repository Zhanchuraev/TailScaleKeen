// Command buildrelease cross-compiles the standalone server and creates the
// small adapter required by the allowlisted update loaders shipped before 1.3.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const binary = "tailscalekeen-linux-arm64"
const archive = "tailscalekeen.tar.gz"

func source(path string) ([]byte, error) {
	b, e := os.ReadFile(filepath.FromSlash(path))
	if e != nil {
		return nil, e
	}
	if filepath.Ext(path) != ".ttf" {
		b = bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	}
	return b, nil
}
func fileDigest(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return fmt.Sprintf("%x", h.Sum(nil)), e
}
func sumFile(path string) (string, error) {
	v, e := fileDigest(path)
	if e != nil {
		return "", e
	}
	return v, os.WriteFile(path+".sha256", []byte(v+"  "+filepath.Base(path)+"\n"), 0644)
}
func build() error {
	if err := checkPublic(); err != nil {
		return err
	}
	versionBytes, e := source("VERSION")
	if e != nil {
		return e
	}
	version := strings.TrimSpace(string(versionBytes))
	if !regexp.MustCompile(`^\d{1,4}\.\d{1,4}\.\d{1,4}$`).MatchString(version) {
		return fmt.Errorf("invalid VERSION")
	}
	pin, e := source("scripts/go-version")
	if e != nil {
		return e
	}
	tmp, e := os.MkdirTemp("", "tailscalekeen-release-*")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	need := map[string]bool{"VERSION": true, "THIRD_PARTY.md": true, "go.mod": true, "go.sum": true, "scripts/S98tailscale-panel": true}
	embedPaths := []string{"web/index.html", "web/app.js", "web/i18n.js", "web/serve.js", "web/client_extra.js", "web/traffic.js", "web/traffic.css", "web/monitor.css", "web/monitor.js", "web/profiles.js", "web/app.css", "web/keenetic.css", "web/favicon.svg", "web/fonts/Roboto.ttf", "web/fonts/OFL.txt"}
	for _, f := range embedPaths {
		need[f] = true
	}
	copyPaths := func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := filepath.ToSlash(p)
		if d.IsDir() {
			if !strings.HasPrefix(name, "vendor") && !strings.HasPrefix(name, "internal") && !strings.HasPrefix(name, "web") && name != "scripts" && name != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("unexpected source symlink %s", p)
		}
		if !need[name] && !(strings.HasPrefix(name, "vendor/") || strings.HasPrefix(name, "internal/") || !strings.Contains(name, "/") && strings.HasSuffix(name, ".go")) {
			return nil
		}
		b, e := source(name)
		if e != nil {
			return e
		}
		dest := filepath.Join(tmp, p)
		if e = os.MkdirAll(filepath.Dir(dest), 0755); e != nil {
			return e
		}
		return os.WriteFile(dest, b, 0644)
	}
	if e = filepath.WalkDir(".", copyPaths); e != nil {
		return e
	}
	dist, e := filepath.Abs("dist")
	if e != nil {
		return e
	}
	if e = os.MkdirAll(dist, 0755); e != nil {
		return e
	}
	goCmd := func(args ...string) *exec.Cmd {
		c := exec.Command("go", args...)
		c.Dir = tmp
		c.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "GOARM64=v8.0", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOWORK=off", "GOPROXY=off", "GOENV=off", "GOFLAGS=", "GOEXPERIMENT=")
		return c
	}
	actual, e := goCmd("env", "GOVERSION").Output()
	if e != nil {
		return e
	}
	if strings.TrimSpace(string(actual)) != "go"+strings.TrimSpace(string(pin)) {
		return fmt.Errorf("release requires Go %s", strings.TrimSpace(string(pin)))
	}
	c := goCmd("build", "-mod=vendor", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid=", "-o", filepath.Join(dist, binary), ".")
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	if e = c.Run(); e != nil {
		return e
	}
	hash, e := sumFile(filepath.Join(dist, binary))
	if e != nil {
		return e
	}
	files := map[string][]byte{}
	for _, name := range append([]string{"install.sh", "LICENSE", "VERSION", "README.md", "README.ru.md", "CHANGELOG.md", "SECURITY.md", "THIRD_PARTY.md", "scripts/S98tailscale-panel"}, embedPaths...) {
		if name == "web/i18n.js" || name == "web/serve.js" || name == "web/client_extra.js" || name == "web/traffic.js" || name == "web/traffic.css" || name == "web/monitor.css" || name == "web/monitor.js" || name == "web/profiles.js" {
			continue
		}
		files[name], e = source(name)
		if e != nil {
			return e
		}
	}
	// Older archive validators reject additional web file paths.
	var combined bytes.Buffer
	for _, name := range []string{"i18n.js", "serve.js", "client_extra.js", "traffic.js", "monitor.js", "profiles.js"} {
		files["web/index.html"] = bytes.ReplaceAll(files["web/index.html"], []byte(`<script defer src="/static/`+name+`"></script>`), nil)
		script, err := source("web/" + name)
		if err != nil {
			return err
		}
		combined.Write(script)
		combined.WriteString("\n;\n")
	}
	files["web/app.js"] = append(combined.Bytes(), files["web/app.js"]...)
	for _, name := range []string{"traffic.css", "monitor.css"} {
		files["web/index.html"] = bytes.ReplaceAll(files["web/index.html"], []byte(`<link rel="stylesheet" href="/static/`+name+`">`), nil)
		css, err := source("web/" + name)
		if err != nil {
			return err
		}
		files["web/keenetic.css"] = append(append(files["web/keenetic.css"], '\n'), css...)
	}
	for _, file := range []string{"__init__", "server", "releases", "go_runtime", "go_bridge"} {
		files["panel/"+file+".py"] = []byte("# Migration compatibility marker; the installed panel is a native executable.\n")
	}
	files["panel/core.py"] = []byte("VERSION = \"" + version + "\"\n")
	files["panel/go_binary.py"] = []byte("ARM64_SHA256 = \"" + hash + "\"\n")
	files["panel/panel_update.py"] = []byte("import os\nfrom pathlib import Path\nscript = str(Path(__file__).resolve().parents[1] / 'install.sh')\nos.execv('/bin/sh', ['sh', script, '--legacy-worker=panel.panel_update'])\n")
	files["panel/install.py"] = []byte("import os, sys\nfrom pathlib import Path\nscript = str(Path(__file__).resolve().parents[1] / 'install.sh')\nos.execv('/bin/sh', ['sh', script, *sys.argv[1:]])\n")
	sums := map[string]string{}
	for name, b := range files {
		sums[name] = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	manifest, e := json.Marshal(map[string]any{"version": version, "files": sums})
	if e != nil {
		return e
	}
	files["release-manifest.json"] = append(manifest, '\n')
	var names []string
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	a, e := os.Create(filepath.Join(dist, archive))
	if e != nil {
		return e
	}
	gz, e := gzip.NewWriterLevel(a, gzip.BestCompression)
	if e != nil {
		a.Close()
		return e
	}
	tw := tar.NewWriter(gz)
	for _, n := range names {
		mode := int64(0644)
		if n == "install.sh" || strings.HasPrefix(n, "scripts/") {
			mode = 0755
		}
		if e = tw.WriteHeader(&tar.Header{Name: n, Mode: mode, Size: int64(len(files[n])), ModTime: time.Unix(0, 0), Format: tar.FormatUSTAR}); e != nil {
			break
		}
		if _, e = tw.Write(files[n]); e != nil {
			break
		}
	}
	for _, closer := range []io.Closer{tw, gz, a} {
		if ce := closer.Close(); e == nil {
			e = ce
		}
	}
	if e != nil {
		return e
	}
	tarHash, e := sumFile(filepath.Join(dist, archive))
	if e == nil {
		fmt.Println(binary, hash)
		fmt.Println(archive, tarHash)
	}
	return e
}
func main() {
	if e := build(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
