package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestBootstrap(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX shell not available")
	}
	dir := t.TempDir()
	for file, name := range map[string]string{"install.sh": "original.sh", "tests/bootstrap.sh": "fixture.sh"} {
		data, err := source("../../" + file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(sh, "fixture.sh")
	cmd.Dir = dir
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, output)
	} else {
		t.Logf("%s", output)
	}
}

func TestLegacyAssets(t *testing.T) {
	files := map[string][]byte{}
	for _, name := range append(nativeWebFiles(), "install.sh") {
		data, err := source("../../" + name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = data
	}
	js, css, wake := files["web/routing.js"], files["web/routing.css"], files["web/wake.js"]
	if len(js) == 0 || len(css) == 0 || len(wake) == 0 {
		t.Fatal("routing assets missing from native release")
	}
	// Derive the check from the HTML, independently of the packaging lists.
	// An omitted module otherwise works from the source checkout but fails on a router.
	refs := regexp.MustCompile(`(?:src|href)="/static/([^"]+)"`)
	for _, ref := range refs.FindAllSubmatch(files["web/index.html"], -1) {
		if len(files["web/"+string(ref[1])]) == 0 {
			t.Errorf("missing native web asset %s", ref[1])
		}
	}
	search := files["web/search.js"]
	const version = "1.99.7"
	hash := strings.Repeat("a", 64)
	if err := legacyAssets(files, version, hash); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(files["install.sh"], []byte("\narchive_pin="+version+":"+hash+"\n")) ||
		string(files["panel/go_binary.py"]) != "ARM64_SHA256 = \""+hash+"\"\n" {
		t.Fatal("bootstrap and migration fingerprint must pin the same release")
	}
	if !bytes.Contains(files["web/app.js"], js) || !bytes.Contains(files["web/app.js"], wake) || !bytes.Contains(files["web/keenetic.css"], css) {
		t.Fatal("routing assets missing from the compatibility bundle")
	}
	if len(search) == 0 || !bytes.Contains(files["web/app.js"], search) {
		t.Fatal("settings search missing from the compatibility bundle")
	}
	for _, name := range append(append([]string{}, webScripts...), webStyles...) {
		if _, ok := files["web/"+name]; ok || bytes.Contains(files["web/index.html"], []byte("/static/"+name)) {
			t.Errorf("legacy archive still requires %s", name)
		}
	}
	if !bytes.Contains(files["panel/panel_update.py"], []byte("os.execv(")) ||
		!bytes.Contains(files["panel/panel_update.py"], []byte("--legacy-worker=panel.panel_update")) {
		t.Fatal("the legacy worker must keep its PID")
	}
	if err := legacyAssets(files, version, hash); err == nil {
		t.Fatal("refusing to overwrite an existing pin is required")
	}
}
