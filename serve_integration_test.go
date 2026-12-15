package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Use a process fixture to exercise the exact CLI boundary. No daemon, sockets,
// system routes or listeners are touched by these tests.
func TestServeCLIReadPlanApplyAndRecheck(t *testing.T) {
	dir := t.TempDir()
	client := filepath.Join(dir, "tailscale")
	s := &Service{ts: &Tailscale{bin: client}}
	script := `#!/bin/sh
set -eu
cd "$(dirname "$0")"
case "$*" in
  'status --json') echo '{"Self":{"ID":"123","DNSName":"router.example.test.","Tags":["tag:server"],"CapMap":{"service-host":[{"svc:web":["100.65.0.1"]}]}},"CurrentTailnet":{"MagicDNSSuffix":"example.test"},"CertDomains":["router.example.test"],"BackendState":"Running"}' ;;
  'debug prefs') echo '{"ControlURL":"https://controller.example.test","AdvertiseServices":["svc:web"]}' ;;
  'serve --help') echo '` + serveTestHelp + `' >&2 ;;
  'serve status --json') cat config ;;
  'serve --bg --http=80 --set-path=/ http://127.0.0.1:8000')
    echo "$*" >> writes
    test ! -f skip || exit 0
    echo '{"TCP":{"80":{"HTTP":true}},"Web":{"router.example.test:80":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8000"}}}}}' > config ;;
  'serve --bg --http=80 --set-path=/ off')
    echo "$*" >> writes
    echo 'null' > config ;;
  *) echo unexpected >> writes; exit 1 ;;
esac
`
	save := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0700); err != nil {
			t.Fatal(err)
		}
	}
	save("tailscale", script)
	save("config", "null")
	preview := func(action string) M {
		t.Helper()
		info, err := s.serveInfo()
		if err != nil || !gb(info, "supported") || !gb(info, "services_supported") || !gb(info, "tagged") || !gb(info, "https_supported") {
			t.Fatal(info, err)
		}
		snap, err := s.ts.snapshot(true)
		if err != nil {
			t.Fatal(err)
		}
		req := M{"operation": action, "protocol": "http", "port": float64(80), "path": "/", "revision": info["revision"]}
		if action == "add" {
			req["target"] = "8000"
		}
		record, plan := M{"params": req}, M{}
		if err = s.planServe(req, snap, record, plan); err != nil {
			t.Fatal(err)
		}
		if len(plan["commands"].([][]string)) != 1 {
			t.Fatal(plan)
		}
		return record
	}
	log := func(string) {}
	record := preview("add")
	save("config", `{"AllowFunnel":{"router.example.test:80":true}}`)
	if _, err := s.applyServe(record, log); err == nil || err.Error() != serveChanged {
		t.Fatal("stale plan applied", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "writes")); !os.IsNotExist(err) {
		t.Fatal("unexpected mutation", err)
	}
	save("config", "null")
	if _, err := s.applyServe(preview("add"), log); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyServe(preview("remove"), log); err != nil {
		t.Fatal(err)
	}
	writes, err := os.ReadFile(filepath.Join(dir, "writes"))
	if err != nil || strings.Count(string(writes), "\n") != 2 || strings.Contains(string(writes), "unexpected") {
		t.Fatal(string(writes), err)
	}
	save("skip", "1")
	if _, err := s.applyServe(preview("add"), log); err == nil {
		t.Fatal("accepted a silent failure")
	}
	save("config", "{")
	if _, err := s.serveInfo(); err == nil {
		t.Fatal("malformed status treated as empty")
	}
}
