package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeReadClient(t *testing.T, svc *Service) {
	t.Helper()
	directory := t.TempDir()
	svc.ts.bin = filepath.Join(directory, "tailscale")
	own := M{"ID": "self", "Online": true, "HostName": "sensitive-self"}
	network := M{"ID": "peer", "OS": "linux", "HostName": "sensitive-peer", "DNSName": "sensitive.example.",
		"TailscaleIPs": []string{"192.0.2.18"}, "Online": true, "Relay": "sensitive-derp"}
	prefs := M{"ControlURL": "https://private.example", "AdvertiseRoutes": []string{"192.0.2.0/24", "0.0.0.0/0", "::/0"},
		"Persist": M{"PrivateNodeKey": "sensitive-key"}}
	status := M{"Version": "1.2.3-test", "BackendState": "Running", "Self": own, "Peer": M{"nodekey:sensitive": network},
		"Health": []string{"sensitive-warning"}, "AuthURL": "https://private.example/register/sensitive"}
	writeTestJSON(t, filepath.Join(directory, "status"), status)
	writeTestJSON(t, filepath.Join(directory, "prefs"), prefs)
	cli := "#!/bin/sh\ncd \"$(dirname \"$0\")\" || exit 1\ncase \"$1\" in\nstatus) cat status;;\ndebug) cat prefs;;\nversion) echo 1.2.3;;\n*) exit 1;;\nesac\n"
	if err := os.WriteFile(svc.ts.bin, []byte(cli), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "tailscaled"), []byte("#!/bin/sh\necho 1.2.3\n"), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestSupportReportDoesNotDiscloseTailnetIdentity(t *testing.T) {
	app := testPanel(t)
	fakeReadClient(t, app.svc)
	report := app.svc.inspect()
	network := gm(report, "network")
	if network["peers"] != 1 || network["online_peers"] != 1 || network["advertised_subnets"] != 1 || network["health_warning_count"] != 1 {
		t.Fatalf("wrong support counters: %v", network)
	}
	if gs(gm(report, "versions"), "running") != "1.2.3" || gs(report, "backend_state") != "Running" {
		t.Fatal("missing sanitized version or connection status")
	}
	encoded := string(jsonBytes(report))
	for _, private := range []string{"sensitive", "192.0.2.", "private.example", "ControlURL", "PrivateNodeKey", "AuthURL", "HostName"} {
		if strings.Contains(encoded, private) {
			t.Fatal("support report leaked a private field")
		}
	}
	snapshot, err := app.svc.ts.snapshot(false)
	if err != nil || gb(snapshot, "exit_advertised") != true || len(peersOf(snapshot)) != 1 || strings.Contains(string(jsonBytes(snapshot)), "sensitive-key") {
		t.Fatal("authenticated snapshot lost exit/peer state or exposed a private key")
	}
}

func TestDeviceCardUsesOriginalControlServerAndPreservesOtherNetworks(t *testing.T) {
	app := testPanel(t)
	fakeReadClient(t, app.svc)
	d := app.svc.devices
	realm := fmt.Sprintf("%x", sha256.Sum256([]byte("https://private.example")))
	original := M{"notes": "Заметка из старой панели", "url": "https://sensitive.example:8450/", "updated_at": 123}
	other := M{"peer": M{"notes": "Other network"}}
	writeTestJSON(t, d.path, M{realm: M{"peer": original}, "another-realm": other})
	cards, err := d.list(nil)
	if err != nil || gs(cards["peer"], "notes") != gs(original, "notes") || gs(cards["peer"], "url") != gs(original, "url") {
		t.Fatal("existing device cards did not survive")
	}
	fields := M{"id": "peer", "url": "", "notes": "Updated", "revision": gs(cards["peer"], "revision")}
	updated, err := d.save(fields)
	if err != nil || gs(updated, "notes") != "Updated" || gs(updated, "url") != "http://192.0.2.18:5252/" {
		t.Fatal("failed to save this network's card", err)
	}
	_, err = d.save(fields)
	if e, ok := asError(err); !ok || e.Status != 409 {
		t.Fatal("stale device card edit succeeded")
	}
	if string(jsonBytes(gm(readJSON(d.path), "another-realm"))) != string(jsonBytes(other)) {
		t.Fatal("other network's device card was modified")
	}
}

func TestInterruptedJobRecoveryRetriesAfterUpgradeLock(t *testing.T) {
	state := t.TempDir()
	jobs := NewJobs(state)
	path := filepath.Join(jobs.dir, strings.Repeat("a", 24)+".json")
	writeTestJSON(t, path, M{"state": "running", "started_at": 1, "label": "old operation"})
	if err := withOpLock(state, func() error {
		jobs.recoverPending()
		if gs(readJSON(path), "state") != "running" {
			t.Fatal("active job was marked interrupted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	jobs.recoverPending()
	if gs(readJSON(path), "state") != "interrupted" {
		t.Fatal("job incorrectly stayed running after restart")
	}
	writeTestJSON(t, path, M{"state": "running", "started_at": 2, "label": "new operation"})
	jobs.recoverPending()
	if gs(readJSON(path), "state") != "running" {
		t.Fatal("startup recovery reran for new jobs")
	}
}
