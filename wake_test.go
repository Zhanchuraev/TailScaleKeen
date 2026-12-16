package main

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

// A registered sleeping PC can have no ARP row or nested interface record.
// The second client simulates a live device in another segment.
const wakeHotspotFixture = `host:
    mac: 02:00:00:00:00:04
    via: 02:00:00:00:00:04
    ip: 192.0.2.4
    hostname: Office
    name: My PC
    registered: yes
    active: no
    link: down
host:
    mac: 02:00:00:00:00:02
    ip: 192.0.2.66
    hostname: Other
    interface:
        id: Bridge1
        name: Guest
    registered: yes
    active: yes
    link: up
`

func TestWakeRequiresLogin(t *testing.T) {
	app := testPanel(t)
	if code := panelRequest(app, "GET", "/api/wake", nil, nil, "").Code; code != 401 {
		t.Fatal(code)
	}
}

func TestWakeRevalidatesBeforeSending(t *testing.T) {
	n := testNet(t)
	fakeRead := n.exec
	raw := wakeHotspotFixture
	conflict, down, fail := false, false, false
	index := 3
	n.exec = func(args []string, timeout time.Duration, check bool, input string) (*RunResult, error) {
		switch strings.Join(args, " ") {
		case "ndmc -c show ip hotspot":
			return &RunResult{Stdout: raw}, nil
		case "ip -4 neigh show dev br0":
			if conflict {
				return &RunResult{Stdout: "192.0.2.4 lladdr 02:00:00:00:00:77 STALE\n"}, nil
			}
		}
		return fakeRead(args, timeout, check, input)
	}
	calls := 0
	w := wakeRuntime{
		n: n,
		lookup: func(name string) (*net.Interface, error) {
			if down {
				return nil, errors.New("bridge missing")
			}
			br := wakeTestBridge(name, index, "192.0.2.1/26")
			return &br.iface, nil
		},
		send: func(d wakeTarget, p []byte) error {
			calls++
			if d.index != 3 || d.Bridge != "br0" || d.MAC != "02:00:00:00:00:04" || len(p) != 102 {
				t.Fatal(d, p)
			}
			if fail {
				return errors.New("private error")
			}
			return nil
		},
	}
	rows, err := w.list()
	if err != nil || len(rows) != 2 || rows[0].Name != "My PC" || rows[0].State != "offline" || rows[1].Name != "Other" || rows[1].Bridge != "br1" {
		t.Fatal(rows, err)
	}
	id := rows[0].ID
	params := M{"target": id}
	for _, bad := range []M{nil, {"target": id, "mac": rows[1].MAC}, {"target": id, "bridge": "br0"}, {"target": strings.Repeat("x", 64)}, {"target": rows[1].ID}} {
		if w.plan(bad, M{}) == nil {
			t.Fatal("accepted invalid request", bad)
		}
	}
	preview := M{}
	if err = w.plan(params, preview); err != nil || preview["device"] != rows[0] || calls != 0 {
		t.Fatal(preview, err)
	}
	reject := func(msg string) {
		t.Helper()
		if _, err := w.apply(params); err == nil || err.Error() != msg || calls != 0 {
			t.Fatal("unexpected response", err, calls)
		}
	}
	raw = strings.Replace(wakeHotspotFixture, "active: no", "active: yes", 1)
	reject(wakeOnline)
	raw = strings.Replace(wakeHotspotFixture, rows[0].MAC, "02:00:00:00:00:11", 1)
	reject(wakeChanged)
	raw = "unsupported"
	reject(wakeUnavailable)
	raw = wakeHotspotFixture
	conflict = true
	reject(wakeChanged)
	conflict = false
	down = true
	reject(wakeUnavailable)
	down = false
	index = 7
	reject(wakeChanged)
	index = 3
	result, err := w.apply(params)
	if err != nil || calls != 1 || result["message"] != wakeSent || result["target"] != id {
		t.Fatal(result, calls, err)
	}
	fail = true
	if _, err = w.apply(params); err == nil || err.Error() != wakeFailed || calls != 2 {
		t.Fatal(err, calls)
	}

	// A saved panel rule is also eligible without an ARP entry.
	row := "192.0.2.8 02:00:00:00:00:08"
	writeTestJSON(t, n.path("lan-access.json"), M{"mode": "selected", "bridges": []string{"br0"}, "devices": []string{row}, "device_bridges": M{row: "br0"}})
	rows, err = w.list()
	if err != nil || len(rows) != 3 || rows[0].State != "saved" || rows[0].IP != "192.0.2.8" {
		t.Fatal(rows, err)
	}
}

func TestWakeExplicitL2SingleSegment(t *testing.T) {
	n := testNet(t)
	fakeRead := n.exec
	raw := strings.Replace(wakeHotspotFixture, "ip: 192.0.2.4", "ip: 0.0.0.0", 1)
	n.exec = func(args []string, timeout time.Duration, check bool, input string) (*RunResult, error) {
		if strings.Join(args, " ") == "ndmc -c show ip hotspot" {
			return &RunResult{Stdout: raw}, nil
		}
		return fakeRead(args, timeout, check, input)
	}
	calls := 0
	w := wakeRuntime{
		n: n,
		lookup: func(name string) (*net.Interface, error) {
			index := 3
			if name == "br1" {
				index = 4
			}
			br := wakeTestBridge(name, index, "192.0.2.1/26")
			return &br.iface, nil
		},
		send: func(d wakeTarget, p []byte) error {
			calls++
			if d.index != 4 || d.Bridge != "br1" || !d.ManualBridge || d.IP != "" || d.MAC != "02:00:00:00:00:04" || len(p) != 102 {
				t.Fatal(d, p)
			}
			return nil
		},
	}
	rows, err := w.list()
	if err != nil || len(rows) != 3 || rows[0].ID == rows[1].ID || rows[1].Bridge != "br1" || !rows[1].ManualBridge {
		t.Fatal(rows, err)
	}
	params := M{"target": rows[1].ID}
	if w.plan(M{"target": rows[1].Identity}, M{}) == nil {
		t.Fatal("status identity authorized a send")
	}
	if err = w.plan(params, M{}); err != nil || calls != 0 {
		t.Fatal(err, calls)
	}
	result, err := w.apply(params)
	if err != nil || result["identity"] != rows[1].Identity || result["target"] != rows[1].ID || calls != 1 {
		t.Fatal(result, calls, err)
	}
	raw = strings.Replace(raw, "ip: 0.0.0.0", "", 1)
	if err = w.plan(params, M{}); err != nil {
		t.Fatal(err)
	}
	raw = strings.Replace(raw, "active: no", "active: yes", 1)
	if _, err = w.apply(params); err == nil || calls != 1 {
		t.Fatal("replayed after client changed", calls, err)
	}
}

func TestWakeRejectUnsupportedNDMBinding(t *testing.T) {
	for _, section := range []string{"interface:\n name: LAN", "interface: eth0", "interface:\n id: GigabitEthernet1", "interface:\n id: Bridge1\n id: Bridge2", "interface:\n id: Bridge0\ninterface:\n id: Bridge1", "id: Bridge1"} {
		if wakeNDMBridge(section) != "unsupported" {
			t.Fatal(section)
		}
	}
	if wakeNDMBridge("name: PC") != "" || wakeNDMBridge("interface:\n id: Bridge10\n name: LAN") != "br10" {
		t.Fatal("valid hotspot fields")
	}
}
