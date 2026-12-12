package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const awgUnavailable = "Не удалось проверить транспорт локального клиента Tailscale."
const awgExternal = "Транспорт управляется вне панели или ожидает перезапуска. Параметры сохранены без изменений."
const awgChanged = "Транспорт или устройство изменились. Повторите проверку."

// Never use a proxy, DNS, HTTP redirect or a TCP fallback for a private
// profile. All LocalAPI error bodies may contain user values and are discarded.
func awgLocal(socket, method, path string, body M, response any) error {
	fail := E(awgUnavailable, 503)
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(jsonBytes(body))
	}
	req, err := http.NewRequest(method, "http://local-tailscaled.sock/localapi/v0/"+path, reader)
	if err != nil {
		return fail
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		return fail
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fail
	}
	if response != nil && json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(response) != nil {
		return fail
	}
	return nil
}

func awgSocketFor(node string, paths []string) (string, error) {
	if node == "" {
		return "", E(awgUnavailable, 503)
	}
	for _, path := range paths {
		st, e := os.Stat(path)
		if e != nil || st.Mode()&os.ModeSocket == 0 {
			continue
		}
		var status struct{ Self struct{ ID string } }
		if awgLocal(path, "GET", "status?peers=false", nil, &status) == nil && status.Self.ID == node {
			return path, nil
		}
	}
	return "", E(awgUnavailable, 503)
}

func awgSocket(node string) (string, error) {
	return awgSocketFor(node, []string{"/var/run/tailscale/tailscaled.sock", "/opt/var/run/tailscale/tailscaled.sock", "/var/run/tailscaled.sock"})
}

type awgState struct {
	profile           M
	node              string
	editable, pending bool
}

func readAWGLocal(socket, node string) (awgState, error) {
	var transport M
	var prefs struct{ AmneziaWG json.RawMessage }
	if awgLocal(socket, "GET", "packet-transport", nil, &transport) != nil || awgLocal(socket, "GET", "prefs", nil, &prefs) != nil || len(prefs.AmneziaWG) == 0 {
		return awgState{}, E(awgUnavailable, 503)
	}
	profile, e := parseAWGProfile(prefs.AmneziaWG)
	if e != nil {
		return awgState{}, E(awgUnavailable, 503)
	}
	pending := gb(transport, "pending_restart")
	source := gs(transport, "source")
	editable := gs(transport, "active_mode") == "native" && gs(transport, "desired_mode") == "native" && !pending && source != "environment" && source != "embedded" && gb(transport, "awg_configured") == (len(profile) > 0)
	return awgState{profile, node, editable, pending}, nil
}

func (s *Service) readAWG() (awgState, error) {
	snap, e := s.ts.snapshot(true)
	if e != nil {
		return awgState{}, E(awgUnavailable, 503)
	}
	node := idOf(gm(snap, "self"))
	socket, e := awgSocket(node)
	if e != nil {
		return awgState{}, e
	}
	return readAWGLocal(socket, node)
}

func patchAWGLocal(socket string, profile M) error {
	return awgLocal(socket, "PATCH", "prefs", M{"AmneziaWGSet": true, "AmneziaWG": profile}, nil)
}

func (s *Service) awgInfo() M {
	tag := currentAWG(s)
	info := M{"installed": tag != "", "available": false, "editable": false, "pending_restart": false, "mode": "wireguard", "trial": s.awgPublicTrial()}
	info["install_version"], info["restore_allowed"] = awgTag, false
	if tag == "" {
		snap, e := s.ts.snapshot(true)
		if e != nil {
			info["install_blocked"] = awgUnavailable
		} else if from, err := s.awgInstallFrom(snap); err != nil {
			info["install_blocked"] = err.Error()
		} else if from != "" {
			info["downgrade_from"] = from
		}
		return info
	}
	if tag == awgUnknown {
		info["mode"], info["unverified"] = "unknown", true
		return info
	}
	info["version"] = tag
	status, err := s.readAWG()
	if err != nil {
		info["mode"] = "unknown"
		return info
	}
	info["available"] = true
	info["editable"] = status.editable
	info["pending_restart"] = status.pending
	info["mode"] = awgMode(status.profile)
	info["restore_allowed"] = canLeaveAWG(status) && !s.awgPending()
	if !status.editable {
		info["mode"] = "external"
	}
	return info
}

// Keep the Entware service, state directory, machine keys and CLI settings.
// Read and compare the actual node and verify the daemon process has changed.
func awgPID() string {
	r, e := run([]string{"pidof", "tailscaled"}, 4*time.Second, true, "")
	if e != nil {
		return ""
	}
	pid := strings.TrimSpace(r.Stdout)
	if pid == "" || strings.Trim(pid, "0123456789") != "" {
		return ""
	}
	active, e := os.Stat(filepath.Join("/proc", pid, "exe"))
	expected, ee := os.Stat("/opt/bin/tailscaled")
	if e != nil || ee != nil || !os.SameFile(active, expected) {
		return ""
	}
	return pid
}

func (s *Service) restartAWG(node string, profile M) error {
	before := awgPID()
	if before == "" {
		return E(awgUnavailable, 503)
	}
	if localService(clientInit, "restart", 90*time.Second) != nil {
		return E(awgUnavailable, 503)
	}
	s.ts.invalidate()
	after, err := clientReady(s, M{"backend_state": "Running"})
	if err != nil || idOf(gm(after, "self")) != node {
		return E(awgUnavailable, 503)
	}
	if current := awgPID(); current == "" || current == before {
		return E(awgUnavailable, 503)
	}
	current, e := s.readAWG()
	if e != nil || current.node != node || !current.editable || !netEqual(current.profile, profile) {
		return E(awgUnavailable, 503)
	}
	return nil
}

// A failed S06 restart can leave no daemon to receive the rollback PATCH.
// Only revive this installation with its existing, unchanged machine identity.
// Do not edit, replace or pass any Tailscale state or key material to S06.
func (s *Service) startStoppedAWG(t *awgTrial) (awgState, error) {
	fail := E(awgRestoreFailed, 503)
	if t.MachineDigest == "" || !awgClientInstalled(s) {
		return awgState{}, fail
	}
	keys := machineIdentity()
	if len(keys) == 0 || policyRevision(M{"identity": keys}) != t.MachineDigest {
		return awgState{}, fail
	}
	configured, err := installedTUN()
	if err != nil || configured == "" || configured != s.tun {
		return awgState{}, fail
	}
	active, err := verifiedRunningTUN("/")
	if err != nil || active != "" {
		return awgState{}, fail
	}
	if localService(clientInit, "start", 65*time.Second) != nil {
		return awgState{}, fail
	}
	s.ts.invalidate()
	until := time.Now().Add(30 * time.Second)
	for time.Now().Before(until) {
		if live, e := s.readAWG(); e == nil {
			if live.node != t.Node {
				return awgState{}, fail
			}
			return live, nil
		}
		time.Sleep(time.Second)
	}
	return awgState{}, fail
}
