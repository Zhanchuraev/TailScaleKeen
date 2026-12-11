package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAWGInstallerPinnedPair(t *testing.T) {
	dir := t.TempDir()
	calls := 0
	err := stageAWGClient(dir, func(url, target, want string, limit int64) error {
		b := awgFiles[calls]
		if url != "https://github.com/LiuTangLei/tailscale/releases/download/v1.106.4-r2/"+b.name+"-linux-arm64" || want != b.sum || limit != b.size || target != filepath.Join(dir, b.name) {
			t.Fatal("untrusted asset selection")
		}
		calls++
		if err := os.WriteFile(target, nil, 0600); err != nil {
			return err
		}
		return os.Truncate(target, limit)
	})
	if err != nil || calls != 2 {
		t.Fatal(calls, err)
	}
	s := NewService(t.TempDir())
	s.ts.bin = filepath.Join(dir, "tailscale")
	if awgClientInstalled(s) {
		t.Fatal("file sizes must never substitute for the two checksums")
	}
	if currentAWG(s) != awgUnknown {
		t.Fatal("an invalid pair fell back to the stock channel")
	}
	if _, err = clientReleaseInfo(s); err == nil {
		t.Fatal("corrupt pair accepted for updates")
	}
	if _, err = updateClient(s, false); err == nil {
		t.Fatal("stock installer accepted a corrupt AWG pair")
	}
}

func TestAWGReceiptAndTransportCannotAuthorizeAReplacement(t *testing.T) {
	s := NewService(t.TempDir())
	s.ts.bin = filepath.Join(t.TempDir(), "tailscale")
	if currentAWG(s) != "" {
		t.Fatal("missing stock client misclassified")
	}
	s.ts.cache = M{"awg_capable": true}
	if currentAWG(s) != awgUnknown || awgClientInstalled(s) {
		t.Fatal("unrecognized fork escaped the guard")
	}
	s.ts.invalidate()
	writeTestJSON(t, filepath.Join(s.state, "client-update", "receipt.json"), M{"channel": "awg", "version": awgTag})
	if currentAWG(s) != awgUnknown || awgClientInstalled(s) {
		t.Fatal("receipt substituted for the binary checksums")
	}
	if _, err := s.executePlan(M{"action": "update_client"}, func(string) {}); err == nil {
		t.Fatal("stock action bypassed channel guard")
	}
	if _, err := updateClient(s, true); err == nil {
		t.Fatal("fresh install bypassed channel guard")
	}
}

func TestAWGUpdatePreservesTransportAndNode(t *testing.T) {
	before := awgState{profile: M{"random_trailers": true}, node: "example", editable: true}
	plan := M{"awg_node": before.node, "awg_revision": policyRevision(before.profile)}
	if !sameAWGState(before, plan) {
		t.Fatal("identical transport rejected")
	}
	for _, different := range []awgState{
		{profile: M{}, node: before.node, editable: true},
		{profile: before.profile, node: "other", editable: true},
		{profile: before.profile, node: before.node, editable: false},
		{profile: before.profile, node: before.node, editable: true, pending: true},
	} {
		if sameAWGState(different, plan) {
			t.Fatal("changed transport accepted")
		}
	}
}

func TestAWGInstallerFailsBeforeActivation(t *testing.T) {
	dir := t.TempDir()
	want := errors.New("checksum failed")
	calls := 0
	err := stageAWGClient(dir, func(url, target, sum string, n int64) error { calls++; return want })
	if !errors.Is(err, want) || calls != 1 {
		t.Fatal("continued after failed download", err)
	}
	err = stageAWGClient(dir, func(url, target, sum string, n int64) error { return os.WriteFile(target, []byte("short"), 0600) })
	if err == nil {
		t.Fatal("accepted a truncated client")
	}
}
