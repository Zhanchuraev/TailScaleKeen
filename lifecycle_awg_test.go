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
	if gb(awgReleaseInfo(), "available") || gs(awgReleaseInfo(), "channel") != "awg" {
		t.Fatal("incorrect update channel")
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
