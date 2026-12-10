package main

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

// This is an opt-in channel, never a substitute for a normal stable update.
// Pin both programs to the same upstream build. No URLs or checksums come
// from a browser, a mirror, an untrusted profile or the latest release.
const (
	awgBase       = "1.106.4"
	awgTag        = "v1.106.4-r2"
	awgLong       = "1.106.4-239-t6a92d9121"
	awgReleaseURL = "https://github.com/LiuTangLei/tailscale/releases/download/" + awgTag + "/"
	awgCLISHA     = "ce05ca3398adfb655991addfd17263185f057b93a0a3fd435aa18639786bc0b1"
	awgDaemonSHA  = "1dd827f150763e7eb28045f3049c0a1690d709ca9dc8112d300c3af908c33dcf"
)

var awgFiles = [...]struct {
	name, sum string
	size      int64
}{
	{"tailscale", awgCLISHA, 32262505},
	{"tailscaled", awgDaemonSHA, 47085037},
}

var awgIdentity struct {
	sync.Mutex
	path  string
	files clientFileState
	match bool
}

func awgClientInstalled(s *Service) bool {
	if s == nil || s.ts == nil || s.ts.bin == "" {
		return false
	}
	bin := s.ts.bin
	files := installedClientFiles(bin)
	if files[0].size != awgFiles[0].size || files[1].size != awgFiles[1].size {
		return false
	}
	awgIdentity.Lock()
	defer awgIdentity.Unlock()
	if awgIdentity.path == bin && awgIdentity.files == files && awgIdentity.match {
		return true
	}
	for _, b := range awgFiles {
		v, err := digestFile(filepath.Join(filepath.Dir(bin), b.name))
		if err != nil || v != b.sum {
			return false
		}
	}
	awgIdentity.path, awgIdentity.files, awgIdentity.match = bin, files, true
	return true
}

func awgReleaseInfo() M {
	return M{"current": awgTag[1:], "latest": awgTag[1:], "available": false, "channel": "awg", "source": awgReleaseURL, "checked_at": time.Now().Unix()}
}

func checkAWGBase(s *Service) error {
	before, err := s.ts.snapshot(true)
	if err != nil {
		return err
	}
	if gs(before, "backend_state") != "Running" || !gb(before, "online") || idOf(gm(before, "self")) == "" {
		return E("Подключите роутер к Tailscale перед заменой клиента", 409)
	}
	for _, v := range []string{versionOf(gs(before, "version")), installedBinaryVersion(s.ts.bin, "version"), installedBinaryVersion(filepath.Join(filepath.Dir(s.ts.bin), "tailscaled"), "--version")} {
		if v == "" || newer(v, awgBase) {
			return E("Невозможно подтвердить совместимость версии клиента без понижения", 409)
		}
	}
	return nil
}

func stageAWGClient(dir string, fetch func(string, string, string, int64) error) error {
	for _, b := range awgFiles {
		target := filepath.Join(dir, b.name)
		if err := fetch(awgReleaseURL+b.name+"-linux-arm64", target, b.sum, b.size); err != nil {
			return err
		}
		if info, err := os.Lstat(target); err != nil || !info.Mode().IsRegular() || info.Size() != b.size {
			return E("Некорректный файл клиента AWG")
		}
		if err := os.Chmod(target, 0700); err != nil {
			return err
		}
	}
	return nil
}

func installAWGClient(s *Service) (M, error) {
	return installClientPair(s, false, true)
}
