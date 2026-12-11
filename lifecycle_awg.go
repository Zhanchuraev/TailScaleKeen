package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	awgUnknown       = "unverified"
	awgChannelError  = "Не удалось подтвердить установленную сборку Tailscale-AWG. Замена клиента заблокирована."
	awgUpdateChanged = "Выпуск Tailscale-AWG изменился или не проверен. Повторите проверку обновлений."
	awgUpdateWarning = "Будет обновлён неофициальный клиент Tailscale-AWG от LiuTangLei. Панель проверит SHA-256 обоих файлов и сохранит текущий транспорт и профиль. Туннель временно прервётся."
)

var awgIdentity struct {
	sync.Mutex
	path  string
	files clientFileState
	tag   string
}

func awgBinaryTag(bin string) string {
	files := installedClientFiles(bin)
	awgIdentity.Lock()
	defer awgIdentity.Unlock()
	if awgIdentity.path == bin && awgIdentity.files == files {
		return awgIdentity.tag
	}
	tag := ""
	for candidate, pair := range awgKnownPairs {
		if files[0].size != pair[0].size && files[1].size != pair[1].size {
			continue
		}
		// A partial replacement or a bad checksum must not opt into stable.
		tag = awgUnknown
		if files[0].size != pair[0].size || files[1].size != pair[1].size {
			continue
		}
		valid := true
		for _, b := range pair {
			v, err := digestFile(filepath.Join(filepath.Dir(bin), b.name))
			if err != nil || v != b.sum {
				valid = false
				break
			}
		}
		if valid {
			tag = candidate
			break
		}
	}
	awgIdentity.path, awgIdentity.files, awgIdentity.tag = bin, files, tag
	return tag
}

// Receipts and a fork-specific prefs field can veto a stock install but never
// prove an AWG revision. Only a complete, matching binary pair can do that.
func currentAWG(s *Service) string {
	if s == nil || s.ts == nil || s.ts.bin == "" {
		return ""
	}
	if tag := awgBinaryTag(s.ts.bin); tag != "" {
		return tag
	}
	if gs(readJSON(filepath.Join(s.state, "client-update", "receipt.json")), "channel") == "awg" {
		return awgUnknown
	}
	s.ts.mu.Lock()
	defer s.ts.mu.Unlock()
	if gb(s.ts.cache, "awg_capable") {
		return awgUnknown
	}
	for _, version := range awgRunningVersions {
		if gs(s.ts.cache, "version") == version {
			return awgUnknown
		}
	}
	return ""
}

// The installer can run without a dashboard snapshot, e.g. after the daemon
// was stopped. An independently installed fork may have no panel receipt.
func awgCLIHint(bin string) bool {
	r, err := run([]string{bin, "awg", "--help"}, 4*time.Second, false, "")
	return err == nil && strings.Contains(r.Stdout+r.Stderr, "tailscale awg [subcommand]")
}

func awgClientInstalled(s *Service) bool {
	_, known := awgKnownPairs[currentAWG(s)]
	return known
}

func awgReleaseInfo(current string) (M, error) {
	if _, ok := awgKnownPairs[current]; !ok {
		return nil, E(awgChannelError, 409)
	}
	raw, err := releaseMetadata(awgAPI, 512<<10)
	if err != nil {
		return nil, E("Не удалось проверить выпуски Tailscale-AWG на GitHub.", 503)
	}
	release, err := parseAWGRelease(raw, current)
	if err != nil {
		return nil, E(err.Error(), 502)
	}
	return M{"current": current, "latest": release.latest, "available": release.available, "blocked": release.blocked,
		"channel": "awg", "source": awgAPI, "checked_at": time.Now().Unix()}, nil
}

func checkAWGBase(s *Service) error {
	before, err := s.ts.snapshot(true)
	if err != nil {
		return err
	}
	if currentAWG(s) != "" {
		return E(awgChannelError, 409)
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
	return installClientPair(s, false, true, nil)
}

func (s *Service) planAWGUpdate(snap, record, preview M) error {
	current := currentAWG(s)
	if target := awgRunningVersions[current]; target == "" || gs(snap, "version") != target {
		return E(awgChannelError, 409)
	}
	info, err := s.clientInfo(true)
	if err != nil {
		return err
	}
	if gs(info, "channel") != "awg" || gs(info, "current") != current || !gb(info, "available") || gs(info, "latest") != awgTag {
		return E(awgUpdateChanged, 409)
	}
	state, err := s.readAWG()
	if err != nil {
		return err
	}
	if !state.editable || state.pending {
		return E(awgExternal, 409)
	}
	if state.node == "" || state.node != idOf(gm(snap, "self")) || !gb(snap, "online") || gs(snap, "backend_state") != "Running" {
		return E("Сначала подключите роутер к сети Tailscale", 409)
	}
	record["awg_current"], record["awg_target"] = current, awgTag
	record["awg_revision"], record["awg_node"] = policyRevision(state.profile), state.node
	preview["changes"] = []M{{"name": "Tailscale-AWG", "before": current, "after": awgTag}}
	preview["message"] = awgUpdateWarning
	return nil
}

func sameAWGState(state awgState, plan M) bool {
	return state.editable && !state.pending && state.node != "" && state.node == gs(plan, "awg_node") && policyRevision(state.profile) == gs(plan, "awg_revision")
}
