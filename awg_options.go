package main

import (
	"crypto/rand"
	"math/big"
	"strconv"
)

const (
	awgReturnWarning   = "Будет установлен официальный стабильный клиент Tailscale. Туннель временно прервётся. Устройство и настройки сети сохранятся."
	awgReturnBlocked   = "Сначала вернитесь к WireGuard и подтвердите соединение."
	awgOfficialChanged = "Версия официального клиента изменилась. Повторите проверку."
	awgExportBlocked   = "Нет активного профиля AWG для экспорта."
)

// Generation and export are explicit authenticated actions. Never include a
// profile in a dashboard, job, persistent editor history or activity log.
func generateAWGProfile() (M, error) {
	pick := func(lo, hi int64) int64 {
		n, err := rand.Int(rand.Reader, big.NewInt(hi-lo+1))
		if err != nil {
			panic(err)
		}
		return lo + n.Int64()
	}
	span := func(lo, hi int64) M { return M{"min": lo, "max": hi} }
	p := M{
		"jc": pick(3, 6), "jmin": pick(500, 700), "jmax": pick(800, 1000),
		"header_protection_key": randHex(32), "random_trailers": true,
		"content_padding_addition": span(5, 31),
		"rekey_after_time":         span(120, 165), "rekey_timeout": span(5, 7),
		"reject_after_time": span(180, 240), "keepalive_timeout": span(10, 15),
		"max_handshake_attempts": span(8, 12),
	}
	for i := 0; i < 4; i++ {
		suffix := strconv.Itoa(i + 1)
		p["s"+suffix] = pick(15, 32)
		lower := int64(i)*1000000000 + pick(100000, 899999900)
		p["h"+suffix] = span(lower, lower+pick(16, 96))
	}
	profile, err := awgInput(M{"mode": "awg", "profile": string(jsonBytes(p))})
	if err != nil {
		return nil, err
	}
	return M{"profile": profile}, nil
}

func (s *Service) exportAWG() (M, error) {
	if !awgClientInstalled(s) {
		return nil, E(awgExportBlocked, 409)
	}
	live, e := s.readAWG()
	if e != nil {
		return nil, e
	}
	if !live.editable || live.pending || live.node == "" || len(live.profile) == 0 {
		return nil, E(awgExportBlocked, 409)
	}
	return M{"profile": live.profile}, nil
}

func canLeaveAWG(live awgState) bool {
	return live.editable && !live.pending && live.node != "" && live.profile != nil && len(live.profile) == 0
}

func verifyOfficialRestore(tag string, snap M, live awgState) error {
	if _, ok := awgKnownPairs[tag]; !ok || gs(snap, "version") != awgRunningVersions[tag] {
		return E(awgChannelError, 409)
	}
	if !canLeaveAWG(live) {
		return E(awgReturnBlocked, 409)
	}
	if gs(snap, "backend_state") != "Running" || !gb(snap, "online") || live.node != idOf(gm(snap, "self")) {
		return E(awgChanged, 409)
	}
	return nil
}

func (s *Service) planOfficialRestore(snap, record, preview M) error {
	tag := currentAWG(s)
	if _, ok := awgKnownPairs[tag]; !ok {
		return E(awgChannelError, 409)
	}
	live, e := s.readAWG()
	if e != nil {
		return e
	}
	if e = verifyOfficialRestore(tag, snap, live); e != nil {
		return e
	}
	info, e := officialReleaseInfo(s)
	if e != nil {
		return e
	}
	if !canRestoreOfficial(info) {
		return E(awgOfficialChanged, 409)
	}
	record["awg_current"], record["awg_node"], record["official_target"] = tag, live.node, gs(info, "latest")
	preview["changes"] = []M{{"name": "Tailscale", "before": tag, "after": gs(info, "latest")}}
	preview["message"] = awgReturnWarning
	return nil
}
