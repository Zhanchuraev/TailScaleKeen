package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const (
	awgWait           = "Подтвердите новый транспорт или дождитесь возврата прежнего режима."
	awgWarning        = "Клиент Tailscale перезапустится. Туннель временно прервётся. На других устройствах нужен тот же профиль. Проверьте связь и подтвердите результат в течение 120 секунд, иначе роутер вернёт прежний режим."
	awgInstallWarning = "Будет установлен неофициальный совместимый клиент. Tailscale перезапустится, туннель временно прервётся. Подключение AWG потребует отдельного подтверждения."
	awgRestored       = "Восстановлен прежний транспорт Tailscale."
	awgRestoreFailed  = "Не удалось подтвердить возврат прежнего транспорта. Проверьте службу Tailscale и повторите откат."
	awgExpired        = "Время подтверждения истекло. Обновите состояние транспорта."
	awgTrialSeconds   = 120
)

type awgTrial struct {
	ID            string
	Node          string
	MachineDigest string
	Previous      M
	NextDigest    string
	Deadline      int64
	Phase         string
}

// A router may reboot without a real-time clock. If the stored deadline is
// now further away than a full trial, the clock moved backwards. Treat the
// trial as expired so a transport that broke connectivity cannot persist.
func (t *awgTrial) remaining(now int64) int64 {
	if t.Phase != "pending" || t.Deadline <= now || t.Deadline > now+awgTrialSeconds {
		return 0
	}
	return t.Deadline - now
}

func (s *Service) awgPath() string  { return filepath.Join(s.state, "awg-trial.private.json") }
func (s *Service) awgPending() bool { return fileExists(s.awgPath()) }
func (s *Service) awgReadTrial() (*awgTrial, error) {
	raw, e := os.ReadFile(s.awgPath())
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	var t awgTrial
	if e != nil || json.Unmarshal(raw, &t) != nil || t.ID == "" || t.Node == "" || t.Previous == nil || t.NextDigest == "" {
		return nil, E(awgRestoreFailed, 409)
	}
	return &t, nil
}
func (s *Service) awgPublicTrial() M {
	trial, e := s.awgReadTrial()
	if e != nil {
		return M{"phase": "error"}
	}
	if trial == nil || trial.Phase == "applying" {
		return nil
	}
	return M{"id": trial.ID, "phase": trial.Phase, "remaining": trial.remaining(time.Now().Unix())}
}

func (s *Service) planAWG(params, snap, record, preview M) error {
	if !awgClientInstalled(s) {
		return E("Сначала установите совместимый клиент Tailscale.", 409)
	}
	profile, e := awgInput(params)
	if e != nil {
		return e
	}
	before, e := s.readAWG()
	if e != nil {
		return e
	}
	return prepareAWGPlan(profile, before, snap, record, preview)
}

func prepareAWGPlan(profile M, before awgState, snap, record, preview M) error {
	if !before.editable {
		return E(awgExternal, 409)
	}
	if before.node != idOf(gm(snap, "self")) || gs(snap, "backend_state") != "Running" || !gb(snap, "online") {
		return E("Сначала подключите роутер к сети Tailscale", 409)
	}
	if netEqual(before.profile, profile) {
		return E("Этот профиль уже используется.")
	}
	record["params"] = M{"profile": profile}
	record["awg_revision"] = policyRevision(before.profile)
	record["awg_node"] = before.node
	changes := []M{{"name": "Транспорт Tailscale", "before": awgLabel(awgMode(before.profile)), "after": awgLabel(awgMode(profile))}}
	if len(profile) > 0 {
		changes = append(changes, M{"name": "Общий профиль AWG", "before": len(before.profile) > 0, "after": "Новый профиль"})
	}
	preview["changes"] = changes
	preview["message"] = awgWarning
	return nil
}

type awgRuntime struct {
	s            *Service
	read         func() (awgState, error)
	patch        func(string, M) error
	restart      func(string, M) error
	startStopped func(*awgTrial) (awgState, error)
}

func (s *Service) awgOperations() awgRuntime {
	return awgRuntime{s, s.readAWG, func(node string, p M) error {
		socket, e := awgSocket(node)
		if e != nil {
			return e
		}
		return patchAWGLocal(socket, p)
	}, s.restartAWG, s.startStoppedAWG}
}

func (a awgRuntime) apply(record M, log func(string)) (M, error) {
	s := a.s
	if s.awgPending() {
		return nil, E(awgWait, 409)
	}
	before, e := a.read()
	if e != nil || !before.editable || before.node != gs(record, "awg_node") || policyRevision(before.profile) != gs(record, "awg_revision") {
		return nil, E(awgChanged, 409)
	}
	profile := gm(gm(record, "params"), "profile")
	if profile == nil {
		return nil, E(awgBadProfile)
	}
	t := &awgTrial{ID: randHex(16), Node: before.node, Previous: before.profile, NextDigest: policyRevision(profile), Phase: "applying"}
	if identity := machineIdentity(); len(identity) > 0 {
		t.MachineDigest = policyRevision(M{"identity": identity})
	}
	if e = writeJSON(s.awgPath(), t); e != nil {
		return nil, E("Не удалось подготовить откат транспорта.", 500)
	}
	log("Сохраняю настройки транспорта и перезапускаю Tailscale.")
	e = a.patch(t.Node, profile)
	if e == nil {
		e = a.restart(t.Node, profile)
	}
	if e == nil {
		t.Deadline = time.Now().Unix() + awgTrialSeconds
		t.Phase = "pending"
		e = writeJSON(s.awgPath(), t)
	}
	if e != nil {
		if a.restore(t) != nil {
			return nil, E(awgRestoreFailed, 500)
		}
		return nil, E("Переключение не удалось. Восстановлен прежний транспорт Tailscale.", 502)
	}
	return M{"message": "Проверьте связь с другим устройством и подтвердите сохранение транспорта.", "awg_trial": s.awgPublicTrial()}, nil
}

func (a awgRuntime) restore(t *awgTrial) (err error) {
	s := a.s
	defer func() {
		if err != nil {
			t.Phase = "failed"
			_ = writeJSON(s.awgPath(), t)
			s.event("awg_rollback_failed", M{})
		} else {
			s.event("awg_rolled_back", M{})
		}
	}()
	current, e := a.read()
	if e != nil && a.startStopped != nil {
		current, e = a.startStopped(t)
	}
	if e != nil || current.node != t.Node || !current.editable {
		return E(awgRestoreFailed, 409)
	}
	// Do not overwrite a replacement node, a QUIC profile, or an external edit.
	if !netEqual(current.profile, t.Previous) {
		if policyRevision(current.profile) != t.NextDigest || a.patch(t.Node, t.Previous) != nil {
			return E(awgRestoreFailed, 409)
		}
	}
	if a.restart(t.Node, t.Previous) != nil {
		return E(awgRestoreFailed, 500)
	}
	if e = os.Remove(s.awgPath()); e != nil {
		return E(awgRestoreFailed, 500)
	}
	return nil
}

func (a awgRuntime) finish(id string, confirm bool) (M, error) {
	s := a.s
	t, e := s.awgReadTrial()
	if e != nil {
		return nil, e
	}
	if t == nil || t.ID != id || t.Phase == "applying" {
		return nil, E(awgExpired, 409)
	}
	if !confirm {
		if e = a.restore(t); e != nil {
			return nil, e
		}
		return M{"message": awgRestored}, nil
	}
	if t.remaining(time.Now().Unix()) == 0 {
		return nil, E(awgExpired, 409)
	}
	current, e := a.read()
	if e != nil || current.node != t.Node || !current.editable || policyRevision(current.profile) != t.NextDigest {
		return nil, E(awgChanged, 409)
	}
	if t.remaining(time.Now().Unix()) == 0 {
		return nil, E(awgExpired, 409)
	}
	if e = os.Remove(s.awgPath()); e != nil {
		return nil, E(awgWait, 500)
	}
	s.event("awg_confirmed", M{})
	return M{"message": "Транспорт Tailscale сохранён."}, nil
}

func (s *Service) confirmAWG(id string) (result M, err error) {
	err = withOpLock(s.state, func() error {
		var e error
		result, e = s.awgOperations().finish(id, true)
		return e
	})
	return
}

func (a awgRuntime) recoverExpired() error {
	t, e := a.s.awgReadTrial()
	if e != nil || t == nil || t.Phase == "failed" || t.remaining(time.Now().Unix()) > 0 {
		return e
	}
	return a.restore(t)
}

// Recovery is independent of the browser and runs again after a panel restart.
// An interrupted apply has no deadline. The shared operation lock distinguishes
// a live apply from one orphaned by a power loss or terminated process.
func (s *Service) watchAWG(stop <-chan struct{}) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		if s.awgPending() && s.jobs.lock.TryLock() {
			_ = withOpLock(s.state, s.awgOperations().recoverExpired)
			s.jobs.lock.Unlock()
		}
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
	}
}
