package main

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var updateMessages = map[string]string{
	"preparing": "Подготовка обновления панели", "prepared": "Релиз проверен, ожидается перезапуск панели",
	"installing": "Установка новой версии панели", "checking": "Проверка запуска новой версии панели",
	"done": "Обновление панели завершено", "error": "Обновление панели не завершено. Подробности доступны после входа.",
	"rolled_back": "Обновление отменено, восстановлена предыдущая версия панели",
}
var releaseVersionRE = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){2}$`)

func (s *Service) updateRecord() M {
	return readJSON(filepath.Join(s.state, "panel-update", "transaction.json"))
}
func (s *Service) updateActive() bool {
	switch gs(s.updateRecord(), "state") {
	case "prepared", "installing", "checking":
		return true
	}
	return false
}
func (s *Service) updateStatus() M {
	record := s.updateRecord()
	for _, k := range []string{"token", "files", "before_config", "before_manifest"} {
		delete(record, k)
	}
	return record
}

// Match the legacy, strictly allowlisted unauthenticated receipt during service restarts.
func publicReceipt(record M) M {
	state := gs(record, "state")
	msg, ok := updateMessages[state]
	if !ok {
		return M{}
	}
	result := M{"state": state, "message": msg}
	if id := gs(record, "id"); jobIDRE.MatchString(id) {
		result["id"] = id
	}
	if v := gs(record, "version"); releaseVersionRE.MatchString(v) {
		result["version"] = v
	}
	for _, key := range []string{"started_at", "finished_at"} {
		if t, ok := record[key].(float64); ok && t >= 0 && t <= 253402300799 {
			result[key] = int64(t)
		}
	}
	return result
}

func (s *Service) publicUpdate(query url.Values) M {
	id := query.Get("update_id")
	if query.Has("update_id") && !jobIDRE.MatchString(id) {
		return M{}
	}
	record := s.updateRecord()
	if id == "" || gs(record, "id") == id {
		return publicReceipt(record)
	}
	job, err := s.jobs.get(id)
	if err != nil || gs(job, "id") != id || gs(job, "panel_update_version") == "" {
		return M{}
	}
	if archived := gm(job, "panel_update_receipt"); gs(archived, "id") == id {
		return publicReceipt(archived)
	}
	state := gs(job, "state")
	switch state {
	case "running":
		state = "preparing"
	case "interrupted", "error":
		state = "error"
	case "done":
		if changed, ok := gm(job, "result")["changed"].(bool); !ok || changed {
			return M{}
		}
	default:
		return M{}
	}
	job["state"], job["version"] = state, job["panel_update_version"]
	return publicReceipt(job)
}

func (s *Service) maintain(stop <-chan struct{}) {
	awgDone := make(chan struct{})
	go func() { defer close(awgDone); s.watchAWG(stop) }()
	defer func() { <-awgDone }()
	previous := M{}
	for {
		select {
		case <-stop:
			return
		case <-time.After(20 * time.Second):
		}
		s.jobs.recoverPending()
		s.prunePlans()
		_, pendingErr := os.Stat(filepath.Join(s.state, "lan-access-pending.json"))
		target := gs(readJSON(filepath.Join(s.state, "egress.json")), "target")
		if !s.updateActive() && !gb(s.config, "managed_policy_sync") && (target == "" || target == "system") && gs(s.lanCurrent(), "mode") == "off" && os.IsNotExist(pendingErr) {
			continue
		}
		if !s.jobs.lock.TryLock() {
			continue
		}
		failures := M{}
		err := withOpLock(s.state, func() error {
			runTask := func(name string, fn func() (any, error)) {
				if _, e := fn(); e != nil {
					failures[name] = scrub(errMsg(e))
				}
			}
			if s.updateActive() {
				runTask("panel_update", func() (any, error) { return lifecycleOp(s, "panel-recover", M{}) })
			}
			if !os.IsNotExist(pendingErr) || gs(s.lanCurrent(), "mode") != "off" {
				runTask("lan_access", func() (any, error) { return networkOp(s, "lan-recover", M{}) })
			}
			if gb(s.config, "managed_policy_sync") {
				runTask("policies", func() (any, error) {
					snap, e := s.ts.snapshot(true)
					if e != nil {
						return nil, e
					}
					if gs(snap, "backend_state") != "Running" || !gb(snap, "online") {
						return nil, nil
					}
					if _, e = routerOp(s, "integration-sync", M{"snapshot": snap}); e != nil {
						return nil, e
					}
					return routerOp(s, "policy-sync", M{"has_exit": gs(gm(snap, "prefs"), "ExitNodeID") != ""})
				})
			}
			if target != "" && target != "system" {
				runTask("egress", func() (any, error) { return networkOp(s, "egress-sync", M{}) })
			}
			return nil
		})
		s.jobs.lock.Unlock()
		if err != nil {
			if e, ok := asError(err); ok && e.Status == 409 {
				continue
			}
			failures["maintenance"] = scrub(errMsg(err))
		}
		for task, reason := range failures {
			if previous[task] != reason {
				s.event("policy_sync_failed", M{"task": task, "reason": reason})
			}
		}
		for task := range previous {
			if _, exists := failures[task]; !exists {
				s.event("policy_sync_recovered", M{"task": task})
			}
		}
		previous = failures
	}
}
