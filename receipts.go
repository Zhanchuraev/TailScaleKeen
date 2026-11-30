package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

var updateMessages = map[string]string{
	"preparing": "Подготовка обновления панели", "prepared": "Архив проверен, ожидается перезапуск панели",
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
		select {
		case helperSlots <- struct{}{}:
		default:
			s.jobs.lock.Unlock()
			continue
		}
		// A recovery operation may span several router commands. Let their
		// individual timeouts and transactional rollback complete before exiting.
		var failures M
		err := requestWorker(context.Background(), s.state, "maintenance", M{}, &failures)
		<-helperSlots
		s.jobs.lock.Unlock()
		if err != nil {
			failures = M{"maintenance": "worker unavailable"}
		}
		for task, failure := range failures {
			if previous[task] != failure {
				s.event("policy_sync_failed", M{"task": task, "kind": failure})
			}
		}
		previous = failures
	}
}
