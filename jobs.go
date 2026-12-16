package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
)

var jobIDRE = regexp.MustCompile(`^[0-9a-f]{24}$`)

type Jobs struct {
	state              string
	dir                string
	lock               sync.Mutex
	linkMu             sync.Mutex
	loginJob, loginURL string
	loginUntil         time.Time
	recovered          bool
}

func NewJobs(state string) *Jobs {
	dir := filepath.Join(state, "jobs")
	_ = os.MkdirAll(dir, 0o700)
	return &Jobs{state: state, dir: dir}
}

func (j *Jobs) files() []string {
	list, _ := filepath.Glob(filepath.Join(j.dir, "*.json"))
	return list
}

func startedAt(m M) float64 {
	f, _ := m["started_at"].(float64)
	return f
}

// During an upgrade or a process restart, an earlier detached worker can
// still own the shared lock. Defer recovery until both locks are free.
func (j *Jobs) recoverPending() {
	if !j.lock.TryLock() {
		return
	}
	defer j.lock.Unlock()
	if j.recovered {
		return
	}
	err := withOpLock(j.state, func() error {
		for _, path := range j.files() {
			old := readJSON(path)
			if gs(old, "state") == "running" {
				old["state"] = "interrupted"
				old["error"] = "Панель была перезапущена. Проверьте состояние перед повтором."
				if err := writeJSON(path, old); err != nil {
					return err
				}
			}
		}
		return nil
	})
	j.recovered = err == nil
}

func (j *Jobs) list() []M {
	var items []M
	for _, p := range j.files() {
		if m := readJSON(p); len(m) > 0 {
			items = append(items, m)
		}
	}
	sort.SliceStable(items, func(a, b int) bool { return startedAt(items[a]) > startedAt(items[b]) })
	if len(items) > 30 {
		items = items[:30]
	}
	if items == nil {
		items = []M{}
	}
	return items
}

func (j *Jobs) prune() {
	type pair struct {
		path string
		m    M
	}
	var items []pair
	for _, p := range j.files() {
		items = append(items, pair{p, readJSON(p)})
	}
	sort.SliceStable(items, func(a, b int) bool { return startedAt(items[a].m) > startedAt(items[b].m) })
	if len(items) <= 100 {
		return
	}
	for _, it := range items[100:] {
		if gs(it.m, "state") != "running" {
			os.Remove(it.path)
		}
	}
}

func (j *Jobs) clearLogin() {
	j.linkMu.Lock()
	defer j.linkMu.Unlock()
	j.loginJob, j.loginURL, j.loginUntil = "", "", time.Time{}
}

func (j *Jobs) get(id string) (M, error) {
	if !jobIDRE.MatchString(id) {
		return nil, E("Задание не найдено", 404)
	}
	p := filepath.Join(j.dir, id+".json")
	if _, err := os.Stat(p); err != nil {
		return nil, E("Задание не найдено", 404)
	}
	m := readJSON(p)
	j.linkMu.Lock()
	defer j.linkMu.Unlock()
	if id == j.loginJob && time.Now().Before(j.loginUntil) {
		if result := gm(m, "result"); gb(result, "needs_login") {
			result["auth_url"] = j.loginURL
		}
	}
	return m, nil
}

// start запускает fn в горутине под блокировкой операций; возвращает копию начальной записи.
func (j *Jobs) start(label string, fn func(log func(string)) (any, error)) (M, error) {
	return j.startTracked(label, "", "", fn)
}
func (j *Jobs) startTracked(label, id, version string, fn func(func(string)) (any, error)) (M, error) {
	if id == "" {
		id = randHex(12)
	}
	if !jobIDRE.MatchString(id) {
		return nil, E("Неверный идентификатор задания")
	}
	if !j.lock.TryLock() {
		return nil, E("Другая операция ещё выполняется", 409)
	}
	j.prune()
	path := filepath.Join(j.dir, id+".json")
	started := float64(time.Now().UnixNano()) / 1e9
	rec := M{"id": id, "label": label, "state": "running", "started_at": started, "log": []M{}}
	if version != "" {
		rec["panel_update_version"] = version
	}
	if err := writeJSON(path, rec); err != nil {
		j.lock.Unlock()
		return nil, E("Не удалось запустить операцию. Проверьте состояние перед повтором.", 500)
	}
	initial := M{"id": id, "label": label, "state": "running", "started_at": started, "log": []M{}}

	go func() {
		defer j.lock.Unlock()
		var logs []M
		log := func(text string) {
			logs = append(logs, M{"at": time.Now().Unix(), "text": scrub(text)})
			if len(logs) > 80 {
				logs = logs[len(logs)-80:]
			}
			rec["log"] = append([]M(nil), logs...)
			_ = writeJSON(path, rec)
		}
		err := withOpLock(j.state, func() error {
			res, err := fn(log)
			if err != nil {
				return err
			}
			if result, ok := res.(M); ok && gb(result, "needs_login") {
				// A browser sign-in link is short-lived. Never persist it in job history.
				j.linkMu.Lock()
				j.loginJob, j.loginURL, j.loginUntil = id, gs(result, "auth_url"), time.Now().Add(5*time.Minute)
				j.linkMu.Unlock()
				delete(result, "auth_url")
			}
			rec["result"] = res
			rec["state"] = "done"
			return nil
		})
		if err != nil {
			rec["state"] = "error"
			rec["error"] = scrub(errMsg(err))
		}
		rec["finished_at"] = float64(time.Now().UnixNano()) / 1e9
		_ = writeJSON(path, rec)
	}()
	return initial, nil
}
