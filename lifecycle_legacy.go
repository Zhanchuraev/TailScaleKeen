package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// S07 runs a second copy of the panel binary. A directory swap alone leaves
// its old inode running until reboot, even after the previous tree is removed.
type legacyUpdate struct {
	r                  *keenRouter
	control            func(string, string, time.Duration) error
	before             M
	stopped, attempted bool
}

func (u *legacyUpdate) owned() bool {
	rec, err := u.r.legacyRecord()
	if err != nil || rec.State != "done" || !slices.ContainsFunc(rec.Files, func(f legacyFile) bool {
		return f.Path == legacyInit && f.After == nativeDigest(legacyNativeInit)
	}) {
		return false
	}
	for path, content := range map[string]string{legacyInit: legacyNativeInit, "/opt/bin/tailscalekeen": launcherScript} {
		st, err := os.Lstat(u.r.path(path))
		if err != nil || !st.Mode().IsRegular() || st.Mode()&0111 == 0 || st.Size() != int64(len(content)) {
			return false
		}
		b, err := os.ReadFile(u.r.path(path))
		if err != nil || string(b) != content {
			return false
		}
	}
	return true
}

type legacyProcess uint8

const (
	legacyInactive legacyProcess = iota
	legacyPrevious
	legacyCurrent
)

// Never act on a PID alone. Accept a previous (possibly unlinked) panel
// only for stopping an older daemon, never as proof of successful activation.
func (u *legacyUpdate) daemon() legacyProcess {
	path := u.r.path("/tmp/tailscale-policy.pid")
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 16 {
		return legacyInactive
	}
	data, _ := os.ReadFile(path)
	pid := strings.TrimSpace(string(data))
	n, err := strconv.ParseUint(pid, 10, 31)
	if err != nil || n <= 1 || pid != strconv.FormatUint(n, 10) {
		return legacyInactive
	}
	proc := u.r.path("/proc/" + pid)
	args, err := os.ReadFile(filepath.Join(proc, "cmdline"))
	if err != nil || string(args) != appPath+"/"+serverFile+"\x00legacy-policy-daemon\x00" {
		return legacyInactive
	}
	exe := filepath.Join(proc, "exe")
	running, err := os.Stat(exe)
	if err != nil || !running.Mode().IsRegular() {
		return legacyInactive
	}
	current := u.r.path(appPath + "/" + serverFile)
	if installed, err := os.Lstat(current); err == nil && os.SameFile(running, installed) {
		return legacyCurrent
	}
	previous := filepath.Join(filepath.Dir(u.r.path(appPath)), ".tailscale-panel-previous", serverFile)
	if old, err := os.Lstat(previous); err == nil && os.SameFile(running, old) {
		return legacyPrevious
	}
	target, err := os.Readlink(exe)
	if err == nil && (target == previous+" (deleted)" || target == current+" (deleted)") {
		return legacyPrevious
	}
	return legacyInactive
}

const legacyStatusPath = "/tmp/tailscale-policy.status"

func (u *legacyUpdate) stop() error {
	if !u.owned() || u.daemon() == legacyInactive {
		return nil
	}
	if !u.attempted {
		u.before = readJSON(u.r.path(legacyStatusPath))
		_, routes := u.before["routes"].(float64)
		_, table := u.before["native_table"].(float64)
		_, mark := u.before["native_mark"].(float64)
		_, exit := u.before["exit_default"].(bool)
		if !routes || !table || !mark || !exit {
			return E("Не удалось проверить состояние политики S07 перед обновлением")
		}
	}
	err := u.control(u.r.path(legacyInit), "stop", 30*time.Second)
	if u.daemon() != legacyInactive {
		return errors.Join(err, E("Служба политики S07 не остановилась"))
	}
	u.stopped = true
	return err
}

func (u *legacyUpdate) start() error {
	if !u.owned() {
		return E("Изменилась интеграция S07, запуск отменён")
	}
	// S07 runs a synchronous sync before starting its daemon. Keep a handle
	// to the old atomic status file so its inode cannot be reused.
	status := u.r.path(legacyStatusPath)
	var prior os.FileInfo
	if old, err := os.Open(status); err == nil {
		defer old.Close()
		if prior, err = old.Stat(); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	u.attempted = true
	if err := u.control(u.r.path(legacyInit), "start", 30*time.Second); err != nil {
		return err
	}
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		st, err := os.Stat(status)
		if err != nil || os.SameFile(prior, st) {
			continue
		}
		switch u.daemon() {
		case legacyInactive:
			continue
		case legacyPrevious:
			return E("Служба S07 запустилась из предыдущей версии панели")
		}
		now := readJSON(status)
		for _, k := range []string{"routes", "native_table", "native_mark", "exit_default"} {
			if now[k] != u.before[k] {
				return E("Изменилось состояние политики S07: " + k)
			}
		}
		return nil
	}
	return E("Не подтверждён запуск политики S07 из установленной версии панели")
}
