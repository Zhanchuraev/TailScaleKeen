package main

import (
	"errors"
	"os"
	"path/filepath"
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

// The last shell implementation shipped with 1.12.0. Only its exact digest
// and the matching migration record authorize an in-place conversion.
const legacyShellInitDigest = "b55f72b2f324dec76576e4865040d878dd755670b08112278d9c0fb6124af3be"
const legacyStatusPath = "/tmp/tailscale-policy.status"

func recognizedLegacyInit(hash string) bool {
	return hash == legacyShellInitDigest || hash == nativeDigest(legacyNativeInit)
}

func (u *legacyUpdate) owned() bool {
	rec, err := u.r.legacyRecord()
	if err != nil || rec.State != "done" {
		return false
	}
	hash := ""
	for _, f := range rec.Files {
		if f.Path == legacyInit {
			if hash != "" || !recognizedLegacyInit(f.After) {
				return false
			}
			hash = f.After
		}
	}
	if hash == "" {
		return false
	}
	for path, want := range map[string]string{legacyInit: hash, "/opt/bin/tailscalekeen": nativeDigest(launcherScript)} {
		st, err := os.Lstat(u.r.path(path))
		if err != nil || !st.Mode().IsRegular() || st.Mode()&0111 == 0 || st.Size() > 4096 {
			return false
		}
		b, err := os.ReadFile(u.r.path(path))
		if err != nil || nativeDigest(string(b)) != want {
			return false
		}
	}
	return true
}

// Called only for a running service stopped by this upgrade. Restore both
// original files before the old binary is asked to restart on rollback.
func (u *legacyUpdate) upgradeInit(originals *[]savedFile) error {
	if !u.stopped || !u.owned() {
		return E("Изменилась интеграция S07, обновление отменено")
	}
	init, err := snapshotFile(u.r.path(legacyInit))
	if err != nil {
		return err
	}
	if string(init.data) == legacyNativeInit {
		return nil
	}
	journal, err := snapshotFile(filepath.Join(u.r.s.state, "native-legacy.json"))
	if err != nil {
		return err
	}
	if nativeDigest(string(init.data)) != legacyShellInitDigest || strings.Count(string(journal.data), legacyShellInitDigest) != 1 {
		return E("Не удалось подтвердить предыдущую версию S07")
	}
	// Preserve the original migration's backups, before-digests and metadata.
	updated := strings.Replace(string(journal.data), legacyShellInitDigest, nativeDigest(legacyNativeInit), 1)
	*originals = append(*originals, init, journal)
	if err = putFile(init.path, []byte(legacyNativeInit), init.mode); err != nil {
		return err
	}
	return putFile(journal.path, []byte(updated), journal.mode)
}

func (u *legacyUpdate) daemon() serviceProcess {
	s := u.r.initService(true)
	pid, err := s.pid()
	if err != nil {
		return serviceInactive
	}
	state, _ := s.process(pid)
	return state
}

func (u *legacyUpdate) stop() error {
	if !u.owned() || u.daemon() == serviceInactive {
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
	if u.daemon() != serviceInactive {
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
		case serviceInactive:
			continue
		case servicePrevious:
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
