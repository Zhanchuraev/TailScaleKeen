package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	hookFix         = "policy-hook-fix"
	hookRestore     = "policy-hook-restore"
	hookChanged     = "Состояние обработчика изменилось. Повторите проверку."
	hookBackupError = "Не удалось проверить резервную копию обработчика."
	hookWriteError  = "Не удалось записать обработчик. Проверьте его состояние."
	hookLimit       = 64 << 10
)

type policyHookFiles struct {
	opt, state           string
	slowShape, fastShape string
}

func newPolicyHookFiles(opt, state string) policyHookFiles {
	return policyHookFiles{opt, state, blockingInitShape, refreshInitShape}
}

func (h policyHookFiles) path() string {
	return filepath.Join(h.opt, "etc/ndm/netfilter.d/95-tailscale-policy.sh")
}
func (h policyHookFiles) backup() string { return filepath.Join(h.state, "policy-hook-v1.bak") }

type hookFile struct {
	text     string
	mode     os.FileMode
	readOnly bool
}

func hookTrusted(st os.FileInfo) bool {
	meta, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(meta.Uid) == os.Geteuid() && st.Mode()&0022 == 0 && (st.IsDir() || meta.Nlink == 1)
}

// The panel never executes inspected files. Restrict writes to regular files
// under trusted directories and reject redirects in any path component.
func readHook(path, base string, backup bool) (hookFile, error) {
	var zero hookFile
	if !filepath.IsAbs(base) {
		return zero, os.ErrInvalid
	}
	readOnly := false
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		st, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			if dir == base || dir == "/" {
				return zero, nil
			}
			continue
		}
		if err != nil || !st.IsDir() {
			return zero, os.ErrPermission
		}
		// Some Entware builds keep the packaging UID on ndm directories.
		// Read root-owned regular scripts there, but do not replace them.
		if !hookTrusted(st) {
			if backup {
				return zero, os.ErrPermission
			}
			readOnly = true
		}
		if dir == base || dir == "/" {
			break
		}
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return zero, nil
	}
	if err != nil || !st.Mode().IsRegular() || !hookTrusted(st) || st.Size() > hookLimit || st.Mode()&^os.ModePerm != 0 {
		return zero, os.ErrPermission
	}
	if (backup && st.Mode() != 0600) || (!backup && st.Mode()&0100 == 0) {
		return zero, os.ErrPermission
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	now, err := f.Stat()
	if err != nil || !os.SameFile(st, now) || !now.Mode().IsRegular() || !hookTrusted(now) || now.Mode() != st.Mode() {
		return zero, os.ErrPermission
	}
	b, err := io.ReadAll(io.LimitReader(f, hookLimit+1))
	if err != nil || int64(len(b)) != st.Size() {
		return zero, os.ErrInvalid
	}
	return hookFile{string(b), st.Mode(), readOnly}, nil
}

type hookInspection struct {
	state, revision          string
	wait                     int
	mode                     os.FileMode
	original, target, backup string
	saved                    bool
}

func (v hookInspection) public() M {
	return M{"state": v.state, "revision": v.revision, "can_fix": v.state == "risk" && v.target != "", "can_restore": v.state == "repaired", "wait_seconds": v.wait}
}

func (h policyHookFiles) inspect() hookInspection {
	v := hookInspection{state: "unknown"}
	backup, err := readHook(h.backup(), h.state, true)
	if err != nil {
		return hookInspection{state: "changed"}
	}
	v.saved = backup.mode != 0
	if v.saved {
		v.state = "changed"
	}
	hook, err := readHook(h.path(), h.opt, false)
	if err != nil {
		return v
	}
	if hook.mode == 0 && !v.saved {
		return hookInspection{state: "clear"}
	}
	init, err := readHook(filepath.Join(h.opt, "etc/init.d/S07tailscale-policy"), h.opt, false)
	if err != nil || init.mode == 0 {
		return v
	}
	v.mode = hook.mode
	v.original = hook.text
	shape := initShape(init.text)
	if shape == h.fastShape && hook.text == refreshHook && !v.saved {
		return hookInspection{state: "protected"}
	}
	if !v.saved && hook.text == legacyNativeHook && (init.text == legacyNativeInit || nativeDigest(init.text) == legacyShellInitDigest) {
		return hookInspection{state: "clear"}
	}

	// A risk may be reported for a custom script. A repair requires a full
	// template match and an exact, single-purpose restart callback.
	if !v.saved && !hookRestart.MatchString(hook.text) {
		return v
	}
	wait := hookWait.FindStringSubmatch(init.text)
	if wait == nil || !strings.Contains(init.text, "\n    if wait_for_exit_default; then") ||
		!strings.Contains(init.text, "\n    configure_headscale_policy\n") ||
		!strings.Contains(init.text, "\n    restart) stop; start ;;") {
		return v
	}

	if !hook.readOnly && !init.readOnly && (hook.text == blockingHook || v.saved) {
		switch shape {
		case h.slowShape:
			v.target = filterCallback(init.text)
		case h.fastShape:
			v.target = refreshHook
		}
	}
	if v.target != "" {
		v.backup = fmt.Sprintf("v1 %o %o %s %s\n%s", hook.mode, init.mode, nativeDigest(init.text), nativeDigest(v.target), blockingHook)
	}
	if v.saved && (v.target == "" || backup.text != v.backup || (hook.text != blockingHook && hook.text != v.target)) {
		return v
	}
	if v.saved && hook.text == v.target {
		v.state = "repaired"
	} else {
		v.state = "risk"
		v.wait, _ = strconv.Atoi(wait[1])
	}
	v.revision = nativeDigest(fmt.Sprintf("%o:%o:%s:%s:%s", hook.mode, init.mode, nativeDigest(init.text), nativeDigest(hook.text), nativeDigest(backup.text)))
	return v
}

func (v hookInspection) validate(action string, p M) error {
	if len(p) != 1 || v.revision == "" || p["hook_revision"] != v.revision ||
		!(action == hookFix && v.state == "risk" && v.target != "" || action == hookRestore && v.state == "repaired") {
		return E(hookChanged, 409)
	}
	return nil
}

func (h policyHookFiles) prepare(action string, p, preview M) error {
	if err := h.inspect().validate(action, p); err != nil {
		return err
	}
	before, after := "Перезапуск S07", "Быстрая проверка"
	preview["message"] = "Панель сохранит копию обработчика 95 и заменит перезапуск S07 быстрой проверкой правил при следующем событии сети."
	if action == hookRestore {
		before, after = after, before
		preview["message"] = "Вернётся исходный обработчик 95. Ожидание Exit Node может снова задерживать обновление правил сети."
	}
	preview["changes"] = []M{{"name": "Обновление правил сети", "before": before, "after": after}}
	return nil
}

func createHookBackup(path, contents string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.WriteString(contents); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Called inside the existing job lock. A saved copy is reusable only for
// the exact same pair, including modes. Never replace a different backup.
func (h policyHookFiles) apply(action string, p M) (M, error) {
	v := h.inspect()
	if err := v.validate(action, p); err != nil {
		return nil, err
	}
	if !v.saved {
		if createHookBackup(h.backup(), v.backup) != nil {
			return nil, E(hookBackupError)
		}
		checked := h.inspect()
		if checked.state != "risk" || !checked.saved || checked.backup != v.backup {
			return nil, E(hookBackupError)
		}
		v = checked
	}
	target, want := v.target, "repaired"
	if action == hookRestore {
		target, want = blockingHook, "risk"
	}
	// Staging files have no .sh suffix. No service is invoked during a swap.
	path := h.path()
	f, err := os.CreateTemp(filepath.Dir(path), ".tsk-95-*")
	if err != nil {
		return nil, E(hookWriteError)
	}
	defer os.Remove(f.Name())
	if _, err = f.WriteString(target); err == nil {
		err = f.Chmod(v.mode)
	}
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil || closed != nil {
		return nil, E(hookWriteError)
	}
	if now := h.inspect(); now.revision != v.revision {
		return nil, E(hookChanged, 409)
	}
	if os.Rename(f.Name(), path) != nil {
		return nil, E(hookWriteError)
	}
	checked := h.inspect()
	if checked.state != want || checked.original != target || checked.backup != v.backup || !checked.saved {
		// Undo only our own replacement. Never overwrite an external edit.
		if live, e := readHook(path, h.opt, false); e == nil && !live.readOnly && live.text == target && live.mode == v.mode {
			_ = nativeAtomic(path, []byte(v.original), v.mode)
		}
		return nil, E(hookWriteError)
	}
	return checked.public(), nil
}
