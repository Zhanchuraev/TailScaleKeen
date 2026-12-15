package main

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

//go:embed VERSION
var releaseVersion string

var Version = strings.TrimSpace(releaseVersion)

// M — динамический JSON-объект (аналог dict в Python).
type M = map[string]any

// Error — ошибка с HTTP-статусом и сообщением для пользователя.
type Error struct {
	Msg    string
	Status int
}

func (e *Error) Error() string { return e.Msg }

// E создаёт ошибку; статус по умолчанию 400.
func E(msg string, status ...int) *Error {
	s := 400
	if len(status) > 0 {
		s = status[0]
	}
	return &Error{Msg: msg, Status: s}
}

func asError(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// ---- помощники для динамических значений ----

func gs(m M, k string) string { s, _ := m[k].(string); return s }
func gb(m M, k string) bool   { b, _ := m[k].(bool); return b }
func gm(m M, k string) M      { x, _ := m[k].(M); return x }
func gl(m M, k string) []any  { x, _ := m[k].([]any); return x }

func strList(v any) []string {
	var out []string
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		for _, i := range x {
			if s, ok := i.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

// truthy повторяет «истинность» значений Python.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0
	case []any:
		return len(x) > 0
	case M:
		return len(x) > 0
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// ---- JSON-файлы ----

func writeJSON(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+filepath.Base(path)+"."+randHex(5))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readJSON возвращает пустой объект, если файла нет или он повреждён.
func readJSON(path string) M {
	b, err := os.ReadFile(path)
	if err != nil {
		return M{}
	}
	var m M
	if json.Unmarshal(b, &m) != nil || m == nil {
		return M{}
	}
	return m
}

func jsonBytes(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return bytes.TrimRight(buf.Bytes(), "\n")
}

// ---- скрытие секретов ----

var secretRE = regexp.MustCompile(`(?:(?:tskey|hskey)-[A-Za-z0-9_-]+|(?:nodekey|privkey|machinekey):[a-fA-F0-9]+)`)

func scrub(text string) string {
	s := secretRE.ReplaceAllString(text, "[hidden]")
	if len(s) > 24000 {
		r := []rune(s)
		if len(r) > 24000 {
			s = string(r[len(r)-24000:])
		}
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	return s
}

// ---- запуск внешних команд (никогда через shell) ----

type RunResult struct {
	Code   int
	Stdout string
	Stderr string
}

func run(args []string, timeout time.Duration, check bool, input string) (*RunResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "NO_PROXY=127.0.0.1,localhost")
	cmd.WaitDelay = 2 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	err := cmd.Run()
	res := &RunResult{Stdout: out.String(), Stderr: errb.String()}
	if err != nil {
		var ee *exec.ExitError
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return nil, E("Команда не завершилась вовремя. Проверьте состояние перед повтором.", 504)
		case errors.As(err, &ee):
			res.Code = ee.ExitCode()
		default:
			return nil, E("Не найден компонент: "+args[0], 503)
		}
	}
	if check && res.Code != 0 {
		msg := res.Stderr
		if msg == "" {
			msg = res.Stdout
		}
		if msg == "" {
			msg = "Ошибка команды"
		}
		return nil, E(scrub(msg), 502)
	}
	return res, nil
}

// ---- межпроцессная блокировка операций ----

func withOpLock(state string, fn func() error) error {
	return withOpLockWait(state, 0, fn)
}

// Only wait for the lock itself. An error after entering fn must never
// cause the operation (which may already have modified rules) to run twice.
func withOpLockWait(state string, wait time.Duration, fn func() error) error {
	f, err := os.OpenFile(filepath.Join(state, ".operation.lock"), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	deadline := time.Now().Add(wait)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		left := time.Until(deadline)
		if left <= 0 {
			return E("Выполняется другая операция Tailscale", 409)
		}
		time.Sleep(min(left, 50*time.Millisecond))
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

func errMsg(err error) string {
	if e, ok := asError(err); ok {
		return e.Msg
	}
	return fmt.Sprint(err)
}
