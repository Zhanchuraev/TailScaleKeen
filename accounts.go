package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"golang.org/x/crypto/scrypt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// pbkdf2SHA256 — PBKDF2-HMAC-SHA256 (RFC 8018), без внешних зависимостей.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hLen := prf.Size()
	blocks := (keyLen + hLen - 1) / hLen
	dk := make([]byte, 0, blocks*hLen)
	u := make([]byte, hLen)
	var ctr [4]byte
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		ctr[0], ctr[1], ctr[2], ctr[3] = byte(block>>24), byte(block>>16), byte(block>>8), byte(block)
		prf.Write(ctr[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hLen:]
		copy(u, t)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

// Формат совместим с Python-версией: pbkdf2:sha256:600000$<salt>$<hex>.
func passwordHash(password string) string {
	salt := randHex(16)
	d := pbkdf2SHA256([]byte(password), []byte(salt), 600000, 32)
	return "pbkdf2:sha256:600000$" + salt + "$" + hex.EncodeToString(d)
}

func passwordCheck(stored, password string) bool {
	if utf8.RuneCountInString(password) > 256 {
		return false
	}
	parts := strings.Split(stored, "$")
	if len(parts) != 3 {
		return false
	}
	method := strings.Split(parts[0], ":")
	if method[0] == "scrypt" {
		if len(method) != 4 || len(parts[2]) != 128 {
			return false
		}
		n, e1 := strconv.Atoi(method[1])
		r, e2 := strconv.Atoi(method[2])
		p, e3 := strconv.Atoi(method[3])
		if e1 != nil || e2 != nil || e3 != nil || n < 2 || n > 65536 || n&(n-1) != 0 || r < 1 || r > 8 || p < 1 || p > 2 {
			return false
		}
		expected, err := hex.DecodeString(parts[2])
		if err != nil {
			return false
		}
		got, err := scrypt.Key([]byte(password), []byte(parts[1]), n, r, p, 64)
		return err == nil && hmac.Equal(got, expected)
	}
	if len(method) != 3 || method[0] != "pbkdf2" || method[1] != "sha256" {
		return false
	}
	iter, err := strconv.Atoi(method[2])
	if err != nil || iter < 100000 || iter > 2000000 {
		return false
	}
	got := hex.EncodeToString(pbkdf2SHA256([]byte(password), []byte(parts[1]), iter, 32))
	return hmac.Equal([]byte(got), []byte(parts[2]))
}

var usernameRE = regexp.MustCompile(`^[\p{L}\p{N}_.-]{1,64}$`)

func validateAccount(username, password, confirm any) (string, string, error) {
	u, ok := username.(string)
	if !ok || !usernameRE.MatchString(u) {
		return "", "", E("Логин: 1–64 буквы, цифры, точки, дефисы или подчёркивания.")
	}
	pw, ok := password.(string)
	if !ok || utf8.RuneCountInString(pw) < 6 || utf8.RuneCountInString(pw) > 256 {
		return "", "", E("Пароль: 6–256 знаков.")
	}
	c, ok := confirm.(string)
	if !ok || subtle.ConstantTimeCompare([]byte(pw), []byte(c)) != 1 {
		return "", "", E("Пароли не совпадают.")
	}
	return u, pw, nil
}

type Accounts struct {
	state string
	path  string
}

func NewAccounts(state string) *Accounts {
	return &Accounts{state: state, path: filepath.Join(state, "auth.json")}
}

func (a *Accounts) read() (M, error) {
	b, err := os.ReadFile(a.path)
	if os.IsNotExist(err) {
		return M{}, nil
	}
	bad := E("Не удалось прочитать учётную запись панели. Проверьте файл auth.json через SSH.", 503)
	if err != nil {
		return nil, bad
	}
	var m M
	if json.Unmarshal(b, &m) != nil {
		return nil, bad
	}
	if gs(m, "username") == "" || gs(m, "password_hash") == "" {
		return nil, E("Повреждена учётная запись панели. Проверьте файл auth.json через SSH.", 503)
	}
	return m, nil
}

func (a *Accounts) revision() string {
	b, err := os.ReadFile(a.path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (a *Accounts) epoch() string {
	st := readJSON(filepath.Join(a.state, "account-state.json"))
	gen, _ := st["generation"].(string)
	return a.revision() + gen
}

func (a *Accounts) clearOldSetup() {
	for _, n := range []string{"setup.token", "setup.json"} {
		os.Remove(filepath.Join(a.state, n))
	}
}

func (a *Accounts) ensure() error { return a.ensureAccount(false) }

func (a *Accounts) ensureAccount(locked bool) error {
	cfgPath := filepath.Join(a.state, "config.json")
	cfg := readJSON(cfgPath)
	_, noAuth := os.Stat(a.path)
	_, noState := os.Stat(filepath.Join(a.state, "account-state.json"))
	if truthy(cfg["auth_source"]) || (os.IsNotExist(noAuth) && os.IsNotExist(noState)) {
		var err error
		if locked {
			err = a.reset()
		} else {
			err = withOpLock(a.state, a.reset)
		}
		if err != nil {
			return err
		}
	}
	a.clearOldSetup()
	return nil
}

// reset стирает учётную запись: первый вход снова создаёт новую.
func (a *Accounts) reset() error {
	if err := os.MkdirAll(a.state, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(a.state, 0o700); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(a.state, "account-state.json"), M{"generation": randHex(16)}); err != nil {
		return err
	}
	cfgPath := filepath.Join(a.state, "config.json")
	cfg := readJSON(cfgPath)
	if _, ok := cfg["auth_source"]; ok {
		delete(cfg, "auth_source")
		if err := writeJSON(cfgPath, cfg); err != nil {
			return err
		}
	}
	if err := os.Remove(a.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	a.clearOldSetup()
	return nil
}

// Вызывающий держит operation lock.
func (a *Accounts) setup(fields M) error {
	cur, err := a.read()
	if err != nil {
		return err
	}
	if gs(cur, "password_hash") != "" {
		return E("Панель уже настроена", 409)
	}
	u, pw, err := validateAccount(fields["username"], fields["password"], fields["password_confirm"])
	if err != nil {
		return err
	}
	if err := writeJSON(a.path, M{"username": u, "password_hash": passwordHash(pw)}); err != nil {
		return E("Не удалось сохранить учётную запись", 500)
	}
	a.clearOldSetup()
	return nil
}

func (a *Accounts) change(fields M) (string, error) {
	cur, err := a.read()
	if err != nil {
		return "", err
	}
	old, _ := fields["current_password"].(string)
	if !passwordCheck(gs(cur, "password_hash"), old) {
		return "", E("Неверный текущий пароль", 403)
	}
	var username any = gs(cur, "username")
	if v, ok := fields["username"]; ok {
		username = v
	}
	u, pw, err := validateAccount(username, fields["password"], fields["password_confirm"])
	if err != nil {
		return "", err
	}
	if err := writeJSON(a.path, M{"username": u, "password_hash": passwordHash(pw)}); err != nil {
		return "", E("Не удалось сохранить учётную запись", 500)
	}
	return u, nil
}
