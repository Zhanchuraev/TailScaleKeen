package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

//go:embed web
var webFS embed.FS

type asset struct {
	file  string
	ctype string
	etag  string
	size  int64
}

var staticFiles = map[string]string{
	"search.js":        "text/javascript; charset=utf-8",
	"wake.js":          "text/javascript; charset=utf-8",
	"serve.js":         "text/javascript; charset=utf-8",
	"client_extra.js":  "text/javascript; charset=utf-8",
	"i18n.js":          "text/javascript; charset=utf-8",
	"app.js":           "text/javascript; charset=utf-8",
	"app.css":          "text/css; charset=utf-8",
	"publication.js":   "text/javascript; charset=utf-8",
	"routing.js":       "text/javascript; charset=utf-8",
	"routing.css":      "text/css; charset=utf-8",
	"profiles.js":      "text/javascript; charset=utf-8",
	"monitor.js":       "text/javascript; charset=utf-8",
	"monitor.css":      "text/css; charset=utf-8",
	"traffic.css":      "text/css; charset=utf-8",
	"traffic.js":       "text/javascript; charset=utf-8",
	"keenetic.css":     "text/css; charset=utf-8",
	"favicon.svg":      "image/svg+xml",
	"fonts/Roboto.ttf": "font/ttf",
	"fonts/OFL.txt":    "text/plain; charset=utf-8",
}

type Session struct {
	user    string
	csrf    string
	rev     string
	expires time.Time
}

type App struct {
	state  string
	svc    *Service
	acc    *Accounts
	assets map[string]*asset
	ports  *Ports
	files  *taildropAPI

	mu           sync.Mutex
	sessions     map[string]*Session
	failures     map[string][]time.Time
	failureEpoch string
	loginSem     chan struct{}
	stopping     atomic.Bool
}

func NewApp(state string, svc *Service) (*App, error) {
	a := &App{
		state: state, svc: svc, acc: NewAccounts(state),
		assets:   map[string]*asset{},
		files:    newTaildropAPI(),
		sessions: map[string]*Session{}, failures: map[string][]time.Time{},
		loginSem: make(chan struct{}, 2),
	}
	if err := a.acc.ensure(); err != nil {
		return nil, err
	}
	a.failureEpoch = a.acc.epoch()
	// ETag считается один раз при запуске; содержимое отдаётся прямо из встроенной ФС.
	paths := map[string]string{"index.html": "text/html; charset=utf-8"}
	for k, v := range staticFiles {
		paths[k] = v
	}
	for name, ctype := range paths {
		b, err := webFS.ReadFile("web/" + name)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		a.assets[name] = &asset{file: "web/" + name, ctype: ctype, etag: `"` + hex.EncodeToString(sum[:]) + `"`, size: int64(len(b))}
	}
	return a, nil
}

// ---- сессии ----

func (a *App) session(token string) *Session {
	if token == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	rec := a.sessions[token]
	if rec != nil && rec.expires.After(time.Now()) {
		if rec.user == "" {
			return rec
		}
		if rev := a.acc.revision(); rev != "" && rec.rev == rev {
			return rec
		}
	}
	delete(a.sessions, token)
	return nil
}

func (a *App) createSession(user string) (string, *Session) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	for k, v := range a.sessions {
		if !v.expires.After(now) {
			delete(a.sessions, k)
		}
	}
	// Публичные сессии никогда не вытесняют вошедшего администратора.
	var peers []string
	for k, v := range a.sessions {
		if (v.user != "") == (user != "") {
			peers = append(peers, k)
		}
	}
	limit := 64
	if user != "" {
		limit = 128
	}
	sort.Slice(peers, func(i, j int) bool { return a.sessions[peers[i]].expires.Before(a.sessions[peers[j]].expires) })
	if n := len(peers) - limit + 1; n > 0 {
		for _, k := range peers[:n] {
			delete(a.sessions, k)
		}
	}
	token := b64Token()
	rec := &Session{user: user, csrf: b64Token(), rev: a.acc.revision(), expires: now.Add(8 * time.Hour)}
	a.sessions[token] = rec
	return token, rec
}

func b64Token() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a *App) clearSessions() {
	a.mu.Lock()
	a.sessions = map[string]*Session{}
	a.mu.Unlock()
}

func (a *App) dropSession(token string) {
	a.mu.Lock()
	delete(a.sessions, token)
	a.mu.Unlock()
}

// throttled ограничивает попытки входа: 10 неудач за 5 минут на адрес, не более 2 одновременных проверок.
func (a *App) throttled(ip string, action func() (string, *Session, error)) (string, *Session, error) {
	a.mu.Lock()
	if epoch := a.acc.epoch(); epoch != a.failureEpoch {
		a.failures = map[string][]time.Time{}
		a.failureEpoch = epoch
	}
	cut := time.Now().Add(-5 * time.Minute)
	for k, list := range a.failures {
		kept := list[:0]
		for _, t := range list {
			if t.After(cut) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(a.failures, k)
		} else {
			a.failures[k] = kept
		}
	}
	if _, known := a.failures[ip]; !known && len(a.failures) >= 512 {
		a.mu.Unlock()
		return "", nil, E("Вход временно занят. Повторите через несколько минут.", 429)
	}
	if len(a.failures[ip]) >= 10 {
		a.mu.Unlock()
		return "", nil, E("Слишком много попыток. Повторите через 5 минут.", 429)
	}
	a.mu.Unlock()
	select {
	case a.loginSem <- struct{}{}:
	default:
		return "", nil, E("Вход временно занят. Повторите через несколько секунд.", 429)
	}
	defer func() { <-a.loginSem }()
	token, rec, err := action()
	if err != nil {
		if e, ok := asError(err); ok {
			a.mu.Lock()
			a.failures[ip] = append(a.failures[ip], time.Now())
			a.mu.Unlock()
			a.svc.event("account_attempt_failed", M{"status": e.Status})
		}
		return "", nil, err
	}
	return token, rec, nil
}

func (a *App) login(ip, username, password string) (string, *Session, error) {
	return a.throttled(ip, func() (string, *Session, error) {
		var token string
		var rec *Session
		err := withOpLock(a.state, func() error {
			auth, err := a.acc.read()
			if err != nil {
				return err
			}
			okPass := passwordCheck(gs(auth, "password_hash"), password)
			okUser := utf8.RuneCountInString(username) <= 100 && subtle.ConstantTimeCompare([]byte(username), []byte(gs(auth, "username"))) == 1
			if !okUser || !okPass {
				return E("Неверный логин или пароль", 401)
			}
			token, rec = a.createSession(username)
			a.mu.Lock()
			delete(a.failures, ip)
			a.mu.Unlock()
			return nil
		})
		return token, rec, err
	})
}

func (a *App) setupAccount(ip string, fields M) (string, *Session, error) {
	return a.throttled(ip, func() (string, *Session, error) {
		var token string
		var rec *Session
		err := withOpLock(a.state, func() error {
			if err := a.acc.setup(fields); err != nil {
				return err
			}
			a.clearSessions()
			a.svc.event("account_created", nil)
			token, rec = a.createSession(gs(fields, "username"))
			return nil
		})
		return token, rec, err
	})
}

func (a *App) changeAccount(ip string, fields M) (string, *Session, error) {
	return a.throttled(ip, func() (string, *Session, error) {
		var token string
		var rec *Session
		err := withOpLock(a.state, func() error {
			user, err := a.acc.change(fields)
			if err != nil {
				return err
			}
			a.clearSessions()
			a.svc.event("account_changed", nil)
			token, rec = a.createSession(user)
			return nil
		})
		return token, rec, err
	})
}

// ---- HTTP ----

type reply struct {
	status   int
	body     []byte
	ctype    string
	cookie   string
	download string
	etag     string
	asset    *asset
}

func jsonReply(status int, v any) reply {
	return reply{status: status, body: jsonBytes(v), ctype: "application/json; charset=utf-8"}
}

func errReply(err error, generic string) reply {
	if e, ok := asError(err); ok {
		return jsonReply(e.Status, M{"error": e.Msg})
	}
	return jsonReply(500, M{"error": generic})
}

const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

func (a *App) write(w http.ResponseWriter, r *http.Request, rp reply) {
	h := w.Header()
	size := int64(len(rp.body))
	if rp.asset != nil && rp.status == 200 {
		size = rp.asset.size
	}
	if rp.status != 304 {
		h.Set("Content-Type", rp.ctype)
		h.Set("Content-Length", strconv.FormatInt(size, 10))
	}
	if rp.etag != "" {
		h.Set("Cache-Control", "private, max-age=0, must-revalidate")
		h.Set("ETag", rp.etag)
	} else {
		h.Set("Cache-Control", "no-store")
	}
	securityHeaders(h)
	if rp.cookie != "" {
		h.Set("Set-Cookie", rp.cookie)
	}
	if rp.download != "" {
		h.Set("Content-Disposition", `attachment; filename="`+rp.download+`"`)
	}
	w.WriteHeader(rp.status)
	if r.Method == http.MethodHead || rp.status == 304 {
		return
	}
	if rp.asset != nil && rp.status == 200 {
		if f, err := webFS.Open(rp.asset.file); err == nil {
			_, _ = io.Copy(w, f)
			f.Close()
		}
		return
	}
	_, _ = w.Write(rp.body)
}

func securityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", csp)
}

func cookieFor(token string) string {
	return "ts_panel=" + token + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=28800"
}

const clearCookie = "ts_panel=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"

func (a *App) current(r *http.Request) (string, *Session) {
	c, err := r.Cookie("ts_panel")
	if err != nil {
		return "", nil
	}
	return c.Value, a.session(c.Value)
}

func (a *App) csrf(r *http.Request, s *Session) error {
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.User != nil || u.Host != r.Host || (u.Scheme != "http" && u.Scheme != "https") {
			return E("Запрос с другого сайта запрещён", 403)
		}
	}
	tok := r.Header.Get("X-CSRF-Token")
	if s == nil || tok == "" || !hmac.Equal([]byte(tok), []byte(s.csrf)) {
		return E("Проверка сессии не пройдена. Обновите страницу.", 403)
	}
	return nil
}

func (a *App) require(r *http.Request, post bool) (string, *Session, error) {
	token, s := a.current(r)
	if s == nil || s.user == "" {
		return "", nil, E("Войдите в панель", 401)
	}
	if post {
		if err := a.csrf(r, s); err != nil {
			return "", nil, err
		}
	}
	return token, s, nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			a.write(w, r, jsonReply(500, M{"error": "Внутренняя ошибка панели. Подробности доступны администратору."}))
		}
	}()
	if r.URL.Path == "/api/taildrop" || strings.HasPrefix(r.URL.Path, "/api/taildrop/") {
		a.serveTaildrop(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		a.write(w, r, a.doGet(r))
	case http.MethodPost:
		a.write(w, r, a.doPost(r))
	default:
		a.write(w, r, jsonReply(405, M{"error": "Метод не поддерживается"}))
	}
}

func (a *App) staticReply(r *http.Request, name string) reply {
	as := a.assets[name]
	if as == nil {
		return jsonReply(404, M{"error": "Файл не найден"})
	}
	for _, t := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		if strings.TrimSpace(t) == as.etag {
			return reply{status: 304, etag: as.etag}
		}
	}
	return reply{status: 200, ctype: as.ctype, etag: as.etag, asset: as}
}

func (a *App) doGet(r *http.Request) reply {
	path := r.URL.Path
	query := r.URL.Query()
	if path == "/" || path == "/login" {
		as := a.assets["index.html"]
		return reply{status: 200, ctype: as.ctype, asset: as}
	}
	if strings.HasPrefix(path, "/static/") {
		name := strings.TrimPrefix(path, "/static/")
		if _, ok := staticFiles[name]; !ok {
			return jsonReply(404, M{"error": "Файл не найден"})
		}
		return a.staticReply(r, name)
	}
	if path == "/api/session" {
		token, s := a.current(r)
		cookie := ""
		if s == nil {
			token, s = a.createSession("")
			cookie = cookieFor(token)
		}
		auth, authErr := a.acc.read()
		if authErr != nil {
			return errReply(authErr, "")
		}
		var user any
		if s.user != "" {
			user = s.user
		}
		return reply{status: 200, ctype: "application/json; charset=utf-8", cookie: cookie, body: jsonBytes(M{
			"authenticated": s.user != "", "user": user, "csrf": s.csrf,
			"configured": gs(auth, "password_hash") != "", "version": Version, "panel_update": a.svc.publicUpdate(query),
		})}
	}
	if _, _, err := a.require(r, false); err != nil {
		return errReply(err, "")
	}
	svc := a.svc
	var data any
	var err error
	switch {
	case path == "/api/routing":
		var p M
		p, err = routingInputs(query)
		if err == nil {
			data, err = svc.readOperation("routing", p)
		}
	case path == "/api/app-connector":
		data, err = svc.readOperation("app-connector", nil)
	case path == "/api/public-routes":
		data, err = svc.readOperation("public-routes", nil)
	case path == "/api/site-routes":
		data, err = svc.readOperation("site-routes", nil)
	case path == "/api/device-egress":
		data, err = svc.readOperation("device-egress", nil)
	case path == "/api/router-clients":
		data, err = svc.routerClients()
	case path == "/api/wake":
		data, err = svc.readOperation("wake", nil)
	case path == "/api/exit-failover":
		var snap M
		snap, err = svc.ts.snapshot(false)
		if err == nil {
			data = svc.exitInfo(snap)
		}
	case path == "/api/profiles":
		data, err = svc.readOperation("profiles", nil)
	case path == "/api/dashboard":
		data, err = svc.dashboard()
	case path == "/api/policy-hook":
		data = svc.hooks.inspect().public()
	case path == "/api/awg":
		data, err = svc.readOperation("awg", nil)
	case path == "/api/serve":
		data, err = svc.readOperation("serve", nil)
	case path == "/api/update-notices":
		data = svc.updateNotices(query.Get("fresh") == "1")
	case path == "/api/monitor":
		data, err = svc.networkSnapshot(false)
	case path == "/api/health":
		data = svc.healthReport()
	case path == "/api/support-report":
		rp := jsonReply(200, svc.healthReport())
		rp.download = "tailscalekeen-support.json"
		return rp
	case path == "/api/devices":
		data, err = svc.devices.list(nil)
	case path == "/api/native", path == "/api/egress", path == "/api/lan-segments", path == "/api/lan-devices", path == "/api/updates", path == "/api/uninstall-plan":
		bridges := query["bridge"]
		if len(bridges) == 0 {
			bridges = []string{"br0"}
		}
		data, err = svc.readOperation(strings.TrimPrefix(path, "/api/"), M{"bridges": bridges})
	case path == "/api/panel-updates":
		data, err = svc.releaseInfo(query.Get("fresh") == "1")
	case path == "/api/panel-settings":
		auth, authErr := a.acc.read()
		if authErr != nil {
			return errReply(authErr, "")
		}
		p := a.ports.status()
		p["username"] = gs(auth, "username")
		data = p
	case path == "/api/panel-update-status":
		data = svc.updateStatus()
	case path == "/api/jobs":
		data = svc.jobs.list()
	case strings.HasPrefix(path, "/api/jobs/"):
		data, err = svc.jobs.get(path[strings.LastIndex(path, "/")+1:])
	case path == "/api/logs":
		kind := "panel"
		if v := query["kind"]; len(v) > 0 {
			kind = v[0]
		}
		data, err = svc.logs(kind)
	case path == "/api/backups":
		data = svc.backups()
	case strings.HasPrefix(path, "/api/backups/"):
		id := path[strings.LastIndex(path, "/")+1:]
		var b M
		if b, err = svc.getBackup(id); err == nil {
			rp := jsonReply(200, b)
			rp.download = "tailscale-settings-" + id + ".json"
			return rp
		}
	default:
		err = E("Страница не найдена", 404)
	}
	if err != nil {
		return errReply(err, "Внутренняя ошибка панели. Подробности доступны администратору.")
	}
	return jsonReply(200, data)
}

func (a *App) readBody(r *http.Request) (M, error) {
	n := r.ContentLength
	if n <= 0 || n > 1024*1024 {
		return nil, E("Недопустимый размер запроса", 413)
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return nil, E("Ожидается JSON", 415)
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, n))
	if err != nil {
		return nil, E("Повреждённый JSON")
	}
	var m M
	if err := json.Unmarshal(raw, &m); err != nil {
		var any1 any
		if json.Unmarshal(raw, &any1) == nil {
			return nil, E("Ожидается объект JSON")
		}
		return nil, E("Повреждённый JSON")
	}
	if m == nil {
		return nil, E("Ожидается объект JSON")
	}
	return m, nil
}

func (a *App) doPost(r *http.Request) reply {
	generic := "Не удалось выполнить действие. Проверьте состояние перед повтором."
	if a.stopping.Load() {
		return errReply(E("Панель завершает работу. Дождитесь завершения текущей операции.", 503), generic)
	}
	path := r.URL.Path
	data, err := a.readBody(r)
	if err != nil {
		return errReply(err, generic)
	}
	if path == "/api/setup" && a.svc.updateActive() {
		return errReply(E("Дождитесь обновления панели перед созданием учётной записи", 409), generic)
	}
	if path == "/api/login" || path == "/api/setup" {
		old, s := a.current(r)
		if err := a.csrf(r, s); err != nil {
			return errReply(err, generic)
		}
		var token string
		var rec *Session
		if path == "/api/setup" {
			token, rec, err = a.setupAccount(clientIP(r), data)
		} else {
			u, _ := data["username"].(string)
			p, _ := data["password"].(string)
			token, rec, err = a.login(clientIP(r), u, p)
		}
		if err != nil {
			return errReply(err, generic)
		}
		a.dropSession(old)
		rp := jsonReply(200, M{"authenticated": true, "user": rec.user, "csrf": rec.csrf})
		rp.cookie = cookieFor(token)
		return rp
	}
	token, _, err := a.require(r, true)
	if err != nil {
		return errReply(err, generic)
	}
	svc := a.svc
	if path != "/api/logout" && svc.updateActive() {
		return errReply(E("Обновляется панель. Дождитесь завершения и войдите снова.", 409), generic)
	}
	var result any
	switch {
	case path == "/api/list-access":
		result, err = svc.setListReaders(data)
	case path == "/api/peer-lists":
		result, err = svc.fetchListView(r.Context(), data)
	case path == "/api/logout":
		a.dropSession(token)
		rp := jsonReply(200, M{"ok": true})
		rp.cookie = clearCookie
		return rp
	case path == "/api/actions/plan":
		result, err = svc.plan(data)
	case path == "/api/awg/generate", path == "/api/awg/export":
		if len(data) != 0 {
			return errReply(E("Это действие не принимает параметров"), generic)
		}
		if path == "/api/awg/generate" {
			result, err = generateAWGProfile()
		} else {
			result, err = svc.readOperation("awg-export", nil)
		}
	case path == "/api/awg/confirm":
		result, err = svc.confirmAWG(gs(data, "id"))
	case path == "/api/awg/rollback":
		result, err = svc.jobs.start("Возврат прежнего транспорта", func(log func(string)) (any, error) {
			return svc.awgOperations().finish(gs(data, "id"), false)
		})
	case path == "/api/actions/apply":
		id, _ := data["plan_id"].(string)
		result, err = svc.apply(id)
	case path == "/api/actions/cancel":
		id, _ := data["plan_id"].(string)
		result, err = svc.cancelPlan(id)
	case path == "/api/exit-check":
		result, err = svc.exitCheck(r.Context(), data)
	case path == "/api/monitor/check":
		if len(data) != 0 {
			return errReply(E("Это действие не принимает параметров"), generic)
		}
		result, err = svc.networkSnapshot(true)
	case path == "/api/client-tools":
		result, err = svc.clientTools(data)
	case path == "/api/diagnostics":
		kind, _ := data["kind"].(string)
		target, _ := data["target"].(string)
		result, err = svc.diagnostics(kind, target)
	case path == "/api/devices":
		result, err = svc.devices.save(data)
	case path == "/api/backups":
		result, err = svc.backupSettings()
	case path == "/api/backups/import":
		item, _ := data["backup"].(M)
		if item == nil {
			err = E("Неверный формат копии")
		} else {
			result, err = svc.importBackup(item)
		}
	case path == "/api/backups/delete":
		id, _ := data["backup"].(string)
		if err = svc.deleteBackup(id); err == nil {
			result = M{"ok": true}
		}
	case path == "/api/password":
		var rec *Session
		var tok string
		if tok, rec, err = a.changeAccount(clientIP(r), data); err == nil {
			rp := jsonReply(200, M{"ok": true, "authenticated": true, "user": rec.user, "csrf": rec.csrf})
			rp.cookie = cookieFor(tok)
			return rp
		}
	case strings.HasPrefix(path, "/api/panel-port/"):
		result, err = a.ports.action(path, data, r)
	default:
		err = E("Действие не найдено", 404)
	}
	if err != nil {
		return errReply(err, generic)
	}
	return jsonReply(200, result)
}
