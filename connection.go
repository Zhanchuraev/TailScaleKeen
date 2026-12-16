package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func validateServer(raw string) (string, error) {
	if len(raw) > 300 {
		return "", E("Неверный URL сервера")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", E("Укажите HTTPS-адрес сервера без логина, пароля и параметров")
	}
	return strings.TrimRight(raw, "/"), nil
}
func localPatch(fields M) error {
	body := M{}
	for k, v := range fields {
		body[k] = v
		body[k+"Set"] = true
	}
	return localControl("PATCH", "prefs", http.StatusOK, bytes.NewReader(jsonBytes(body)))
}

func localControl(method, endpoint string, status int, payload io.Reader) error {
	sock := ""
	for _, p := range []string{"/var/run/tailscale/tailscaled.sock", "/opt/var/run/tailscale/tailscaled.sock"} {
		if _, err := os.Stat(p); err == nil {
			sock = p
			break
		}
	}
	if sock == "" {
		return E("Сокет клиента не найден", 503)
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	req, err := http.NewRequest(method, "http://local-tailscaled.sock/localapi/v0/"+endpoint, payload)
	if err != nil {
		return E("Не удалось отправить запрос клиенту", 502)
	}
	req.Header.Set("Content-Type", "application/json")
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return E("Клиент не ответил", 502)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode != status {
		if endpoint == "login-interactive" {
			return E("Клиент отклонил повторный вход.", 502)
		}
		return E("Клиент отклонил возобновление", 502)
	}
	return nil
}
func (s *Service) waitRunning() (M, error) {
	for i := 0; i < 35; i++ {
		s.ts.invalidate()
		if snap, err := s.ts.snapshot(true); err == nil && gs(snap, "backend_state") == "Running" && gb(snap, "online") {
			return snap, nil
		}
		time.Sleep(2 * time.Second)
	}
	return nil, E("Клиент не вернулся в рабочее состояние")
}

var authURLRE = regexp.MustCompile(`(?m)^[ \t]*(https://\S+)[ \t]*$`)

func (s *Service) connect(params M, log func(string)) (any, error) {
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	p := gm(snap, "prefs")
	rawServer := "https://controlplane.tailscale.com"
	if v, ok := params["server"].(string); ok {
		rawServer = v
	}
	server, err := validateServer(rawServer)
	if err != nil {
		return nil, err
	}
	// login starts a new profile, even when the control URL has not changed.
	// Keep the router's packet-filter mode, but never copy another identity's
	// tags, shared subnets, delegated internet access or SSH settings.
	args := loginArgs(server, gs(params, "hostname"), gs(params, "nickname"), p)
	key := gs(params, "auth_key")
	if key != "" {
		tmp := filepath.Join(s.state, ".auth-"+randHex(10))
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, E("Не удалось подготовить ключ регистрации", 500)
		}
		defer os.Remove(tmp)
		_, werr := f.WriteString(key)
		f.Close()
		if werr != nil {
			return nil, E("Не удалось подготовить ключ регистрации", 500)
		}
		args = append(args, "--auth-key=file:"+tmp)
	}
	log("Ожидание регистрации устройства")
	q, err := s.ts.run(30*time.Second, false, args...)
	if err != nil {
		return nil, err
	}
	if key != "" {
		q.Stdout = strings.ReplaceAll(q.Stdout, key, "[hidden]")
		q.Stderr = strings.ReplaceAll(q.Stderr, key, "[hidden]")
	}
	s.ts.invalidate()
	cur, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	active := strings.TrimRight(gs(gm(cur, "prefs"), "ControlURL"), "/")
	if q.Code == 0 && gs(cur, "backend_state") == "Running" && gb(cur, "online") && idOf(gm(cur, "self")) != "" && active == server {
		return M{"message": "Устройство подключено"}, nil
	}
	if active != server || key != "" && q.Code != 0 {
		return nil, E(profileWait, 502)
	}
	url := gs(cur, "auth_url")
	if url == "" {
		if m := authURLRE.FindStringSubmatch(q.Stdout + "\n" + q.Stderr); m != nil {
			url = m[1]
		}
	}
	if strings.HasPrefix(url, "https://") && url != gs(snap, "auth_url") {
		return M{"message": "Откройте ссылку для подтверждения входа", "auth_url": url, "needs_login": true}, nil
	}
	if gs(cur, "backend_state") == "NeedsMachineAuth" {
		return M{"message": profileApproval, "needs_login": true, "needs_approval": true}, nil
	}
	return nil, E(profileWait, 502)
}

func loginArgs(server, hostname, nickname string, p M) []string {
	if hostname == "" {
		hostname = "keenetic"
	}
	nf := netfilterName(p["NetfilterMode"])
	if nf == "" {
		nf = "on"
	}
	args := []string{"login", "--login-server=" + server, "--hostname=" + hostname, "--timeout=20s",
		"--accept-dns=false", "--accept-routes=false", "--exit-node-allow-lan-access=false",
		"--shields-up=" + boolStr(gb(p, "ShieldsUp")), "--ssh=false", "--netfilter-mode=" + nf,
		"--advertise-exit-node=false", "--advertise-routes=", "--exit-node="}
	if nickname != "" {
		args = append(args, "--nickname="+nickname)
	}
	return args
}
