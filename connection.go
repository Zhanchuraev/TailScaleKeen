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
	body := M{}
	for k, v := range fields {
		body[k] = v
		body[k+"Set"] = true
	}
	req, err := http.NewRequest("PATCH", "http://local-tailscaled.sock/localapi/v0/prefs", bytes.NewReader(jsonBytes(body)))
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
	if resp.StatusCode != 200 {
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
	same := server == strings.TrimRight(gs(p, "ControlURL"), "/")
	hostname := "keenetic"
	if v, ok := params["hostname"].(string); ok {
		hostname = v
	}
	args := []string{"login", "--login-server=" + server, "--hostname=" + hostname, "--timeout=20s"}
	for _, m := range [][2]string{
		{"CorpDNS", "accept-dns"}, {"RouteAll", "accept-routes"},
		{"ExitNodeAllowLANAccess", "exit-node-allow-lan-access"},
		{"ShieldsUp", "shields-up"}, {"RunSSH", "ssh"},
	} {
		v := gb(p, m[0])
		if m[0] == "ExitNodeAllowLANAccess" && !same {
			v = false
		}
		args = append(args, "--"+m[1]+"="+boolStr(v))
	}
	nf := netfilterName(p["NetfilterMode"])
	if nf == "" {
		nf = "on"
	}
	args = append(args, "--netfilter-mode="+nf,
		"--snat-subnet-routes="+boolStr(!gb(p, "NoSNAT")),
		"--stateful-filtering="+boolStr(!gb(p, "NoStatefulFiltering")))
	var routes []string
	for _, x := range strList(p["AdvertiseRoutes"]) {
		if !isDefaultRoute(x) {
			routes = append(routes, x)
		}
	}
	args = append(args, "--advertise-exit-node="+boolStr(gb(snap, "exit_advertised")),
		"--advertise-routes="+strings.Join(routes, ","))
	var oldExit M
	for _, n := range peersOf(snap) {
		if gs(n, "ID") == gs(p, "ExitNodeID") && gs(p, "ExitNodeID") != "" {
			oldExit = n
			break
		}
	}
	if !same {
		args = append(args, "--exit-node=")
	} else if oldExit != nil {
		if ips := strList(oldExit["TailscaleIPs"]); len(ips) > 0 {
			args = append(args, "--exit-node="+ips[0])
		}
	}
	if tags := strList(p["AdvertiseTags"]); len(tags) > 0 {
		args = append(args, "--advertise-tags="+strings.Join(tags, ","))
	}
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
	if q.Code == 0 && gs(cur, "backend_state") == "Running" && active == server {
		return M{"message": "Устройство подключено"}, nil
	}
	url := gs(cur, "auth_url")
	if url == "" {
		if m := authURLRE.FindStringSubmatch(q.Stdout + "\n" + q.Stderr); m != nil {
			url = m[1]
		}
	}
	if url != "" {
		return M{"message": "Откройте ссылку для подтверждения входа", "auth_url": url, "needs_login": true}, nil
	}
	msg := q.Stderr
	if msg == "" {
		msg = "Клиент пока не подтвердил подключение к выбранному серверу"
	}
	return nil, E(scrub(msg), 502)
}
