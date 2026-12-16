package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// During a port change both listeners serve the same sessions. Persist only
// after a CSRF-protected confirmation actually arrives on the candidate socket.
type Ports struct {
	mu          sync.Mutex
	app         *App
	bind        string
	current     int
	servers     map[int]*http.Server
	pending     M
	rebootUntil time.Time
	timer       *time.Timer
	timeout     time.Duration
}

func (p *Ports) listen(port int) (int, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort(p.bind, strconv.Itoa(port)))
	if err != nil {
		return 0, err
	}
	actual := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: p.app, ReadHeaderTimeout: 20 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	p.servers[actual] = srv
	go func() {
		if err := srv.Serve(&limitListener{Listener: ln, sem: make(chan struct{}, 32)}); err != nil && err != http.ErrServerClosed {
			log.Printf("listener: %v", err)
		}
	}()
	return actual, nil
}

func (p *Ports) start(port int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.servers = make(map[int]*http.Server)
	actual, err := p.listen(port)
	if err == nil {
		p.current = actual
	}
	return err
}
func (p *Ports) status() M {
	p.mu.Lock()
	defer p.mu.Unlock()
	return M{"port": p.current, "pending": p.pending}
}
func stopListener(server *http.Server) {
	if server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if server.Shutdown(ctx) != nil {
		_ = server.Close()
	}
}
func (p *Ports) begin(port int) (M, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Now().Before(p.rebootUntil) {
		return nil, E(rebootWait, 409)
	}
	if p.pending != nil {
		return nil, E("Уже проверяется другой порт.", 409)
	}
	if port == p.current {
		return M{"port": port, "unchanged": true}, nil
	}
	if _, err := p.listen(port); err != nil {
		return nil, E("Порт занят или недоступен. Выберите другой.", 409)
	}
	id := randHex(16)
	p.pending = M{"id": id, "old_port": p.current, "new_port": port, "expires_at": time.Now().Add(p.timeout).Unix()}
	p.timer = time.AfterFunc(p.timeout, func() { p.cancel(id) })
	return p.pending, nil
}
func (p *Ports) cancel(id string) M {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending != nil && (id == "" || id == gs(p.pending, "id")) {
		port := p.pending["new_port"].(int)
		srv := p.servers[port]
		delete(p.servers, port)
		p.pending = nil
		p.timer.Stop()
		go stopListener(srv)
	}
	return M{"port": p.current}
}
func (p *Ports) confirm(id string, local int) (M, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.pending == nil || gs(p.pending, "id") != id || p.pending["new_port"] != local || time.Now().Unix() >= p.pending["expires_at"].(int64) {
		return nil, E("Проверка порта истекла или выполнена с прежнего адреса.", 409)
	}
	err := withOpLock(p.app.state, func() error {
		path := filepath.Join(p.app.state, "config.json")
		raw, err := os.ReadFile(path)
		var cfg M
		if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg == nil {
			return E("Не удалось прочитать настройки панели.", 503)
		}
		cfg["port"] = local
		return writeJSON(path, cfg)
	})
	if err != nil {
		return nil, err
	}
	old := p.servers[p.current]
	delete(p.servers, p.current)
	p.current = local
	p.pending = nil
	p.timer.Stop()
	go stopListener(old)
	p.app.svc.event("panel_port_changed", M{"port": local})
	return M{"ok": true, "port": local}, nil
}
func (p *Ports) action(path string, data M, r *http.Request) (M, error) {
	switch path {
	case "/api/panel-port/begin":
		f, ok := data["port"].(float64)
		if !ok || f < 1024 || f > 65535 || float64(int(f)) != f {
			return nil, E("Порт: целое число от 1024 до 65535.")
		}
		return p.begin(int(f))
	case "/api/panel-port/cancel":
		return p.cancel(""), nil
	case "/api/panel-port/confirm":
		addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
		if !ok {
			return nil, E("Не удалось определить порт подключения.", 409)
		}
		return p.confirm(gs(data, "id"), addr.Port)
	}
	return nil, E("Действие не найдено", 404)
}
func (p *Ports) close() {
	p.mu.Lock()
	if p.timer != nil {
		p.timer.Stop()
	}
	servers := p.servers
	p.servers = make(map[int]*http.Server)
	p.pending = nil
	p.mu.Unlock()
	for _, srv := range servers {
		stopListener(srv)
	}
}
