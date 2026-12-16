package main

import (
	"os/exec"
	"time"
)

const (
	routerRebootCommand = "system reboot"
	rebootWait          = "Перезагрузка уже запрошена. Дождитесь восстановления связи с роутером."
)

type routerReboot struct {
	ports     *Ports
	router    *keenRouter
	available func() bool
	grace     time.Duration
}

func newRouterReboot(s *Service, ports *Ports) *routerReboot {
	return &routerReboot{
		ports: ports, router: routerAt(s, "/"), grace: time.Second,
		available: func() bool {
			_, err := exec.LookPath("ndmc")
			return err == nil
		},
	}
}

// Port trials are started outside the job queue. Reserve the reboot under
// the same lock so a trial cannot start between validation and dispatch.
func (s *Service) checkReboot(action string, reserve bool) error {
	r := s.reboot
	if action == "router_reboot" && (r == nil || !r.available()) {
		return E("Команда перезагрузки недоступна на этом роутере.", 503)
	}
	if r == nil {
		return nil
	}
	p := r.ports
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Now().Before(p.rebootUntil) {
		return E(rebootWait, 409)
	}
	if action == "router_reboot" {
		if p.pending != nil {
			return E("Сначала завершите проверку нового порта панели.", 409)
		}
		if reserve {
			p.rebootUntil = time.Now().Add(time.Minute)
		}
	}
	return nil
}

func (s *Service) rebootRouter() (M, error) {
	if !s.profileGate.TryLock() {
		return nil, E(profileBusy, 409)
	}
	defer s.profileGate.Unlock()
	if err := s.checkReboot("router_reboot", true); err != nil {
		return nil, err
	}
	// Give the HTTP handler time to deliver the job ID before the router
	// disconnects. Never retry an ambiguous result or fall back to OS reboot.
	time.Sleep(s.reboot.grace)
	if _, err := s.reboot.router.cli(routerRebootCommand); err != nil {
		return nil, E("Роутер не подтвердил команду перезагрузки. Проверьте его состояние перед повтором.", 502)
	}
	return M{"message": "Команда перезагрузки отправлена. Дождитесь восстановления связи с роутером."}, nil
}
