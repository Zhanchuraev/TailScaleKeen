package main

import (
	"strings"
	"time"
)

// A plan stores only the requested endpoint and the digest of the complete
// configuration. Reconstruct the CLI invocation from validated fields again
// inside the operation lock. Never replay a client-supplied command.
type serveChange struct {
	rule                         serveRule
	op                           string
	args                         []string
	name, before, after, message string
}

func (st *serveState) change(p M) (serveChange, error) {
	var c serveChange
	if !st.enabled {
		return c, E(serveUnavailable, 409)
	}
	if st.revision == "" || gs(p, "revision") != st.revision {
		return c, E(serveChanged, 409)
	}
	r, err := parseServeRule(p)
	if err != nil {
		return c, err
	}
	c.op = gs(p, "operation")
	vip := st.vips[r.Service]
	if r.Service != "" {
		if !st.services || (!st.tagged && c.op != "drain" && c.op != "remove") {
			return c, E(serveVIPUnavailable, 409)
		}
		if vip != nil && !gb(vip, "editable") {
			return c, E(serveReadOnly, 409)
		}
		if c.op == "drain" || c.op == "advertise" {
			if vip == nil || gb(vip, "advertised") != (c.op == "drain") {
				return c, E(serveChanged, 409)
			}
			c.rule = r
			c.args = []string{"serve", c.op, r.Service}
			c.name = r.Service
			c.before, c.after = "Приостановлено", "Включено"
			c.message = "Роутер возобновит объявление всех портов этого сервиса. Может потребоваться одобрение администратора сети."
			if c.op == "drain" {
				c.before, c.after = c.after, c.before
				c.message = "Роутер перестанет принимать новые подключения ко всем портам этого сервиса. Правила сохранятся."
			}
			return c, nil
		}
		if vip != nil && !gb(vip, "advertised") && c.op != "remove" {
			return c, E(serveDrained, 409)
		}
	}
	if r.tls() && !st.tls && c.op != "remove" {
		return c, E(serveTLSUnavailable, 409)
	}
	if reason := st.locked[servePortID{r.Service, r.Port}]; reason != "" {
		return c, E(reason, 409)
	}
	var match *serveRule
	count := 0
	for i := range st.rules {
		old := &st.rules[i]
		if old.Service != r.Service {
			continue
		}
		count++
		if old.Port != r.Port {
			continue
		}
		// Serve shares the protocol across paths on the same host/port, and
		// automatically replaces "/dir" with "/dir/" or vice versa.
		if old.Protocol != r.Protocol {
			return c, E(serveConflict, 409)
		}
		if strings.TrimSuffix(old.Path, "/") != strings.TrimSuffix(r.Path, "/") {
			continue
		}
		if old.Path != r.Path || match != nil {
			return c, E(serveConflict, 409)
		}
		if !old.Editable {
			return c, E(serveReadOnly, 409)
		}
		match = old
	}
	if c.op == "add" && match != nil {
		return c, E(serveConflict, 409)
	}
	if c.op != "add" && match == nil {
		return c, E(serveChanged, 409)
	}
	if c.op == "remove" && gb(vip, "advertised") && count == 1 {
		return c, E(serveDrainFirst, 409)
	}
	if match != nil {
		c.before = match.Target
		if c.before == r.Target {
			return c, E("Назначение правила не изменилось.")
		}
	}
	r.Address = r.endpoint(st.host(r.Service))
	c.rule = r
	c.args = r.args(c.op == "remove")
	c.name = r.Address
	c.after = r.Target
	c.message = "Проверьте права доступа в своей сети Tailscale. Правило сохранится после перезапуска клиента."
	if r.Service != "" {
		c.name = r.Service + " · " + r.Address
		c.message = "Проверьте имя и порт сервиса в консоли Tailscale. Может потребоваться одобрение администратора сети."
	}
	if c.op == "remove" {
		c.message = "Удалится только выбранное правило. Остальные порты и пути сохранятся."
	}
	return c, nil
}

func (s *Service) planServe(p, snap, record, preview M) error {
	st, err := s.serveState(snap)
	if err != nil {
		return err
	}
	c, err := st.change(p)
	if err != nil {
		return err
	}
	record["serve_revision"] = st.revision
	preview["commands"] = [][]string{append([]string{"tailscale"}, c.args...)}
	preview["message"] = c.message
	preview["changes"] = []M{{"name": c.name, "before": c.before, "after": c.after}}
	return nil
}

// Check the actual daemon state after a write. In particular --service may
// update AdvertiseServices separately, so a zero exit code alone is not enough.
func (c serveChange) confirmed(st *serveState) bool {
	r := c.rule
	if r.Service != "" {
		vip := st.vips[r.Service]
		switch c.op {
		case "drain":
			return vip != nil && !gb(vip, "advertised")
		case "advertise":
			return gb(vip, "advertised")
		case "add", "update":
			if !gb(vip, "advertised") {
				return false
			}
		}
	}
	for _, row := range st.rules {
		if row.Port == r.Port && row.Service == r.Service && row.Path == r.Path {
			return c.op != "remove" && row.Protocol == r.Protocol && row.Target == r.Target && !row.Public && row.Editable
		}
	}
	return c.op == "remove" && st.enabled
}

func (s *Service) applyServe(record M, log func(string)) (any, error) {
	snap, err := s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	st, err := s.serveState(snap)
	if err != nil {
		return nil, err
	}
	if st.revision != gs(record, "serve_revision") {
		return nil, E(serveChanged, 409)
	}
	c, err := st.change(gm(record, "params"))
	if err != nil {
		return nil, err
	}
	log("Применяем правило Serve")
	result, err := s.ts.run(15*time.Second, false, c.args...)
	s.ts.invalidate()
	if err != nil {
		return nil, err
	}
	if result.Code != 0 {
		if strings.Contains(result.Stderr, "Another client is changing") {
			return nil, E(serveChanged, 409)
		}
		return nil, E("Tailscale не подтвердил изменение. Обновите список и проверьте параметры Serve.", 502)
	}
	log("Проверяем конфигурацию Serve")
	snap, err = s.ts.snapshot(true)
	if err != nil {
		return nil, err
	}
	after, err := s.serveState(snap)
	if err != nil {
		return nil, err
	}
	if !c.confirmed(after) {
		return nil, E("Не удалось подтвердить результат Serve. Обновите список перед повтором.", 409)
	}
	if c.rule.Service != "" && c.op != "drain" && c.op != "remove" && !gb(after.vips[c.rule.Service], "approved") {
		log("Сервис настроен локально. Проверьте одобрение в консоли Tailscale.")
	}
	return M{"ok": true}, nil
}
