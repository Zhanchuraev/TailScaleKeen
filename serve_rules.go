package main

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Only expose the local proxies the editor can represent. Do not copy arbitrary
// handler data (file paths, response bodies, redirect URLs, query strings, etc.)
// into the web API or job log.
type serveRule struct {
	Service  string `json:"service"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Path     string `json:"path"`
	Target   string `json:"target"`
	Address  string `json:"address"`
	Editable bool   `json:"editable"`
	Public   bool   `json:"public"`
	Reason   string `json:"reason"`
}

var (
	serveServiceRE = regexp.MustCompile("^svc:[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
	serveDNSRE     = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$")
	serveTargetRE  = regexp.MustCompile("^(?:(http|https|tcp)://)?(127[.]0[.]0[.]1|localhost|[[]::1]):([1-9][0-9]{0,4})(/.*)?$")
	servePathRE    = regexp.MustCompile("^/[a-zA-Z0-9._~/-]{0,255}$")
)

const (
	serveChanged        = "Настройки Serve изменились. Обновите список и проверьте правило ещё раз."
	serveUnavailable    = "Команды Serve недоступны. Проверьте подключение и версию Tailscale."
	serveReadOnly       = "Это правило доступно только для просмотра."
	serveConflict       = "Порт или путь уже занят. Измените существующее правило или выберите другой адрес."
	serveVIPUnavailable = "Для сервиса нужен клиент с поддержкой Services и роутер с тегом."
	serveDrained        = "Сначала возобновите объявление сервиса."
	serveTLSUnavailable = "Для HTTPS и завершения TLS включите сертификаты в своей сети Tailscale."
	serveBadService     = "Укажите имя сервиса в формате svc:web."
	serveBadTarget      = "Укажите локальный порт или адрес на 127.0.0.1, localhost или [::1] с портом."
	serveBadPath        = "Путь должен начинаться с / и не содержать пробелов, параметров или переходов по каталогам."
	serveBadRequest     = "Проверьте параметры правила Serve."
	servePublic         = "Порт используется Funnel. Управление доступно только через Tailscale."
	serveForeground     = "Временное правило действует до завершения команды в терминале."
	serveDrainFirst     = "Перед удалением последнего правила приостановите объявление сервиса."
)

func servePort(raw string) int {
	p, err := strconv.Atoi(raw)
	if err != nil || p < 1 || p > 65535 || raw != strconv.Itoa(p) {
		return 0
	}
	return p
}

func validServePath(p string) bool {
	if !servePathRE.MatchString(p) || strings.Contains(p, "//") || secretRE.MatchString(p) {
		return false
	}
	c := path.Clean(p)
	return c == p || c+"/" == p
}

func (r serveRule) web() bool { return r.Protocol == "http" || r.Protocol == "https" }
func (r serveRule) tls() bool { return r.Protocol == "https" || r.Protocol == "tls-terminated-tcp" }

// Numeric targets are a shorthand for a local listener. Strictly construct the
// argument instead of accepting arbitrary Serve CLI operands.
func serveTarget(input string, web bool) string {
	defaultScheme := "tcp"
	if web {
		defaultScheme = "http"
	}
	if p := servePort(input); p != 0 {
		return defaultScheme + "://127.0.0.1:" + input
	}
	if len(input) > 320 {
		return ""
	}
	parts := serveTargetRE.FindStringSubmatch(input)
	if parts == nil || servePort(parts[3]) == 0 {
		return ""
	}
	scheme, host, port, suffix := parts[1], parts[2], parts[3], parts[4]
	if scheme == "" {
		scheme = defaultScheme
	}
	if web {
		if scheme == "tcp" || (suffix != "" && !validServePath(suffix)) {
			return ""
		}
	} else if scheme != "tcp" || suffix != "" {
		return ""
	}
	return scheme + "://" + host + ":" + port + suffix
}

func (r serveRule) endpoint(dns string) string {
	if dns == "" {
		return ""
	}
	base := dns + ":" + strconv.Itoa(r.Port)
	if !r.web() {
		return base
	}
	if (r.Protocol == "http" && r.Port == 80) || (r.Protocol == "https" && r.Port == 443) {
		base = dns
	}
	return r.Protocol + "://" + base + r.Path
}

func (r serveRule) args(remove bool) []string {
	a := []string{"serve", "--bg"}
	if r.Service != "" {
		a = append(a, "--service="+r.Service)
	}
	a = append(a, "--"+r.Protocol+"="+strconv.Itoa(r.Port))
	// A missing --set-path on "off" would delete ALL handlers on this port,
	// even when the intent is to remove just the "/" handler.
	if r.web() {
		a = append(a, "--set-path="+r.Path)
	}
	if remove {
		return append(a, "off")
	}
	return append(a, r.Target)
}

func parseServeRule(p M) (serveRule, error) {
	var r serveRule
	op := gs(p, "operation")
	for k, v := range p {
		switch k {
		case "operation", "revision", "service", "protocol", "target", "path":
			if _, ok := v.(string); !ok {
				return r, E(serveBadRequest)
			}
		case "port":
			switch v.(type) {
			case int, float64:
			default:
				return r, E(serveBadRequest)
			}
		default:
			return r, E(serveBadRequest)
		}
	}
	r.Service = gs(p, "service")
	if r.Service != "" && !serveServiceRE.MatchString(r.Service) {
		return r, E(serveBadService)
	}
	switch op {
	case "drain", "advertise":
		if len(p) != 3 || r.Service == "" {
			return r, E(serveBadService)
		}
		return r, nil
	case "add", "update", "remove":
	default:
		return r, E(serveBadRequest)
	}
	r.Port = servePort(fmt.Sprint(p["port"]))
	if r.Port == 0 {
		return r, E("Укажите порт от 1 до 65535.")
	}
	r.Path = gs(p, "path")
	r.Protocol = gs(p, "protocol")
	switch r.Protocol {
	case "http", "https":
		if r.Path == "" {
			r.Path = "/"
		}
		if !validServePath(r.Path) {
			return r, E(serveBadPath)
		}
	case "tcp", "tls-terminated-tcp":
		if r.Path != "" {
			return r, E(serveBadRequest)
		}
	default:
		return r, E(serveBadRequest)
	}
	if op == "remove" {
		if gs(p, "target") != "" {
			return r, E(serveBadRequest)
		}
	} else {
		r.Target = serveTarget(gs(p, "target"), r.web())
		if r.Target == "" {
			return r, E(serveBadTarget)
		}
	}
	return r, nil
}
