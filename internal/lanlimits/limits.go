// Package lanlimits validates device-level IPv4 permissions and compiles
// them into additional match predicates for the router's own LAN rules.
package lanlimits

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Limit is a union of destination ports, scoped by protocol and local time.
// An empty Ports string matches every port of the selected protocol.
type Limit struct {
	Protocol string    `json:"protocol"`
	Ports    string    `json:"ports"`
	Schedule *Schedule `json:"schedule,omitempty"`
}

// Schedule uses ISO weekdays (1 = Monday), a fixed UTC offset and a
// half-open interval. Days always identifies the local start of the window.
type Schedule struct {
	Days   string `json:"days"`
	Start  string `json:"start"`
	End    string `json:"end"`
	Offset string `json:"offset"`
}

var (
	errFields   = errors.New("Проверьте поля ограничения доступа")
	errProtocol = errors.New("Выберите протокол доступа")
	errNoPorts  = errors.New("Порты доступны только для TCP и UDP")
	errPorts    = errors.New("Укажите до 8 портов или диапазонов от 1 до 65535")
	errSchedule = errors.New("Проверьте поля расписания")
	errDays     = errors.New("Выберите дни недели без повторений")
	errTime     = errors.New("Укажите разное время начала и окончания в формате ЧЧ:ММ")
	errOffset   = errors.New("Укажите смещение UTC от −12:00 до +14:00 с шагом 15 минут")
)

// Parse requires exact JSON keys. Missing fields or null values must never
// turn a malformed restriction into unrestricted access.
func Parse(raw any) (Limit, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return Limit{}, errFields
	}
	proto, p := m["protocol"].(string)
	ports, q := m["ports"].(string)
	schedule, timed := m["schedule"]
	if !p || !q || !(len(m) == 2 && !timed || len(m) == 3 && timed) {
		return Limit{}, errFields
	}
	l := Limit{Protocol: proto, Ports: ports}
	if timed {
		s, ok := schedule.(map[string]any)
		if !ok || len(s) != 4 {
			return Limit{}, errSchedule
		}
		days, a := s["days"].(string)
		start, b := s["start"].(string)
		end, c := s["end"].(string)
		offset, d := s["offset"].(string)
		if !a || !b || !c || !d {
			return Limit{}, errSchedule
		}
		l.Schedule = &Schedule{Days: days, Start: start, End: end, Offset: offset}
	}
	normalized, _, err := l.normalize()
	return normalized, err
}

// Empty reports explicit unlimited access. The zero value is invalid.
func (l Limit) Empty() bool {
	return l.Protocol == "all" && l.Ports == "" && l.Schedule == nil
}

func parsePort(raw string) (int, bool) {
	raw = strings.Trim(raw, " ")
	if len(raw) == 0 || len(raw) > 5 {
		return 0, false
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	return int(n), err == nil && n != 0
}

func normalizePorts(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 128 {
		return "", errPorts
	}
	parts := strings.Split(raw, ",")
	if len(parts) > 8 {
		return "", errPorts
	}
	type span struct{ low, high int }
	var spans []span
	for _, part := range parts {
		a, b, pair := strings.Cut(part, "-")
		low, ok := parsePort(a)
		if !ok {
			return "", errPorts
		}
		high := low
		if pair {
			high, ok = parsePort(b)
			if !ok || high < low {
				return "", errPorts
			}
		}
		spans = append(spans, span{low, high})
	}
	slices.SortFunc(spans, func(a, b span) int { return a.low - b.low })
	merged := spans[:0]
	for _, s := range spans {
		if i := len(merged) - 1; i >= 0 && s.low <= merged[i].high {
			merged[i].high = max(merged[i].high, s.high)
		} else {
			merged = append(merged, s)
		}
	}
	out := make([]string, len(merged))
	for i, s := range merged {
		out[i] = strconv.Itoa(s.low)
		if s.high > s.low {
			out[i] += "-" + strconv.Itoa(s.high)
		}
	}
	return strings.Join(out, ","), nil
}

const day = 24 * 60

// minutes accepts only the 24-hour HH:MM form.
func minutes(s string) int {
	if len(s) != 5 || s[2] != ':' {
		return -1
	}
	h, e := strconv.ParseUint(s[:2], 10, 8)
	m, f := strconv.ParseUint(s[3:], 10, 8)
	if e != nil || f != nil || h > 23 || m > 59 {
		return -1
	}
	return int(h)*60 + int(m)
}

func utcOffset(s string) (int, bool) {
	if len(s) != 6 || (s[0] != '+' && s[0] != '-') {
		return 0, false
	}
	n := minutes(s[1:])
	if n < 0 || n%15 != 0 {
		return 0, false
	}
	if s[0] == '-' {
		n = -n
	}
	return n, n >= -12*60 && n <= 14*60
}

type window struct {
	start, duration int // minutes from midnight UTC of the named day
}

func (l Limit) normalize() (Limit, window, error) {
	switch l.Protocol {
	case "all", "icmp":
		if l.Ports != "" {
			return Limit{}, window{}, errNoPorts
		}
	case "tcp", "udp", "tcpudp":
		ports, err := normalizePorts(l.Ports)
		if err != nil {
			return Limit{}, window{}, err
		}
		l.Ports = ports
	default:
		return Limit{}, window{}, errProtocol
	}
	if l.Schedule == nil {
		return l, window{}, nil
	}
	s := *l.Schedule
	if len(s.Days) == 0 || len(s.Days) > 7 {
		return Limit{}, window{}, errDays
	}
	days := []byte(s.Days)
	slices.Sort(days)
	for i, d := range days {
		if d < '1' || d > '7' || i > 0 && d == days[i-1] {
			return Limit{}, window{}, errDays
		}
	}
	s.Days = string(days)
	from, until := minutes(s.Start), minutes(s.End)
	if from < 0 || until < 0 || from == until {
		return Limit{}, window{}, errTime
	}
	offset, ok := utcOffset(s.Offset)
	if !ok {
		return Limit{}, window{}, errOffset
	}
	if offset == 0 {
		s.Offset = "+00:00"
	}
	l.Schedule = &s
	return l, window{from - offset, (until - from + day) % day}, nil
}

// shiftDays rotates the local start days onto the corresponding UTC days.
func shiftDays(days string, delta int) string {
	names := [...]string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}
	var selected [7]bool
	for _, d := range days {
		selected[(int(d-'1')+delta+7)%7] = true
	}
	var out []string
	for i, ok := range selected {
		if ok {
			out = append(out, names[i])
		}
	}
	return strings.Join(out, ",")
}

func clock(seconds int) string {
	return fmt.Sprintf("%02d:%02d:%02d", seconds/3600, seconds/60%60, seconds%60)
}

func (w window) predicates(days string) []string {
	// Offset bounds keep start in (-day, 2*day). Add a day before
	// division so that a negative start rounds towards the preceding day.
	shift := (w.start+day)/day - 1
	start := w.start - shift*day
	end := start + w.duration
	part := func(delta, from, until int) string {
		// xt_time includes its final second. Keep each predicate within
		// one UTC day, including when a local window crosses Sunday.
		return "-m time --weekdays " + shiftDays(days, delta) +
			" --timestart " + clock(from*60) + " --timestop " + clock(until*60-1)
	}
	out := []string{part(shift, start, min(end, day))}
	if end > day {
		out = append(out, part(shift+1, 0, end-day))
	}
	return out
}

// Matches returns alternative IPv4 predicates. Each alternative belongs in
// a separate rule. An explicit unrestricted Limit returns one empty predicate.
// Invalid directly constructed limits return nil, so they cannot grant access.
func (l Limit) Matches() []string {
	v, w, err := l.normalize()
	if err != nil {
		return nil
	}
	times := []string{""}
	if v.Schedule != nil {
		times = w.predicates(v.Schedule.Days)
	}
	if v.Protocol == "all" {
		return times
	}
	protocols := []string{v.Protocol}
	if v.Protocol == "tcpudp" {
		protocols = []string{"tcp", "udp"}
	}
	var out []string
	ports := strings.Split(v.Ports, ",")
	for _, protocol := range protocols {
		for _, port := range ports {
			rule := "-p " + protocol
			if port != "" {
				rule += " --dport " + strings.ReplaceAll(port, "-", ":")
			}
			for _, t := range times {
				if t == "" {
					out = append(out, rule)
				} else {
					out = append(out, rule+" "+t)
				}
			}
		}
	}
	return out
}
