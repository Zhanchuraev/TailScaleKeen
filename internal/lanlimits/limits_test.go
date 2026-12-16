package lanlimits

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestParseCanonical(t *testing.T) {
	raw := map[string]any{
		"protocol": "tcpudp", "ports": " 8080, 00080, 443, 8000 - 8020, 8015-8090, 443-443 ",
		"schedule": map[string]any{"days": "531", "start": "22:00", "end": "02:00", "offset": "-00:00"},
	}
	l, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if l.Protocol != "tcpudp" || l.Ports != "80,443,8000-8090" || l.Schedule == nil ||
		*l.Schedule != (Schedule{"135", "22:00", "02:00", "+00:00"}) {
		t.Fatalf("unexpected normalized output: %+v %+v", l, l.Schedule)
	}
	buf, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	var saved any
	if err := json.Unmarshal(buf, &saved); err != nil {
		t.Fatal(err)
	}
	got, err := Parse(saved)
	if err != nil || !slices.Equal(got.Matches(), l.Matches()) {
		t.Fatalf("different after saving: %v %v", got, err)
	}
	if len(got.Matches()) != 12 {
		t.Fatal(got.Matches())
	}
}

func TestParseRejectsMalformedInputs(t *testing.T) {
	type m = map[string]any
	for _, raw := range []any{
		nil, "tcp", Limit{Protocol: "tcp"}, m{}, m{"protocol": "all"}, m{"ports": ""},
		m{"protocol": 1, "ports": ""}, m{"protocol": "tcp", "ports": nil},
		m{"protocol": "tcp", "ports": 443}, m{"protocol": "all", "ports": "", "port": "443"},
		m{"protocol": "TCP", "ports": "443"}, m{"protocol": "tcp -j ACCEPT", "ports": ""},
		m{"protocol": "all", "ports": "", "schedule": nil}, m{"protocol": "tcp", "ports": "", "schedule": false},
		m{"protocol": "udp", "ports": "", "schedule": m{"days": "1"}},
		m{"protocol": "tcp", "ports": "", "schedule": m{"days": "1", "start": "22:00", "end": "02:00", "zone": "+00:00"}},
		m{"protocol": "tcp", "ports": "", "schedule": m{"days": 1, "start": "22:00", "end": "02:00", "offset": "+00:00"}},
		m{"protocol": "tcp", "ports": "", "schedule": m{"days": "1", "start": "22:00", "end": "02:00", "offset": "+00:00", "unknown": true}},
	} {
		if l, err := Parse(raw); err == nil || l.Empty() || len(l.Matches()) != 0 {
			t.Errorf("%#v: got %+v, %v", raw, l, err)
		}
	}
	for _, ports := range []string{
		" ", "-1", "65536", "0", "00", "8080-", "-80", "1--2", "1-2-3", "100-90", "0-1",
		"+22", "1.1", "1:23", "1, ,2", "1,", ",1", "22,22,22,22,22,22,22,22,22",
		"443 -j ACCEPT", "443\n", "443\x00", "４４３", strings.Repeat(" ", 129) + "80",
	} {
		if _, err := Parse(m{"protocol": "tcp", "ports": ports}); err != errPorts {
			t.Errorf("ports %q: %v", ports, err)
		}
	}
	for _, protocol := range []string{"all", "icmp"} {
		if _, err := Parse(m{"protocol": protocol, "ports": "80"}); err != errNoPorts {
			t.Errorf("%q with port: %v", protocol, err)
		}
	}
}

func TestScheduleValidation(t *testing.T) {
	for key, bad := range map[string][]string{
		"days":   {"", "0", "8", "17,3", "012", "11", "1 2", "12345671", "2\n"},
		"start":  {"", "1:00", "24:00", "00:60", "00:0", "07.00", "07:00:00", "+1:20", "01:30"},
		"end":    {"19:00", "2:03", "-1:23", "ff:ff", "09:35\n"},
		"offset": {"", "03:00", "Z03:00", "+14:15", "-12:15", "-02:10", "+03:60", "++3:00", "UTC"},
	} {
		for _, v := range bad {
			s := map[string]any{"days": "7", "start": "19:00", "end": "01:30", "offset": "+03:00"}
			s[key] = v
			if _, err := Parse(map[string]any{"protocol": "tcp", "ports": "443", "schedule": s}); err == nil {
				t.Errorf("accepted %s=%q", key, v)
			}
		}
	}
}

func TestMatches(t *testing.T) {
	for _, tt := range []struct {
		name string
		l    Limit
		want []string
	}{
		{"unrestricted", Limit{"all", "", nil}, []string{""}},
		{"ping", Limit{"icmp", "", nil}, []string{"-p icmp"}},
		{"all UDP ports", Limit{"udp", "", nil}, []string{"-p udp"}},
		{"single and range", Limit{"tcp", "1,65534-65535", nil}, []string{"-p tcp --dport 1", "-p tcp --dport 65534:65535"}},
		{"both protocols", Limit{"tcpudp", "53", nil}, []string{"-p tcp --dport 53", "-p udp --dport 53"}},
		{"local midnight only", Limit{"tcp", "443", &Schedule{"5", "22:00", "02:00", "+03:00"}},
			[]string{"-p tcp --dport 443 -m time --weekdays Fri --timestart 19:00:00 --timestop 22:59:59"}},
		{"week wraps", Limit{"all", "", &Schedule{"7", "23:59", "00:01", "+00:00"}},
			[]string{"-m time --weekdays Sun --timestart 23:59:00 --timestop 23:59:59",
				"-m time --weekdays Mon --timestart 00:00:00 --timestop 00:00:59"}},
		{"end at UTC midnight", Limit{"icmp", "", &Schedule{"12", "00:00", "01:00", "+01:00"}},
			[]string{"-p icmp -m time --weekdays Mon,Sun --timestart 23:00:00 --timestop 23:59:59"}},
		{"zero", Limit{}, nil},
		{"bad protocol", Limit{"udp --sport 1", "80", nil}, nil},
		{"bad ports", Limit{"tcp", "80\n-j ACCEPT", nil}, nil},
		{"bad day", Limit{"all", "", &Schedule{"1 -j", "00:00", "03:00", "+03:00"}}, nil},
		{"bad time", Limit{"all", "", &Schedule{"1", "01:00", "01:00", "+03:00"}}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.l.Matches(); !slices.Equal(got, tt.want) || (got == nil) != (tt.want == nil) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
			if tt.l.Empty() != (tt.name == "unrestricted") {
				t.Errorf("wrong Empty() for %+v", tt.l)
			}
		})
	}
}

// Read the emitted xt_time options independently, treating both endpoints
// as inclusive. The oracle below works in local time with no UTC splitting.
type emittedWindow struct {
	weekdays [7]bool
	from, to int
}

func readMatch(t *testing.T, rule string) emittedWindow {
	t.Helper()
	fields := strings.Fields(rule)
	if len(fields) != 8 || fields[0] != "-m" || fields[1] != "time" || fields[2] != "--weekdays" ||
		fields[4] != "--timestart" || fields[6] != "--timestop" {
		t.Fatalf("unexpected predicate %q", rule)
	}
	parse := func(s string) int {
		var h, m, sec int
		if n, err := fmt.Sscanf(s, "%d:%d:%d", &h, &m, &sec); err != nil || n != 3 ||
			h < 0 || h >= 24 || m < 0 || m >= 60 || sec < 0 || sec >= 60 {
			t.Fatalf("invalid time %q", s)
		}
		return 3600*h + 60*m + sec
	}
	w := emittedWindow{from: parse(fields[5]), to: parse(fields[7])}
	if w.from > w.to {
		t.Fatalf("wrapped UTC range %q", rule)
	}
	for _, name := range strings.Split(fields[3], ",") {
		idx := slices.Index([]string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}, name)
		if idx < 0 || w.weekdays[idx] {
			t.Fatalf("invalid weekdays %q", rule)
		}
		w.weekdays[idx] = true
	}
	return w
}

func TestUTCMatchesWholeWeek(t *testing.T) {
	const perDay = 24 * 60
	for offset := -12 * 60; offset <= 14*60; offset += 15 {
		label := fmt.Sprintf("%+03d:%02d", offset/60, absMod60(offset))
		if offset < 0 && offset > -60 {
			label = "-" + label[1:]
		}
		for _, tc := range []struct {
			days     string
			from, to int
		}{
			{"1", 0, 1}, {"5", 22 * 60, 2 * 60}, {"17", 1439, 0}, {"357", 721, 720},
			{"1234567", 785, 1050}, {"1245", 11*60 + 15, 1439}, {"367", 1439, 1438},
		} {
			hm := func(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }
			s := Schedule{tc.days, hm(tc.from), hm(tc.to), label}
			var fragments []emittedWindow
			for _, rule := range (Limit{"all", "", &s}).Matches() {
				fragments = append(fragments, readMatch(t, rule))
			}
			if len(fragments) == 0 || len(fragments) > 2 {
				t.Fatalf("invalid number of UTC fragments for %+v", s)
			}
			for utc := 0; utc < perDay*7; utc++ {
				local := (utc + offset + perDay*7) % (perDay * 7)
				weekday, minute := local/perDay, local%perDay
				active := minute >= tc.from && minute < tc.to
				if tc.from > tc.to {
					active = minute >= tc.from || minute < tc.to
					if minute < tc.to {
						weekday = (weekday + 6) % 7
					}
				}
				want := active && strings.Contains(tc.days, strconv.Itoa(weekday+1))
				for _, sec := range []int{0, 59} {
					matches := 0
					at := utc%perDay*60 + sec
					for _, w := range fragments {
						if w.weekdays[utc/perDay] && w.from <= at && at <= w.to {
							matches++
						}
					}
					if matches > 1 || (matches == 1) != want {
						t.Fatalf("%+v at UTC minute %d second %d: %d matches, want %v", s, utc, sec, matches, want)
					}
				}
			}
		}
	}
}

func absMod60(n int) int {
	return max(n, -n) % 60
}
