package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
	"strings"
)

// Only the AWG transport object is accepted. Never allow arbitrary MaskedPrefs,
// WireGuard interface or device keys to travel through this endpoint.
const awgBadProfile = "Нужен корректный JSON профиля AWG v3. Проверьте поля, ключ и диапазоны."
const awgProfileLimit = 60 << 10

var awgNames = func() map[string]string {
	names := map[string]string{}
	for _, name := range strings.Fields("jc jmin jmax s1 s2 s3 s4 h1 h2 h3 h4 i1 i2 i3 i4 i5 header_protection_key content_padding_addition rekey_after_time rekey_timeout reject_after_time keepalive_timeout max_handshake_attempts random_trailers disable_cookies") {
		names[name] = name
		names[strings.ReplaceAll(name, "_", "")] = name
	}
	return names
}()

// The CLI exports snake_case, while LocalAPI marshals Go field names.
// Duplicates (even via two aliases) are ambiguous and must not be accepted.
func awgFields(data []byte, ranges bool) (map[string]json.RawMessage, error) {
	bad := E(awgBadProfile)
	d := json.NewDecoder(bytes.NewReader(data))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, bad
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		key, err := d.Token()
		field, ok := key.(string)
		if err != nil || !ok {
			return nil, bad
		}
		name := strings.ToLower(field)
		if ranges {
			if name != "min" && name != "max" {
				return nil, bad
			}
		} else {
			name = awgNames[name]
		}
		if name == "" || fields[name] != nil {
			return nil, bad
		}
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil || string(raw) == "null" {
			return nil, bad
		}
		fields[name] = raw
	}
	if t, err := d.Token(); err != nil || t != json.Delim('}') {
		return nil, bad
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, bad
	}
	return fields, nil
}

type awgRange struct{ min, max uint32 }

func awgReadRange(raw json.RawMessage) (awgRange, error) {
	var r awgRange
	if len(raw) > 0 && raw[0] == '"' {
		// The upstream CLI also accepts "123" and "123-456" in addition
		// to scalar integers and structured {min,max} ranges.
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return r, E(awgBadProfile)
		}
		a, b, hasMax := strings.Cut(strings.TrimSpace(text), "-")
		if !hasMax {
			b = a
		}
		lo, e := strconv.ParseUint(a, 10, 32)
		hi, ee := strconv.ParseUint(b, 10, 32)
		if e != nil || ee != nil || hi < lo {
			return r, E(awgBadProfile)
		}
		return awgRange{uint32(lo), uint32(hi)}, nil
	}
	if len(raw) != 0 && raw[0] == '{' {
		m, e := awgFields(raw, true)
		if e != nil || len(m) != 2 || json.Unmarshal(m["min"], &r.min) != nil || json.Unmarshal(m["max"], &r.max) != nil || r.max < r.min {
			return r, E(awgBadProfile)
		}
	} else {
		if json.Unmarshal(raw, &r.min) != nil {
			return r, E(awgBadProfile)
		}
		r.max = r.min
	}
	return r, nil
}

func validAWGSignature(v string) bool {
	if strings.IndexFunc(v, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
		return false
	}
	remaining := 65535
	for v = strings.TrimSpace(v); v != ""; v = strings.TrimSpace(v) {
		tag, rest, ok := strings.Cut(v, ">")
		if !ok || !strings.HasPrefix(tag, "<") {
			return false
		}
		parts := strings.Fields(tag[1:])
		if len(parts) == 0 {
			return false
		}
		switch parts[0] {
		case "b":
			if len(parts) != 2 {
				return false
			}
			b, e := hex.DecodeString(strings.TrimPrefix(parts[1], "0x"))
			if e != nil || len(b) == 0 {
				return false
			}
			remaining -= len(b)
		case "t", "ds", "d":
			if len(parts) != 1 {
				return false
			}
			if parts[0] == "t" {
				remaining -= 4
			}
		case "r", "rc", "rd", "dz":
			if len(parts) != 2 {
				return false
			}
			n, e := strconv.ParseUint(parts[1], 10, 16)
			if e != nil {
				return false
			}
			remaining -= int(n)
		default:
			return false
		}
		if remaining < 0 {
			return false
		}
		v = rest
	}
	return true
}

// Return canonical, sparse objects so CLI/LocalAPI round-trips can be
// compared without storing or printing raw request data in operation logs.
func parseAWGProfile(raw []byte) (M, error) {
	bad := E(awgBadProfile)
	if len(raw) > awgProfileLimit {
		return nil, bad
	}
	fields, err := awgFields(raw, false)
	if err != nil {
		return nil, bad
	}
	out := M{}
	numbers := map[string]uint32{}
	headers := [4]awgRange{{1, 1}, {2, 2}, {3, 3}, {4, 4}}
	for name, field := range fields {
		switch name {
		case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4":
			var n uint16
			if json.Unmarshal(field, &n) != nil {
				return nil, bad
			}
			if n != 0 {
				out[name] = n
				numbers[name] = uint32(n)
			}
		case "header_protection_key":
			var key string
			if json.Unmarshal(field, &key) != nil {
				return nil, bad
			}
			if key != "" && key != strings.Repeat("0", 64) {
				if _, e := hex.DecodeString(key); e != nil || len(key) != 64 {
					return nil, bad
				}
				out[name] = key
			}
		case "random_trailers", "disable_cookies":
			var flag bool
			if json.Unmarshal(field, &flag) != nil {
				return nil, bad
			}
			if flag {
				out[name] = true
			}
		case "i1", "i2", "i3", "i4", "i5":
			var sig string
			if json.Unmarshal(field, &sig) != nil || !validAWGSignature(sig) {
				return nil, bad
			}
			if sig != "" {
				out[name] = sig
			}
		default:
			r, e := awgReadRange(field)
			if e != nil {
				return nil, bad
			}
			if r.max == 0 {
				continue
			}
			if len(name) == 2 && name[0] == 'h' {
				headers[name[1]-'1'] = r
			}
			if r.min == r.max {
				out[name] = r.min
			} else {
				out[name] = M{"min": r.min, "max": r.max}
			}
		}
	}
	if (numbers["jmax"] != 0 && numbers["jmin"] > numbers["jmax"]) || numbers["jc"] > 4096 || numbers["jc"]*numbers["jmax"] > 64<<20 {
		return nil, bad
	}
	for i, a := range headers {
		if out["header_protection_key"] != nil && numbers["s"+strconv.Itoa(i+1)] < 12 {
			return nil, bad
		}
		for _, b := range headers[:i] {
			if a.min <= b.max && b.min <= a.max {
				return nil, bad
			}
		}
	}
	return out, nil
}

func awgMode(p M) string {
	if len(p) == 0 {
		return "wireguard"
	}
	if gb(p, "random_trailers") || gb(p, "disable_cookies") {
		return "awg31"
	}
	for k := range p {
		if strings.Contains(k, "_") {
			return "awg3"
		}
	}
	return "awg2"
}

func awgLabel(mode string) string {
	return map[string]string{"wireguard": "WireGuard", "awg2": "AWG v2", "awg3": "AWG v3", "awg31": "AWG v3.1"}[mode]
}

func awgInput(p M) (M, error) {
	if len(p) == 1 && gs(p, "mode") == "wireguard" {
		return M{}, nil
	}
	if len(p) != 2 || gs(p, "mode") != "awg" {
		return nil, E(awgBadProfile)
	}
	profile, e := parseAWGProfile([]byte(gs(p, "profile")))
	if e != nil || (awgMode(profile) != "awg3" && awgMode(profile) != "awg31") {
		return nil, E(awgBadProfile)
	}
	// Profiles exported by this editor must also fit the mobile client's
	// packet buffers. Existing daemon profiles remain readable for rollback.
	for i, limit := range []uint16{352, 504, 1636, 380} {
		n, _ := profile["s"+strconv.Itoa(i+1)].(uint16)
		if n > limit {
			return nil, E(awgBadProfile)
		}
	}
	return profile, nil
}
