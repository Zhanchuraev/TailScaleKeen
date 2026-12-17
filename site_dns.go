package main

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// This pool is never assigned to a physical interface. Each approved session
// has its own short-lived mapping, so two sources cannot overwrite one another.
const sitePool = "10.253.240.0/20"
const siteDNS = "10.253.240.1"

var xkCatalog = [][]string{
	{"youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com", "youtubei.googleapis.com", "youtube.googleapis.com", "yt3.ggpht.com", "youtube-ui.l.google.com"},
	{"instagram.com", "cdninstagram.com", "ig.me", "instagram.net"},
	{"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"},
}

func siteAllowed(host string, mask int) bool {
	if len(host) > 253 || host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	for n, g := range xkCatalog {
		if mask&(1<<n) == 0 {
			continue
		}
		for _, domain := range g {
			if host == domain || strings.HasSuffix(host, "."+domain) {
				return true
			}
		}
	}
	return false
}

type siteLease struct {
	name  string
	until time.Time
}
type siteBook struct {
	mu      sync.Mutex
	byName  map[string]netip.Addr
	records map[netip.Addr]siteLease
	cursor  uint32
}

func (b *siteBook) address(name string, now time.Time) netip.Addr {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.records == nil {
		b.records = make(map[netip.Addr]siteLease)
		b.byName = make(map[string]netip.Addr)
		b.cursor = uint32(now.UnixNano()) % 4093
	}
	lease := siteLease{name, now.Add(10 * time.Minute)}
	if ip, ok := b.byName[name]; ok {
		b.records[ip] = lease
		return ip
	}
	for range 4093 {
		b.cursor = (b.cursor + 1) % 4093
		i := b.cursor + 2
		ip := netip.AddrFrom4([4]byte{10, 253, 240 + byte(i>>8), byte(i)})
		if old, ok := b.records[ip]; ok {
			if now.Before(old.until.Add(30 * time.Minute)) {
				continue
			}
			delete(b.byName, old.name)
		}
		b.records[ip] = lease
		b.byName[name] = ip
		return ip
	}
	return netip.Addr{}
}

func (b *siteBook) lookup(ip netip.Addr, now time.Time) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if l := b.records[ip]; now.Before(l.until) {
		return l.name
	}
	return ""
}

// One standard question only. Never copy untrusted answer/additional data
// into the response or accept pointers inside the first question.
func siteQuestion(msg []byte) (string, int, bool) {
	if len(msg) < 17 || len(msg) > 4096 || msg[2]&0xf8 != 0 || binary.BigEndian.Uint16(msg[4:]) != 1 || binary.BigEndian.Uint32(msg[6:]) != 0 {
		return "", 0, false
	}
	var labels []string
	pos := 12
	for {
		if pos >= len(msg) || pos > 266 {
			return "", 0, false
		}
		n := int(msg[pos])
		pos++
		if n == 0 {
			break
		}
		if n > 63 || pos+n > len(msg) {
			return "", 0, false
		}
		part := string(msg[pos : pos+n])
		if strings.ContainsRune(part, '.') {
			return "", 0, false
		}
		labels = append(labels, part)
		pos += n
	}
	if pos+4 > len(msg) {
		return "", 0, false
	}
	return strings.ToLower(strings.Join(labels, ".")), pos + 4, true
}

func (b *siteBook) answer(msg []byte, mask int, now time.Time) []byte {
	host, end, ok := siteQuestion(msg)
	if !ok {
		return nil
	}
	reply := append([]byte(nil), msg[:end]...)
	reply[2] = 0x80 | msg[2]&1
	reply[3] = 0x80
	clear(reply[6:12])
	if !siteAllowed(host, mask) || binary.BigEndian.Uint16(msg[end-2:]) != 1 {
		reply[3] |= 5 // REFUSED
		return reply
	}
	// No HTTPS address hints, ECH override, or AAAA path around this route.
	if binary.BigEndian.Uint16(msg[end-4:]) != 1 {
		return reply
	}
	ip := b.address(host, now)
	if !ip.IsValid() {
		reply[3] |= 2
		return reply
	}
	reply[7] = 1
	reply = append(reply, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4)
	return append(reply, ip.AsSlice()...)
}
