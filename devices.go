package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

type Devices struct {
	path string
	ts   *Tailscale
	mu   sync.Mutex
}

func NewDevices(state string, ts *Tailscale) *Devices {
	return &Devices{path: filepath.Join(state, "devices.json"), ts: ts}
}

func idOf(n M) string {
	v := n["ID"]
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func (d *Devices) known(snap M) (string, map[string]M, error) {
	if snap == nil {
		var err error
		if snap, err = d.ts.snapshot(true); err != nil {
			return "", nil, err
		}
	}
	prefs := gm(snap, "prefs")
	sum := sha256.Sum256([]byte(gs(prefs, "ControlURL")))
	realm := hex.EncodeToString(sum[:])
	own := M{}
	for k, v := range gm(snap, "self") {
		own[k] = v
	}
	own["Online"] = gb(snap, "online")
	own["is_self"] = true
	out := map[string]M{}
	for _, n := range append([]M{own}, peersOf(snap)...) {
		if id := idOf(n); id != "" {
			out[id] = n
		}
	}
	return realm, out, nil
}

func recordRevision(rec M) string {
	if rec == nil {
		rec = M{}
	}
	sum := sha256.Sum256(jsonBytes(rec))
	return hex.EncodeToString(sum[:])
}

func defaultURL(peer M) string {
	ips := strList(peer["TailscaleIPs"])
	ip := ""
	for _, x := range ips {
		if !strings.Contains(x, ":") {
			ip = x
			break
		}
	}
	if ip == "" && len(ips) > 0 {
		ip = ips[0]
	}
	if ip == "" {
		return ""
	}
	if strings.Contains(ip, ":") {
		ip = "[" + ip + "]"
	}
	return "http://" + ip + ":5252/"
}

func deviceCard(peer, rec M) M {
	custom := gs(rec, "url")
	shown := custom
	if shown == "" {
		shown = defaultURL(peer)
	}
	return M{
		"notes": gs(rec, "notes"), "url": shown, "custom_url": custom,
		"revision": recordRevision(rec), "updated_at": rec["updated_at"],
	}
}

func (d *Devices) list(snap M) (map[string]M, error) {
	realm, peers, err := d.known(snap)
	if err != nil {
		return nil, err
	}
	saved := gm(readJSON(d.path), realm)
	out := map[string]M{}
	for key, peer := range peers {
		out[key] = deviceCard(peer, gm(saved, key))
	}
	return out, nil
}

func (d *Devices) save(fields M) (M, error) {
	want := map[string]bool{"id": true, "notes": true, "url": true, "revision": true}
	if len(fields) != len(want) {
		return nil, E("Неверные поля карточки устройства")
	}
	for k := range fields {
		if !want[k] {
			return nil, E("Неверные поля карточки устройства")
		}
	}
	realm, peers, err := d.known(nil)
	if err != nil {
		return nil, err
	}
	key, ok := fields["id"].(string)
	if !ok {
		return nil, E("Устройство отсутствует в текущей сети", 404)
	}
	peer, ok := peers[key]
	if !ok {
		return nil, E("Устройство отсутствует в текущей сети", 404)
	}
	notes, ok1 := fields["notes"].(string)
	link, ok2 := fields["url"].(string)
	revision, _ := fields["revision"].(string)
	if !ok1 || len([]rune(notes)) > 4000 {
		return nil, E("Заметка: не более 4000 символов")
	}
	for _, c := range notes {
		if c < 32 && c != '\n' && c != '\r' && c != '\t' {
			return nil, E("Заметка: не более 4000 символов")
		}
	}
	badURL := E("Неверный адрес веб-интерфейса")
	if !ok2 || len([]rune(link)) > 1000 {
		return nil, badURL
	}
	for _, c := range link {
		if unicode.IsSpace(c) || c < 32 {
			return nil, badURL
		}
	}
	if link != "" {
		bad := E("Укажите HTTP(S)-адрес Tailscale этого устройства, без логина и пароля в ссылке")
		u, err := url.Parse(link)
		if err != nil {
			return nil, bad
		}
		hosts := map[string]bool{strings.ToLower(strings.TrimRight(gs(peer, "DNSName"), ".")): true}
		for _, ip := range strList(peer["TailscaleIPs"]) {
			hosts[ip] = true
		}
		host := strings.ToLower(strings.TrimRight(u.Hostname(), "."))
		if (u.Scheme != "http" && u.Scheme != "https") || host == "" || !hosts[host] || u.User != nil {
			return nil, bad
		}
		if ps := u.Port(); ps != "" {
			n, err := strconv.Atoi(ps)
			if err != nil || n < 1 || n > 65535 {
				return nil, bad
			}
		}
	}
	d.mu.Lock()
	all := readJSON(d.path)
	saved := gm(all, realm)
	if saved == nil {
		saved = M{}
		all[realm] = saved
	}
	if revision != recordRevision(gm(saved, key)) {
		d.mu.Unlock()
		return nil, E("Карточка изменена в другом окне. Откройте её заново.", 409)
	}
	if strings.TrimSpace(notes) == "" && link == "" {
		delete(saved, key)
	} else {
		saved[key] = M{"notes": strings.TrimSpace(notes), "url": link, "updated_at": time.Now().Unix()}
	}
	err = writeJSON(d.path, all)
	d.mu.Unlock()
	if err != nil {
		return nil, E("Не удалось сохранить карточку", 500)
	}
	// The reply describes the record just committed in this controller's realm.
	// Re-querying Tailscale here could instead return a peer from a new network.
	return deviceCard(peer, gm(saved, key)), nil
}
