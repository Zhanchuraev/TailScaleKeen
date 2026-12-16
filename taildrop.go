package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// Only use tailscaled's Unix LocalAPI. The physical directory, when known,
// is a display hint. No browser-supplied name is ever used as a local path.
const (
	dropMax     = int64(2 << 30)
	dropTimeout = 30 * time.Minute
	dropBase    = "http://local-tailscaled.sock/localapi/v0/"
)

type taildropAPI struct {
	client    *http.Client
	root      string
	sending   atomic.Bool
	downloads chan struct{}
	listings  chan struct{}
}

func newTaildropAPI() *taildropAPI {
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var last error
			for _, sock := range []string{"/var/run/tailscale/tailscaled.sock", "/opt/var/run/tailscale/tailscaled.sock"} {
				conn, err := d.DialContext(ctx, "unix", sock)
				if err == nil {
					return conn, nil
				}
				last = err
			}
			return nil, last
		}}
	return &taildropAPI{root: "/opt/var/lib/tailscale/files", downloads: make(chan struct{}, 2), listings: make(chan struct{}, 3),
		client: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type dropFile struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}
type dropTarget struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	IP   string `json:"ip"`
}
type dropPeer struct {
	ID, HostName, DNSName                     string
	UserID, AltSharerUserID                   uint64
	Online, InNetworkMap, Expired, ShareeNode bool
	TaildropTarget                            int
	TailscaleIPs                              []netip.Addr
}
type dropStatus struct {
	BackendState string
	Self         dropPeer
	Peer         map[string]dropPeer
	User         map[uint64]struct{ LoginName string }
}

var dropID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,96}$")

func dropName(name string) bool {
	if name == "" || len(name) > 255 || name == "." || name == ".." || !utf8.ValidString(name) || strings.TrimSpace(name) != name || strings.ContainsAny(name, "/\\:*\"<>|") || strings.HasSuffix(name, ".partial") || strings.HasSuffix(name, ".deleted") {
		return false
	}
	for _, r := range name {
		if !unicode.IsGraphic(r) {
			return false
		}
	}
	return true
}

func (td *taildropAPI) metadata(ctx context.Context, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", dropBase+path, nil)
	if err != nil {
		return err
	}
	resp, err := td.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("LocalAPI HTTP %d", resp.StatusCode)
	}
	// Bound metadata on routers even with a very large network or inbox.
	lr := &io.LimitedReader{R: resp.Body, N: 4 << 20}
	dec := json.NewDecoder(lr)
	if dec.Decode(out) != nil || dec.Decode(new(any)) != io.EOF || lr.N == 0 {
		return fmt.Errorf("invalid LocalAPI metadata")
	}
	return nil
}

func (td *taildropAPI) inbox(ctx context.Context) ([]dropFile, error) {
	var items []dropFile
	if td.metadata(ctx, "files/", &items) != nil {
		return nil, E("Не удалось открыть входящие Taildrop. Проверьте подключение Tailscale.", 503)
	}
	files := make([]dropFile, 0, len(items))
	for _, f := range items {
		if f.Size >= 0 && dropName(f.Name) {
			files = append(files, f)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	return files, nil
}

// Match the current account and the upstream TaildropTargetAvailable enum.
// InNetworkMap excludes obsolete peers retained by the local WireGuard engine.
func (td *taildropAPI) recipients(ctx context.Context) ([]dropTarget, string, error) {
	var st dropStatus
	if td.metadata(ctx, "status", &st) != nil || st.Self.UserID == 0 {
		return nil, "", E("Не удалось обновить список получателей.", 503)
	}
	path := ""
	if login := st.User[st.Self.UserID].LoginName; dropName(login) {
		dir := filepath.Join(td.root, fmt.Sprintf("%s-uid-%d", strings.ReplaceAll(login, "@", "-"), st.Self.UserID))
		if info, err := os.Lstat(dir); err == nil && info.IsDir() {
			path = dir
		}
	}
	peers := []dropTarget{}
	if st.BackendState != "Running" {
		return peers, path, nil
	}
	for _, p := range st.Peer {
		if p.ID == st.Self.ID || !dropID.MatchString(p.ID) || p.UserID != st.Self.UserID || p.AltSharerUserID != 0 || p.ShareeNode || p.Expired || !p.Online || !p.InNetworkMap || p.TaildropTarget != 1 {
			continue
		}
		var ip netip.Addr
		for _, addr := range p.TailscaleIPs {
			if !addr.IsGlobalUnicast() || addr.Zone() != "" {
				continue
			}
			ip = addr
			if ip.Is4() {
				break
			}
		}
		if !ip.IsValid() {
			continue
		}
		name, _, _ := strings.Cut(p.DNSName, ".")
		if name == "" {
			name = p.HostName
		}
		if name == "" {
			name = ip.String()
		}
		peers = append(peers, dropTarget{p.ID, name, ip.String()})
	}
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].Name == peers[j].Name {
			return peers[i].IP < peers[j].IP
		}
		return peers[i].Name < peers[j].Name
	})
	return peers, path, nil
}

func (td *taildropAPI) list(ctx context.Context) reply {
	select {
	case td.listings <- struct{}{}:
		defer func() { <-td.listings }()
	default:
		return errReply(E("Подождите завершения текущей передачи.", 429), "")
	}
	files, err := td.inbox(ctx)
	peers, path, peerErr := td.recipients(ctx)
	if err != nil && peerErr != nil {
		return errReply(err, "")
	}
	return jsonReply(200, M{"files": files, "targets": peers, "path": path, "limit": dropMax, "inbox_error": err != nil, "targets_error": peerErr != nil})
}

func (td *taildropAPI) open(ctx context.Context, name string, size int64) (io.ReadCloser, error) {
	list, err := td.inbox(ctx)
	if err != nil {
		return nil, err
	}
	for _, f := range list {
		if f.Name != name || f.Size != size {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, "GET", dropBase+"files/"+url.PathEscape(name), nil)
		if err != nil {
			break
		}
		resp, err := td.client.Do(req)
		if err != nil {
			break
		}
		if resp.StatusCode == 200 && resp.ContentLength == size {
			return resp.Body, nil
		}
		resp.Body.Close()
		break
	}
	return nil, E("Файл изменился или отсутствует. Обновите входящие.", 409)
}

// Stream directly to tailscaled. No multipart parsing, staging file, shell or
// arbitrary destination URL. Only an HTTP 200 from file-put means delivery.
func (td *taildropAPI) send(ctx context.Context, target, name string, size int64, src io.Reader) error {
	var body io.Reader = http.NoBody
	if size > 0 {
		body = io.LimitReader(src, size)
	}
	req, err := http.NewRequestWithContext(ctx, "PUT", dropBase+"file-put/"+target+"/"+url.PathEscape(name), body)
	failed := E("Получатель не подтвердил передачу. Проверьте входящие перед повтором.", 502)
	if err != nil {
		return failed
	}
	req.ContentLength = size
	resp, err := td.client.Do(req)
	if err != nil {
		return failed
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return failed
	}
	if _, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096)); err != nil {
		return failed
	}
	return nil
}

func (a *App) serveTaildrop(w http.ResponseWriter, r *http.Request) {
	fail := func(err error) {
		a.write(w, r, errReply(err, "Не удалось выполнить передачу."))
	}
	op := r.URL.Path
	send := op == "/api/taildrop/send" || op == "/api/taildrop/forward"
	read := op == "/api/taildrop" || op == "/api/taildrop/download"
	if !send && !read {
		fail(E("Страница не найдена", 404))
		return
	}
	if (send && r.Method != "POST") || (read && r.Method != "GET" && r.Method != "HEAD") {
		fail(E("Метод не поддерживается", 405))
		return
	}
	if _, _, err := a.require(r, send); err != nil {
		fail(err)
		return
	}
	if !a.svc.profileGate.TryRLock() {
		fail(E(profileBusy, 409))
		return
	}
	defer a.svc.profileGate.RUnlock()
	td := a.files
	if op == "/api/taildrop" {
		a.write(w, r, td.list(r.Context()))
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	name := q.Get("name")
	size, sizeErr := strconv.ParseInt(q.Get("size"), 10, 64)
	if err != nil || len(q["name"]) != 1 || len(q["size"]) != 1 || !dropName(name) || sizeErr != nil || size < 0 {
		fail(E("Проверьте имя и размер файла."))
		return
	}
	if send && size > dropMax {
		fail(E("Максимальный размер отправляемого файла — 2 ГиБ.", 413))
		return
	}
	if a.stopping.Load() || a.svc.updateActive() {
		fail(E("Дождитесь завершения обновления панели.", 503))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), dropTimeout)
	defer cancel()
	rc := http.NewResponseController(w)
	if read {
		select {
		case td.downloads <- struct{}{}:
			defer func() { <-td.downloads }()
		default:
			fail(E("Подождите завершения текущей передачи.", 429))
			return
		}
		src, err := td.open(ctx, name, size)
		if err != nil {
			fail(err)
			return
		}
		defer src.Close()
		_ = rc.SetWriteDeadline(time.Now().Add(dropTimeout))
		h := w.Header()
		securityHeaders(h)
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Type", "application/octet-stream")
		h.Set("Content-Security-Policy", "default-src 'none'; sandbox; frame-ancestors 'none'")
		h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
		h.Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(http.StatusOK)
		if r.Method == "GET" {
			_, _ = io.CopyN(w, src, size)
		}
		return
	}
	target := q.Get("target")
	if len(q["target"]) != 1 || !dropID.MatchString(target) {
		fail(E("Выберите получателя."))
		return
	}
	forward := op == "/api/taildrop/forward"
	if (forward && r.ContentLength != 0) || (!forward && r.ContentLength != size) || r.Header.Get("Content-Encoding") != "" {
		fail(E("Проверьте имя и размер файла.", 400))
		return
	}
	if !forward {
		if mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type")); e != nil || mt != "application/octet-stream" {
			fail(E("Неверный формат передачи файла.", 415))
			return
		}
	}
	if !td.sending.CompareAndSwap(false, true) {
		fail(E("Подождите завершения текущей передачи.", 429))
		return
	}
	defer td.sending.Store(false)
	peers, _, err := td.recipients(ctx)
	if err != nil {
		fail(err)
		return
	}
	eligible := false
	for _, p := range peers {
		if p.ID == target {
			eligible = true
			break
		}
	}
	if !eligible {
		fail(E("Получатель недоступен. Обновите список устройств.", 409))
		return
	}
	src := r.Body
	if forward {
		src, err = td.open(ctx, name, size)
		if err != nil {
			fail(err)
			return
		}
		defer src.Close()
	}
	deadline := time.Now().Add(dropTimeout)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	if err := td.send(ctx, target, name, size, src); err != nil {
		fail(err)
		return
	}
	a.write(w, r, jsonReply(200, M{"ok": true, "size": size}))
}
