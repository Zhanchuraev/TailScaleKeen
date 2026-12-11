package main

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type dropRoundTrip func(*http.Request) (*http.Response, error)

func (f dropRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTaildropStreams(t *testing.T) {
	a := testPanel(t)
	writeTestJSON(t, a.acc.path, M{"username": "fixture", "password_hash": "fixture"})
	token, s := a.createSession("fixture")
	root := t.TempDir()
	a.files.root = root
	folder := filepath.Join(root, "test-local-uid-1")
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	const name = "Лето & 1# + %.ipa"
	const data = "\x00\x01\x02\xff"
	var sent []string
	var unavailable bool
	var reject bool
	var getCount int
	a.files.client.Transport = dropRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "local-tailscaled.sock" || r.Header.Get("Cookie") != "" || r.Header.Get("X-CSRF-Token") != "" {
			t.Fatalf("unexpected LocalAPI request %s", r.URL)
		}
		body := ""
		code := 200
		switch r.Method + " " + r.URL.Path {
		case "GET /localapi/v0/status":
			if unavailable {
				code = 503
				body = "sensitive backend error"
				break
			}
			p := func(id string, owner int, online, inMap bool, eligibility int) M {
				return M{"ID": id, "UserID": owner, "HostName": "mobile", "DNSName": "phone.example.", "Online": online, "InNetworkMap": inMap, "TaildropTarget": eligibility, "TailscaleIPs": []string{"100.101.102.103"}}
			}
			body = string(jsonBytes(M{"BackendState": "Running", "Self": M{"ID": "router", "UserID": 1}, "User": M{"1": M{"LoginName": "test@local"}}, "Peer": M{
				"key1": p("51", 1, true, true, 1), "key2": p("old", 1, false, true, 1), "key3": p("other", 2, true, true, 1),
				"key4": p("stale", 1, true, false, 1), "key5": p("blocked", 1, true, true, 4),
			}}))
		case "GET /localapi/v0/files/":
			body = string(jsonBytes([]M{{"Name": name, "Size": len(data)}, {"Name": "test.partial", "Size": 17}, {"Name": "../../etc/shadow", "Size": 1}}))
		case "GET /localapi/v0/files/" + name:
			getCount++
			if r.URL.RawQuery != "" || r.URL.EscapedPath() != "/localapi/v0/files/"+url.PathEscape(name) {
				t.Fatalf("bad URL %q", r.URL)
			}
			body = data
		case "PUT /localapi/v0/file-put/51/" + name, "PUT /localapi/v0/file-put/51/zero":
			b, err := io.ReadAll(r.Body)
			if err != nil || int64(len(b)) != r.ContentLength {
				t.Errorf("length %d vs %d, %v", len(b), r.ContentLength, err)
			}
			if reject {
				code = 403
				body = "private response"
				break
			}
			sent = append(sent, string(b))
		default:
			t.Fatalf("unexpected LocalAPI operation %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: code, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})
	query := "?target=51&name=" + url.QueryEscape(name) + "&size=4"
	request := func(method, path, body string, auth, csrf bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/taildrop"+path, strings.NewReader(body))
		if auth {
			r.AddCookie(&http.Cookie{Name: "ts_panel", Value: token})
		}
		if csrf {
			r.Header.Set("X-CSRF-Token", s.csrf)
		}
		r.Header.Set("Content-Type", "application/octet-stream")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), "private response") || strings.Contains(w.Body.String(), "sensitive backend error") {
			t.Fatalf("%s %s: %d %q", method, path, w.Code, w.Body.String())
		}
		return w
	}
	request("GET", "", "", false, false, 401)
	request("GET", "/download"+query, "", false, false, 401)
	request("POST", "/forward"+query, "", true, false, 403)
	request("POST", "/send"+query, data, false, false, 401)
	request("POST", "/send"+query, data, true, false, 403)
	request("GET", "/send"+query, "", true, false, 405)
	request("POST", "/send"+query, "xx", true, true, 400)
	request("POST", "/send?name=ok&target=51&size=2147483649", "", true, true, 413)
	request("POST", "/forward?name=ok&target=51&size=9", "", true, true, 409)
	request("GET", "/download"+query+"&name=another", "", true, false, 400)
	request("GET", "/download?name=other&size=0", "", true, false, 409)
	for _, id := range []string{"other", "stale", "old", "blocked"} {
		request("POST", "/send"+strings.Replace(query, "51", id, 1), data, true, true, 409)
	}
	if getCount != 0 || len(sent) != 0 {
		t.Fatal("accessed data for invalid request")
	}
	var index struct {
		Files   []dropFile
		Targets []dropTarget
		Path    string
	}
	w := request("GET", "", "", true, false, 200)
	if err := json.Unmarshal(w.Body.Bytes(), &index); err != nil || len(index.Files) != 1 || index.Files[0].Name != name || index.Path != folder || len(index.Targets) != 1 || index.Targets[0].ID != "51" {
		t.Fatalf("unexpected listing %v %s", err, w.Body)
	}
	w = request("GET", "/download"+query, "", true, false, 200)
	typ, params, err := mime.ParseMediaType(w.Header().Get("Content-Disposition"))
	if err != nil || typ != "attachment" || params["filename"] != name || w.Body.String() != data || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download %v %q", w.Header(), w.Body)
	}
	request("POST", "/forward"+query, "", true, true, 200)
	request("POST", "/send"+query, "test", true, true, 200)
	request("POST", "/send?target=51&size=0&name=zero", "", true, true, 200)
	reject = true
	request("POST", "/send"+query, "test", true, true, 502)
	a.files.sending.Store(true)
	request("POST", "/send"+query, "test", true, true, 429)
	a.files.sending.Store(false)
	unavailable = true
	request("POST", "/send"+query, "test", true, true, 503)
	w = request("GET", "", "", true, false, 200)
	if !strings.Contains(w.Body.String(), `"targets_error":true`) {
		t.Error("no partial error flag")
	}
	if getCount != 2 || len(sent) != 3 || sent[0] != data || sent[1] != "test" || sent[2] != "" {
		t.Fatalf("transfers %#v reads %d", sent, getCount)
	}
}

func TestTaildropBasename(t *testing.T) {
	for _, s := range []string{"", ".", "..", "../x", "x\\y", "a/b", "x\n", string([]byte{0xff}), "\r\nX:injected", "a.partial", "a.deleted", "file ", "\u202eexe", strings.Repeat("я", 128)} {
		if dropName(s) {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"a.txt", "Июль 👍.zip", "файл 7%23", strings.Repeat("x", 255)} {
		if !dropName(s) {
			t.Errorf("rejected %q", s)
		}
	}
}
