package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestPanelReleaseMetadataFallback(t *testing.T) {
	const ver = "9999.1.1"
	const api = "https://api.github.com/repos/Zhanchuraev/TailscaleKeen/releases/"
	const binary = "https://github.com/Zhanchuraev/TailscaleKeen/releases/download/v" + ver + "/tailscalekeen-linux-arm64"
	asset := func(name, url string) M {
		return M{"name": name, "browser_download_url": url, "size": 1234, "state": "uploaded"}
	}
	exe := asset(binaryAsset, binary)
	sum := asset(binaryAsset+".sha256", binary+".sha256")
	release := func(assets ...M) string {
		t.Helper()
		data, err := json.Marshal(M{"id": 42, "tag_name": "v" + ver, "assets": assets})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	complete := release(exe, sum)
	partial := release(exe)
	legacy := strings.ReplaceAll(complete, "TailscaleKeen", "TailScaleKeen")
	const invalid = "Invalid GitHub release metadata"
	const pending = "Incomplete release assets"
	for _, tc := range []struct {
		name, latest, byTag, wantErr string
	}{
		{"complete", complete, "", ""},
		{"legacy name", legacy, "", ""},
		{"stale latest", partial, complete, ""},
		{"empty assets", release(), legacy, ""},
		{"upload finished", strings.Replace(complete, "uploaded", "starter", 1), complete, ""},
		{"URL became available", release(asset(binaryAsset, ""), sum), complete, ""},
		{"still incomplete", partial, partial, pending},
		{"cannot combine snapshots", partial, release(sum), pending},
		{"still uploading", partial, strings.Replace(complete, "uploaded", "starter", 1), pending},
		{"empty file", partial, strings.Replace(complete, `"size":1234`, `"size":0`, 1), pending},
		{"wrong tag", partial, strings.ReplaceAll(complete, ver, "9999.1.2"), invalid},
		{"release was recreated", partial, strings.Replace(complete, `"id":42`, `"id":43`, 1), invalid},
		{"draft", partial, `{"draft":true,` + complete[1:], invalid},
		{"prerelease", partial, `{"prerelease":true,` + complete[1:], invalid},
		{"duplicate despite missing URL", release(asset(binaryAsset, ""), exe, sum), "", "Duplicate release asset"},
		{"duplicate on retry", partial, release(exe, sum, sum), "Duplicate release asset"},
		{"foreign repository", strings.Replace(partial, "Zhanchuraev", "someone", 1), "", invalid},
		{"wrong asset URL on retry", partial, release(exe, asset(binaryAsset+".sha256", binary)), invalid},
		{"invalid tag", `{"tag_name":"v1.2.3/extra"}`, "", "Invalid release version"},
		{"tag lookup unavailable", partial, "offline", "offline"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := []string{api + "latest"}
			if tc.byTag != "" {
				requests = append(requests, api+"tags/v"+ver)
			}
			got, err := checkPanelRelease(func(endpoint string) (string, error) {
				if len(requests) == 0 || requests[0] != endpoint {
					t.Fatalf("unexpected request %q", endpoint)
				}
				requests = requests[1:]
				if endpoint == api+"latest" {
					return tc.latest, nil
				}
				if tc.byTag == "offline" {
					return "", errors.New("offline")
				}
				return tc.byTag, nil
			})
			if len(requests) != 0 {
				t.Fatalf("missed %v", requests)
			}
			if tc.wantErr != "" {
				if got != nil || err == nil || err.Error() != tc.wantErr {
					t.Fatalf("expected %q, got %v, %v", tc.wantErr, got, err)
				}
				if e, ok := err.(*Error); tc.wantErr == pending && (!ok || e.Status != http.StatusServiceUnavailable) {
					t.Errorf("expected temporary failure, got %v", err)
				}
				return
			}
			if err != nil || got["latest"] != ver || got["available"] != true {
				t.Fatalf("unexpected release %v, %v", got, err)
			}
			assets := got["assets"].(M)
			for _, name := range []string{binaryAsset, binaryAsset + ".sha256"} {
				if url, ok := assets[name].(string); !ok || !panelAssetURLMatches(url, ver, name) {
					t.Errorf("missing verified asset %s", name)
				}
			}
		})
	}
}

func TestPanelReleaseCurrentDoesNotNeedAssets(t *testing.T) {
	calls := 0
	got, err := checkPanelRelease(func(string) (string, error) {
		calls++
		return `{"tag_name":"v` + Version + `","assets":[]}`, nil
	})
	if err != nil || got["available"] != false || calls != 1 {
		t.Fatalf("unexpected release %v, %v, requests %d", got, err, calls)
	}
}
