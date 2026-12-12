package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func awgReleaseFixture() string {
	var assets []map[string]any
	for _, b := range awgFiles {
		name := b.name + "-linux-arm64"
		assets = append(assets, map[string]any{"name": name, "size": b.size, "digest": "sha256:" + b.sum, "browser_download_url": awgReleaseURL + name})
	}
	raw, _ := json.Marshal(map[string]any{"tag_name": awgTag, "draft": false, "prerelease": false, "assets": assets})
	return string(raw)
}

func TestAWGRevisionOrder(t *testing.T) {
	ordered := []string{"v1.106.4", "v1.106.4-r1", "v1.106.4-r2", "v1.106.4-r3", awgTag, "v1.106.4-r10", "v1.106.5", "v1.108.2-r1", "v2.0.0"}
	for i, a := range ordered {
		for j, b := range ordered {
			if awgNewer(a, b) != (i > j) {
				t.Fatal(a, b)
			}
		}
	}
	for _, bad := range []string{"1.106.4-r3", "v1.106.4-rc1", "v1.106.4-r0", "v1.106.4-r03", "v1.106.4-r3/other", "v2.999999.0", "v1.106.5\n"} {
		if awgTagRE.MatchString(bad) || awgNewer(bad, awgTag) {
			t.Fatal(bad)
		}
	}
}

func TestAWGCatalogRequiresBothPinnedAssets(t *testing.T) {
	raw := awgReleaseFixture()
	for current := range awgKnownPairs {
		if awgRunningVersions[current] == "" {
			t.Fatal("missing running daemon identity", current)
		}
		release, err := parseAWGRelease(raw, current)
		if err != nil || release.blocked || release.latest != awgTag || release.available != (current != awgTag) {
			t.Fatal(current, release, err)
		}
	}
	for _, change := range [][2]string{
		{awgCLISHA, strings.Repeat("a", 64)}, {awgDaemonSHA, strings.Repeat("a", 64)},
		{"32262642", "32262643"}, {"47092967", "47092968"}, {"github.com/", "example.org/"},
		{"tailscaled-linux-arm64", "tailscaled-linux-arm"}, {"tailscaled-linux-arm64", "tailscale-linux-arm64"},
		{`"draft":false`, `"draft":true`}, {`"prerelease":false`, `"prerelease":true`},
		{`"prerelease":false`, `"prerelease":null`}, {awgTag, "v1.106.4-r1"}, {awgTag, "v1.106.4-rc3"},
	} {
		modified := strings.ReplaceAll(raw, change[0], change[1])
		if modified == raw {
			t.Fatal("fixture not changed", change)
		}
		if got, err := parseAWGRelease(modified, "v1.106.4-r1"); err == nil || got.available {
			t.Fatal("unsafe release", change, got)
		}
	}
	if _, err := parseAWGRelease(raw, "unverified"); err == nil {
		t.Fatal("unrecognized installation")
	}
	if _, err := parseAWGRelease("not JSON", awgTag); err == nil {
		t.Fatal("bad metadata")
	}
	unknown := strings.ReplaceAll(raw, awgTag, "v1.106.4-r10")
	if got, err := parseAWGRelease(unknown, awgTag); err != nil || !got.blocked || got.available || got.latest != "v1.106.4-r10" {
		t.Fatal("untrusted upstream release offered", got, err)
	}
}
