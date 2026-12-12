package main

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
)

// Only this pair can be installed. On a new reviewed release, keep the previous
// pair in awgKnownPairs for identification and move the install pin forward.
const (
	awgBase       = "1.106.4"
	awgTag        = "v1.106.4-r4"
	awgLong       = "1.106.4-r4-tfa57a5b44"
	awgRepo       = "LiuTangLei/tailscale"
	awgAPI        = "https://api.github.com/repos/" + awgRepo + "/releases/latest"
	awgReleaseURL = "https://github.com/" + awgRepo + "/releases/download/" + awgTag + "/"
	awgCLISHA     = "fdb2cf8caa089a39c3741c33ea7d0d8748ce8083e3224d664bbfbcc06bae3fcd"
	awgDaemonSHA  = "8a7d95d478b7fd2daa66cf35439a6aad32f05b7ee86f0b8ce28d7f81163c02fd"
)

type awgPair [2]struct {
	name, sum string
	size      int64
}

var awgFiles = awgPair{
	{"tailscale", awgCLISHA, 32262642},
	{"tailscaled", awgDaemonSHA, 47092967},
}

// Older ARM64 releases are recognized only. The sizes and hashes were checked
// against the upstream GitHub release assets and each release's SHA256SUMS.
var awgKnownPairs = map[string]awgPair{
	awgTag: awgFiles,
	"v1.106.4-r3": {
		{"tailscale", "93944b2b69e95fb444cbd7384791a458b1e1110dd3ffeed76989f180535c814c", 32262530},
		{"tailscaled", "8cbbab8684f76a2236906a9b9ed3040cf03555fac3b1ffb272506c237a7f85b5", 47088617},
	},
	"v1.106.4-r2": {
		{"tailscale", "ce05ca3398adfb655991addfd17263185f057b93a0a3fd435aa18639786bc0b1", 32262505},
		{"tailscaled", "1dd827f150763e7eb28045f3049c0a1690d709ca9dc8112d300c3af908c33dcf", 47085037},
	},
	"v1.106.4-r1": {
		{"tailscale", "2e12edc536ff64a899d1ebc94133a5c7b9d1793125c21394e45ca52ede261170", 32262665},
		{"tailscaled", "629a7cb74c26a6efdb09045156245db26b224f4561930c9c3300f53cb7a209ff", 47082643},
	},
	"v1.106.4": {
		{"tailscale", "b2dd263863d69b779eed1f349d66c2b081d5315d966e311e1fad73b8039eba4f", 32263121},
		{"tailscaled", "4d1ef98b606345cd3737881ddd3de0848e3647a34ca6b2893ae8afbafd115681", 47083943},
	},
}

// long_version in each release's BUILD-MANIFEST.json identifies the running
// daemon independently of the two on-disk binaries.
var awgRunningVersions = map[string]string{
	awgTag:        awgLong,
	"v1.106.4-r3": "1.106.4-r3-t2e4922239",
	"v1.106.4-r2": "1.106.4-239-t6a92d9121",
	"v1.106.4-r1": "1.106.4-234-t39c34a3cb",
	"v1.106.4":    "1.106.4-231-t0c9ba9514",
}

var awgTagRE = regexp.MustCompile(`^v(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})(?:-r([1-9][0-9]{0,5}))?$`)

func awgNewer(a, b string) bool {
	aa, bb := awgTagRE.FindStringSubmatch(a), awgTagRE.FindStringSubmatch(b)
	if aa == nil || bb == nil {
		return false
	}
	for i := 1; i <= 4; i++ {
		x, _ := strconv.Atoi(aa[i])
		y, _ := strconv.Atoi(bb[i])
		if x != y {
			return x > y
		}
	}
	return false
}

type awgRelease struct {
	latest             string
	available, blocked bool
}

// A new upstream tag is news, not a trust anchor. Neither a tag nor an asset
// URL or checksum returned by GitHub can select what the installer executes.
func parseAWGRelease(raw, current string) (awgRelease, error) {
	var r struct {
		Tag               string `json:"tag_name"`
		Draft, Prerelease *bool
		Assets            []struct {
			Name, Digest string
			Size         int64
			URL          string `json:"browser_download_url"`
		}
	}
	invalid := errors.New("Не удалось подтвердить выпуск Tailscale-AWG на GitHub.")
	if _, ok := awgKnownPairs[current]; !ok || json.Unmarshal([]byte(raw), &r) != nil ||
		r.Draft == nil || *r.Draft || r.Prerelease == nil || *r.Prerelease ||
		!awgTagRE.MatchString(r.Tag) || awgNewer(current, r.Tag) {
		return awgRelease{}, invalid
	}
	if r.Tag != awgTag {
		if !awgNewer(r.Tag, awgTag) {
			return awgRelease{}, invalid
		}
		return awgRelease{latest: r.Tag, blocked: true}, nil
	}
	for _, b := range awgFiles {
		name := b.name + "-linux-arm64"
		found := false
		for _, asset := range r.Assets {
			if asset.Name != name {
				continue
			}
			if found || asset.Size != b.size || asset.Digest != "sha256:"+b.sum || asset.URL != awgReleaseURL+name {
				return awgRelease{}, invalid
			}
			found = true
		}
		if !found {
			return awgRelease{}, invalid
		}
	}
	return awgRelease{latest: r.Tag, available: awgNewer(r.Tag, current)}, nil
}
