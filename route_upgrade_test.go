package main

import (
	"path/filepath"
	"testing"
)

func TestUpgradeChecksOnlyActiveLegacyFeatures(t *testing.T) {
	for _, tc := range []struct {
		path    string
		data    M
		blocked bool
	}{
		{"routes-123.json", M{"enabled": true, "entries": []string{"example.org"}}, false},
		{"routes-123.json", M{"enabled": false, "xkeen": false, "services": []string{}}, false},
		{"routes-123.json", M{"pending": M{"enabled": true}}, true},
		{"routes-123.json", M{"xkeen_auto": true}, true},
		{"routes-123.json", M{"services": []string{"video"}}, true},
		{"xkeen-sites.json", M{"enabled": true}, true},
		{"egress.json", M{"target": "xkeen-rules"}, true},
		{"egress-runtime.json", M{"target": "xkeen"}, true},
		{"egress.json", M{"target": "policy:work"}, false},
		{"lan-access.json", M{"xkeen_sources": M{"device": "node"}}, true},
		{"lan-access.json", M{"public_sources": M{"device": []string{"home", "office"}}}, false},
	} {
		dir := t.TempDir()
		writeTestJSON(t, filepath.Join(dir, tc.path), tc.data)
		if err := checkManualUpgrade(dir); (err != nil) != tc.blocked {
			t.Errorf("%s %v: %v", tc.path, tc.data, err)
		}
	}
}
