package main

import (
	"strings"
	"testing"
)

func TestInstallOptions(t *testing.T) {
	for _, tc := range []struct {
		args    string
		version string
		port    int
		only    bool
	}{
		{"", "", 8092, false},
		{"--panel-only", Version, 8092, true},
		{"--port 08162 --panel-only", Version, 8162, true},
		{"--panel-only --port 65535", "", 65535, true},
		{"--port 1024", "", 1024, false},
		{"--panel-only", Version + ".1", 0, false},
		{"--port 1023", "", 0, false},
		{"--port 65536", "", 0, false},
		{"--port 0x2000", "", 0, false},
		{"--port --panel-only", "", 0, false},
		{"--port", "", 0, false},
		{"--panel-only unexpected", "", 0, false},
		{"--legacy-worker=panel.panel_update", "", 0, false},
	} {
		port, only, err := installOptions(strings.Fields(tc.args), tc.version)
		if (err != nil) != (tc.port == 0) || port != tc.port || only != tc.only {
			t.Errorf("args %q, version %q: port=%d, panel-only=%t, err=%v", tc.args, tc.version, port, only, err)
		}
	}
}
