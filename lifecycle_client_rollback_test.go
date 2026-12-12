package main

import (
	"errors"
	"strings"
	"testing"
)

func TestClientRollbackSequence(t *testing.T) {
	fail := errors.New("test failure")
	for _, tc := range []struct {
		name        string
		fresh       bool
		wasStopped  bool
		probes      string // + running, - stopped, ? cannot verify
		failStep    string
		expectError bool
		sequence    string
	}{
		{name: "healthy", probes: "+-", sequence: "probe stop probe restore start"},
		{name: "never started", probes: "-", sequence: "probe restore start"},
		{name: "stop reports error but exited", probes: "+-", failStep: "stop", sequence: "probe stop probe restore start"},
		{name: "stop reports success but running", probes: "++", expectError: true, sequence: "probe stop probe"},
		{name: "stop failed", probes: "++", failStep: "stop", expectError: true, sequence: "probe stop probe"},
		{name: "unknown daemon", probes: "?", expectError: true, sequence: "probe"},
		{name: "cannot verify stop", probes: "+?", expectError: true, sequence: "probe stop probe"},
		{name: "partial restore", probes: "+-", failStep: "restore", expectError: true, sequence: "probe stop probe restore"},
		{name: "start failed", probes: "-", failStep: "start", expectError: true, sequence: "probe restore start"},
		{name: "previously stopped", wasStopped: true, probes: "+-", sequence: "probe stop probe restore"},
		{name: "fresh inactive", fresh: true, probes: "-", sequence: "probe restore"},
		{name: "fresh unexpected daemon", fresh: true, probes: "+", expectError: true, sequence: "probe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var steps []string
			run := func(step string) error {
				steps = append(steps, step)
				if tc.failStep == step {
					return fail
				}
				return nil
			}
			probes := tc.probes
			probe := func(root string) (string, error) {
				if root != "/" || len(probes) == 0 {
					t.Fatal("unexpected process check")
				}
				steps = append(steps, "probe")
				result := probes[0]
				probes = probes[1:]
				switch result {
				case '+':
					return "opkgtun0", nil
				case '-':
					return "", nil
				default:
					return "", fail
				}
			}
			control := run
			if tc.fresh {
				control = nil
			}
			err := rollbackClientPair(probe, control, func() error { return run("restore") }, !tc.fresh && !tc.wasStopped)
			if (err != nil) != tc.expectError || (err != nil && tc.failStep != "" && !errors.Is(err, fail)) {
				t.Fatalf("unexpected rollback result: %v", err)
			}
			if actual := strings.Join(steps, " "); actual != tc.sequence {
				t.Fatalf("got %q, want %q", actual, tc.sequence)
			}
		})
	}
}
