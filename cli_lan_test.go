package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLANCLIRequestValidation(t *testing.T) {
	s := NewService(t.TempDir())
	for _, raw := range []string{
		"", "null", "[]", "{}",
		`{"params":null}`, `{"params":[]}`, `{"params":{}}{}`,
		`{"params":{},"revision":"x","extra":true}`,
		`{"params":{},"revision":42}`, `{"params":{},"revision":""}`,
		`{"params":{},"revision":"x"}` + strings.Repeat(" ", 64<<10),
	} {
		if _, err := s.lanCLI(strings.NewReader(raw), false); err == nil {
			t.Fatal("accepted an invalid LAN request")
		}
	}
	if _, err := s.lanCLI(strings.NewReader(`{"params":{}}`), true); err == nil {
		t.Fatal("apply must require a revision")
	}
	if _, err := os.Stat(filepath.Join(s.state, ".operation.lock")); !os.IsNotExist(err) {
		t.Fatal("invalid stdin reached the operation lock")
	}
}

func TestLANCLIPlanApplyAndConflict(t *testing.T) {
	s := NewService(t.TempDir())
	fakeReadClient(t, s)
	// Off -> off exercises the real journal without installing any network rules.
	req := M{"params": lanOff()}
	run := func(apply bool) (any, error) {
		return s.lanCLI(bytes.NewReader(jsonBytes(req)), apply)
	}
	if err := withOpLock(s.state, func() error {
		_, err := run(false)
		if conflict, ok := asError(err); !ok || conflict.Status != 409 {
			t.Fatal("CLI did not respect the panel lock")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	result, err := run(false)
	if err != nil {
		t.Fatal(err)
	}
	plan, ok := result.(M)
	if !ok || gs(plan, "revision") == "" {
		t.Fatal("no revision in LAN preview")
	}
	config := filepath.Join(s.state, "lan-access.json")
	if _, err := os.Stat(config); !os.IsNotExist(err) {
		t.Fatal("preview persisted a rule")
	}
	req["revision"] = "stale"
	if _, err := run(true); err == nil {
		t.Fatal("applied a stale plan")
	} else if conflict, ok := asError(err); !ok || conflict.Status != 409 {
		t.Fatal(err)
	}
	if _, err := os.Stat(config); !os.IsNotExist(err) {
		t.Fatal("stale plan persisted a rule")
	}
	req["revision"] = plan["revision"]
	if _, err := run(true); err != nil {
		t.Fatal(err)
	}
	if !netEqual(readJSON(config), lanOff()) {
		t.Fatal("native transaction did not save the new policy")
	}
	if _, err := os.Stat(filepath.Join(s.state, "lan-access-pending.json")); !os.IsNotExist(err) {
		t.Fatal("LAN journal left pending")
	}
	audit, err := os.ReadFile(s.audit)
	if err != nil || !bytes.Contains(audit, []byte("action_done")) || !bytes.Contains(audit, []byte(`"source":"cli"`)) || bytes.Contains(audit, []byte("params")) {
		t.Fatal("missing or overly detailed audit entry")
	}
}
