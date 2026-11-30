package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

func freshInitScript(tun string) string {
	return "#!/bin/sh\nENABLED=yes\nPROCS=tailscaled\nARGS=\"--state=/opt/var/tailscaled.state --statedir=/opt/var/lib/tailscale --tun=" + tun + "\"\nPREARGS=\"nohup\"\nDESC=$PROCS\nPATH=/opt/bin:/opt/sbin:/usr/bin:/usr/sbin:/bin:/sbin\n. /opt/etc/init.d/rc.func\n"
}
func freshJournal(state string) string {
	return filepath.Join(state, "client-update", "fresh-install.json")
}

var fileHashRE = regexp.MustCompile("^[a-f0-9]{64}$")

func beginFreshClient(state, tun, stage string) error {
	files := M{}
	for _, name := range []string{"tailscale", "tailscaled"} {
		digest, err := digestFile(filepath.Join(stage, name))
		if err != nil {
			return err
		}
		files[name] = digest
	}
	return writeJSON(freshJournal(state), M{"schema": 1, "tun": tun, "files": files})
}

// Once both verified files have been copied, writing S06 is the commit point.
// Only paths bound to that unfinished transaction may be repaired on a retry.
func recoverFreshClient(root, state string, panelOnly bool, running, unused func(string) (string, error)) error {
	journal := freshJournal(state)
	fi, err := os.Lstat(journal)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return E("Invalid interrupted client installation record")
	}
	if panelOnly {
		return E("A client installation was interrupted; run install without --panel-only to recover")
	}
	rec := readJSON(journal)
	tun := gs(rec, "tun")
	files := gm(rec, "files")
	if rec["schema"] != float64(1) || !tunRE.MatchString(tun) || len(files) != 2 {
		return E("Invalid interrupted client installation record")
	}
	at := func(path string) string { return filepath.Join(root, strings.TrimPrefix(path, "/")) }
	var owned []string
	for _, name := range []string{"tailscale", "tailscaled"} {
		expected := gs(files, name)
		if !fileHashRE.MatchString(expected) {
			return E("Invalid interrupted client file digest")
		}
		target := at("/opt/bin/" + name)
		fi, err = os.Lstat(target)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return E("Interrupted client file was replaced: " + target)
		}
		actual, e := digestFile(target)
		if e != nil {
			return e
		}
		if actual != expected {
			return E("Interrupted client file was modified: " + target)
		}
		owned = append(owned, target)
	}
	init := at(clientInit)
	fi, err = os.Lstat(init)
	if err == nil {
		if !fi.Mode().IsRegular() || len(owned) != 2 {
			return E("Existing S06 service needs inspection before resuming")
		}
		data, e := os.ReadFile(init)
		if e != nil {
			return e
		}
		if string(data) != freshInitScript(tun) {
			return E("Existing S06 service differs from the interrupted installation")
		}
		return os.Remove(journal)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	active, e := running(root)
	if e != nil {
		return e
	}
	if active != "" {
		return E("Client started without the expected S06; inspect before resuming")
	}
	if len(owned) == 2 {
		available, e := unused(root)
		if e != nil {
			return e
		}
		if available == tun {
			if e = putFile(init, []byte(freshInitScript(tun)), 0755); e != nil {
				return e
			}
			return os.Remove(journal)
		}
	}
	for _, file := range owned {
		if err = os.Remove(file); err != nil {
			return err
		}
	}
	return os.Remove(journal)
}
