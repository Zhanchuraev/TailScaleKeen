package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var purgePaths = []string{
	clientInit, "/opt/etc/init.d/S07tailscale-policy", panelInit,
	"/opt/etc/ndm/netfilter.d/95-tailscale-policy.sh", "/opt/etc/ndm/netfilter.d/99-tailscale.sh",
	"/opt/bin/tailscale", "/opt/bin/tailscaled", "/opt/sbin/tailscale", "/opt/sbin/tailscaled",
	"/opt/var/tailscaled.state", "/opt/var/tailscaled.state.tmp", "/opt/var/lib/tailscale", "/opt/var/tailscale", "/opt/etc/tailscale", "/opt/var/run/tailscale", "/var/run/tailscale",
	"/opt/var/run/tailscale-panel.pid", "/opt/var/run/tailscaled.pid", "/opt/var/log/tailscale-panel.log", "/opt/var/log/tailscale-panel.log.1",
	"/opt/share/.tailscale-panel-previous", "/opt/share/.tailscale-panel-new", "/opt/tmp/tailscale-panel-client-stage",
	"/opt/bin/tailscale-panel", "/opt/bin/tailscalekeen", appPath, liveState,
}

const smbHelper = "/opt/etc/init.d/S07zerotier-smb"

func preserveSMB(apply bool) ([]string, error) {
	legacy := "/opt/etc/init.d/S07tailscale-policy"
	data, e := os.ReadFile(legacy)
	if errors.Is(e, os.ErrNotExist) {
		return []string{}, nil
	}
	if e != nil {
		return nil, e
	}
	text := string(data)
	i := strings.Index(text, "HOME_SMB_IP=")
	if i < 0 {
		return []string{}, nil
	}
	j := strings.Index(text, "HEADSCALE_POLICY_TABLE=")
	if j <= i || regexp.MustCompile(`\b(?:TS_IF|TS_TABLE)\b`).MatchString(text[i:j]) {
		return nil, E("Cannot separate the existing SMB routing policy")
	}
	data = []byte("#!/bin/sh\nPATH=/opt/bin:/opt/sbin:/usr/bin:/usr/sbin:/bin:/sbin\n" + text[i:j] + "\ncase \"$1\" in\nstart) home_smb_run sync;;\nstop) home_smb_run clear;;\nrestart) home_smb_run clear && home_smb_run sync;;\n*) exit 0;;\nesac\n")
	if fileExists(smbHelper) {
		old, e := os.ReadFile(smbHelper)
		if e != nil || string(old) != string(data) {
			return nil, E("Another S07zerotier-smb service already exists")
		}
	}
	if apply {
		if e := putFile(smbHelper, data, 0755); e != nil {
			return nil, e
		}
	}
	return []string{smbHelper}, nil
}
func purgePlan(s *Service) (M, error) {
	if !tunRE.MatchString(s.tun) {
		return nil, E("Invalid Tailscale tunnel")
	}
	var paths []string
	for _, p := range purgePaths {
		if fileExists(p) {
			paths = append(paths, p)
		}
	}
	for _, pattern := range []string{"/opt/var/log/tailscaled.log*", "/opt/var/log/tailscale.log*"} {
		a, _ := filepath.Glob(pattern)
		paths = append(paths, a...)
	}
	for _, n := range []string{"tailscale", "tailscaled"} {
		for _, suffix := range []string{".panel-new", ".new", ".restore"} {
			p := "/opt/bin/." + n + suffix
			if fileExists(p) {
				paths = append(paths, p)
			}
		}
	}
	hooks := []string{"/opt/etc/ndm/netfilter.d/94-tailscalekeen-lan.sh", "/opt/etc/ndm/netfilter.d/96-tailscale-panel.sh", "/opt/etc/ndm/netfilter.d/zz-tailscale-panel-egress.sh"}
	helpers, e := preserveSMB(false)
	if e != nil {
		return nil, e
	}
	native, e := routerOp(s, "native-purge-plan", nil)
	if e != nil {
		return nil, e
	}
	r := native.(M)
	for _, h := range hooks {
		if fileExists(h) {
			paths = append(paths, h)
		}
	}
	legacyPaths, e := routerOp(s, "legacy-purge-paths", nil)
	if e != nil {
		return nil, e
	}
	for _, h := range strList(legacyPaths) {
		if !contains(paths, h) {
			paths = append(paths, h)
		}
	}
	sort.Strings(paths)
	r["command"] = "tailscalekeen uninstall --purge"
	r["scope"] = "Панель, клиент, ключ устройства, настройки, журналы и интеграция Tailscale на этом роутере"
	r["paths"] = paths
	r["preserved_helpers"] = helpers
	r["shared_packages_preserved"] = []string{"Entware", "Python", "curl", "XKeen", "ZeroTier"}
	r["server_record"] = "Сохранённая запись устройства на сервере Tailscale/Headscale удаляется в его административной консоли."
	r["external_archives"] = "Пользовательские архивы других программ и копии вне каталогов панели не изменяются."
	return r, nil
}

// Only the KGTS migration and the panel's integration journal establish
// ownership of routing rules. The TUN, a ts- prefix or a table number do not.
// Let tailscaled remove its own rules on stop. Never sweep shared tables or
// interpret arbitrary administrator scripts as an inventory of managed rules.
func purgeTrackedRouting(r *keenRouter) error {
	for _, op := range []string{"purge-legacy", "purge-integration"} {
		if _, err := r.op(op, nil); err != nil {
			return err
		}
	}
	return nil
}

func purgeInstalled(s *Service) error {
	plan, e := purgePlan(s)
	if e != nil {
		return e
	}
	if _, e = routerOp(s, "native-purge-check", nil); e != nil {
		return e
	}
	if _, e = preserveSMB(true); e != nil {
		return e
	}
	if fileExists(panelInit) {
		if e = localService(panelInit, "stop", 250*time.Second); e != nil {
			return e
		}
	}
	for _, op := range []string{"egress-clean", "lan-clean"} {
		if _, e = networkOp(s, op, nil); e != nil {
			return e
		}
	}
	if e = purgeTrackedRouting(routerAt(s, "/")); e != nil {
		return e
	}
	if fileExists(clientInit) {
		if e = localService(clientInit, "stop", 90*time.Second); e != nil {
			return e
		}
	}
	if p, e := run([]string{"pidof", "tailscaled"}, 5*time.Second, false, ""); e != nil || strings.TrimSpace(p.Stdout) != "" {
		return E("Tailscale is still running")
	}
	if _, e = routerOp(s, "purge-native", M{"exclusive_policies": plan["exclusive_policies"]}); e != nil {
		return e
	}
	for _, pkg := range []string{"tailscale", "tailscale_s"} {
		r, e := run([]string{"opkg", "status", pkg}, 10*time.Second, false, "")
		if e != nil {
			return e
		}
		if regexp.MustCompile(`(?m)^Status:.* installed$`).MatchString(r.Stdout) {
			if _, e = run([]string{"opkg", "remove", pkg}, 120*time.Second, true, ""); e != nil {
				return e
			}
		}
	}
	paths := plan["paths"].([]string)
	sort.SliceStable(paths, func(i, j int) bool {
		return paths[i] != liveState && paths[i] != appPath && (paths[j] == liveState || paths[j] == appPath)
	})
	for _, p := range paths {
		if strings.HasSuffix(p, "94-tailscalekeen-lan.sh") || strings.HasSuffix(p, "96-tailscale-panel.sh") || strings.HasSuffix(p, "zz-tailscale-panel-egress.sh") {
			if fileExists(p) {
				return fmt.Errorf("unexpected retained hook %s; inspect before removal", p)
			}
			continue
		}
		if e = os.RemoveAll(p); e != nil {
			return e
		}
	}
	fmt.Println("TailScaleKeen and the managed client were removed.")
	return nil
}
