package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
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
func cleanLegacyRouting(tun string) error {
	// Delete only rules that select this TUN or the Tailscale table. Keep other VPNs' rules.
	legacy, _ := os.ReadFile("/opt/etc/init.d/S07tailscale-policy")
	script := string(legacy)
	table := "52"
	if m := regexp.MustCompile(`(?m)^TS_TABLE="?(\d+)"?`).FindStringSubmatch(script); len(m) > 1 {
		n, e := strconv.Atoi(m[1])
		if e != nil || n < 1 || n >= 253 {
			return E("Unsupported dedicated Tailscale routing table")
		}
		table = m[1]
	}
	call := func(a ...string) string {
		r, _ := run(a, 10*time.Second, false, "")
		if r == nil {
			return ""
		}
		return r.Stdout
	}
	for _, t := range []string{"iptables", "ip6tables"} {
		for _, tab := range []string{"filter", "nat", "mangle"} {
			var chains []string
			for _, l := range strings.Split(call(t, "-w", "-t", tab, "-S"), "\n") {
				a := strings.Fields(l)
				if len(a) < 2 {
					continue
				}
				if a[0] == "-N" && strings.HasPrefix(a[1], "ts-") {
					chains = append(chains, a[1])
					continue
				}
				if a[0] != "-A" {
					continue
				}
				belongs := contains(a, tun)
				for _, word := range a {
					if strings.HasPrefix(word, "ts-") {
						belongs = true
					}
				}
				if belongs {
					call(append([]string{t, "-w", "-t", tab, "-D"}, a[1:]...)...)
				}
			}
			for _, c := range chains {
				call(t, "-w", "-t", tab, "-F", c)
			}
			for _, c := range chains {
				call(t, "-w", "-t", tab, "-X", c)
			}
		}
	}
	for _, match := range regexp.MustCompile(`(?m)^\s*(iptables(?:\s+-t\s+(?:nat|filter|mangle))?\s+-C\s+[^;&|\n]+?)\s+2>/dev/null`).FindAllStringSubmatch(script, -1) {
		a := strings.Fields(match[1])
		if contains(a, "100.64.0.0/10") && !strings.Contains(match[1], "$") {
			for i, v := range a {
				if v == "-C" {
					a[i] = "-D"
					break
				}
			}
			call(a...)
		}
	}
	for _, line := range []string{"pref 5200 lookup main", "pref 5 fwmark 0x80000/0xff0000 lookup main"} {
		if strings.Contains(script, "ip rule add "+line) {
			call(append([]string{"ip", "-4", "rule", "del"}, strings.Fields(line)...)...)
		}
	}
	var networks []string
	for _, m := range regexp.MustCompile(`ip rule add pref 7 to ([\d./]+) lookup main`).FindAllStringSubmatch(script, -1) {
		networks = append(networks, m[1])
	}
	for _, m := range regexp.MustCompile(`for net in ([^;\n]+); do`).FindAllStringSubmatch(script, -1) {
		networks = append(networks, strings.Fields(m[1])...)
	}
	for _, net := range networks {
		if p, e := netip.ParsePrefix(net); e == nil && p.Addr().Is4() {
			call("ip", "-4", "rule", "del", "pref", "7", "to", p.Masked().String(), "lookup", "main")
		}
	}
	for _, fam := range []string{"-4", "-6"} {
		for _, l := range strings.Split(call("ip", fam, "rule", "show"), "\n") {
			a := strings.Fields(l)
			if len(a) < 3 {
				continue
			}
			for i, v := range a {
				if v == "lookup" && i+1 < len(a) && a[i+1] == table {
					p := strings.TrimSuffix(a[0], ":")
					if _, e := strconv.Atoi(p); e == nil {
						call("ip", fam, "rule", "del", "pref", p, "lookup", table)
					}
					break
				}
			}
		}
		call("ip", fam, "route", "flush", "table", table)
		for _, l := range strings.Split(call("ip", fam, "route", "show", "table", "all"), "\n") {
			a := strings.Fields(l)
			if len(a) < 3 {
				continue
			}
			found := false
			t := "main"
			for i := 0; i < len(a)-1; i++ {
				if a[i] == "dev" && a[i+1] == tun {
					found = true
				}
				if a[i] == "table" {
					t = a[i+1]
				}
			}
			if !found || !regexp.MustCompile(`^(\d+|main|default|local)$`).MatchString(t) {
				continue
			}
			dst := a[0]
			if dst != "default" {
				if _, e := netip.ParsePrefix(dst); e != nil {
					if _, e = netip.ParseAddr(dst); e != nil {
						continue
					}
				}
			}
			call("ip", fam, "route", "del", dst, "dev", tun, "table", t)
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
	if _, e = routerOp(s, "purge-legacy", nil); e != nil {
		return e
	}
	if _, e = routerOp(s, "purge-integration", nil); e != nil {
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
	if e = cleanLegacyRouting(s.tun); e != nil {
		return e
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
