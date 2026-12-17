package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const lanHook = "/opt/etc/ndm/netfilter.d/94-tailscalekeen-lan.sh"
const lanHookScript = "#!/bin/sh\n/opt/bin/tailscalekeen lan-access-sync >/dev/null 2>&1\n"
const exitHook = "/opt/etc/ndm/netfilter.d/zz-tailscale-panel-egress.sh"
const exitHookScript = "#!/bin/sh\n/opt/bin/tailscale-panel egress-sync >/dev/null 2>&1\n"

// networkRuntime owns only the rules named by the LAN and exit policies.
// Hooks, installer and web jobs serialize mutations using the panel operation lock.
type networkRuntime struct {
	*Service
	exec     func([]string, time.Duration, bool, string) (*RunResult, error)
	hookRoot string
}

func networkOp(s *Service, op string, p M) (any, error) {
	n := networkRuntime{Service: s, exec: run, hookRoot: "/"}
	if !netTun.MatchString(s.tun) {
		return nil, E("Неизвестный TUN для выбора выхода")
	}
	switch op {
	case "lan-segments":
		return n.segments()
	case "lan-devices":
		return n.hosts(p["bridges"])
	case "lan-plan":
		return n.lanPreview(p)
	case "lan-apply":
		return n.changeLAN(p)
	case "lan-current":
		return s.lanCurrent(), nil
	case "lan-sync", "lan-recover":
		return M{"ok": true}, n.reconcileLAN(op == "lan-recover")
	case "lan-clean":
		return M{"ok": true}, n.removeLAN()
	case "egress":
		return M{"current": n.exitCurrent(), "choices": n.exitChoices(), "runtime": readJSON(n.path("egress-runtime.json"))}, nil
	case "egress-current":
		return n.exitCurrent(), nil
	case "egress-plan":
		return n.exitPlan(p)
	case "egress-apply":
		return n.changeExit(p)
	case "egress-sync":
		return n.syncExit(false)
	case "egress-clean":
		if fileExists(n.path(listOwnerFile)) {
			marker := readJSON(n.path(listOwnerFile))
			if gs(marker, "realm") == "" {
				return nil, E(listFirewall, 409)
			}
			plan, err := s.prepareListPolicies(M{"route_after": M{"realm": marker["realm"]}})
			if err != nil {
				return nil, err
			}
			if err = plan.apply(); err != nil {
				return nil, err
			}
		}
		return M{"ok": true}, n.removeExit(true)
	}
	return nil, E("Неизвестная сетевая операция")
}

var netTun = regexp.MustCompile("^opkgtun(?:[0-9]|1[0-5])$")

func (n *networkRuntime) path(name string) string { return filepath.Join(n.state, name) }
func (n *networkRuntime) cmd(check bool, args ...string) (*RunResult, error) {
	if args[0] == "iptables" || args[0] == "ip6tables" {
		args = append([]string{args[0], "-w"}, args[1:]...)
	}
	return n.exec(args, 15*time.Second, check, "")
}
func (n *networkRuntime) output(check bool, args ...string) (string, error) {
	r, e := n.cmd(check, args...)
	if e != nil {
		return "", e
	}
	return r.Stdout, nil
}
func (n *networkRuntime) writeCmd(args ...string) error { _, e := n.cmd(true, args...); return e }
func netSorted[V any](m map[string]V) []string {
	v := make([]string, 0, len(m))
	for k := range m {
		v = append(v, k)
	}
	sort.Strings(v)
	return v
}
func netUnique(v []string) []string {
	v = append([]string{}, v...)
	sort.Strings(v)
	return slices.Compact(v)
}
func netStrings(x any) ([]string, bool) {
	switch v := x.(type) {
	case []string:
		return v, true
	case []any:
		a := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			a = append(a, s)
		}
		return a, true
	}
	return nil, false
}
func netEqual(a, b any) bool { return bytes.Equal(jsonBytes(a), jsonBytes(b)) }

// A goto is a reference to the target chain as well. Only our exact
// jump is removable. A goto from another package must block the mutation.
func netChainTarget(row []string) string {
	for _, flag := range []string{"-j", "--jump", "-g", "--goto"} {
		if target := netArg(row, flag); target != "" {
			return target
		}
	}
	return ""
}
func netArg(row []string, key string) string {
	i := slices.Index(row, key)
	if i >= 0 && i+1 < len(row) {
		return row[i+1]
	}
	return ""
}

// iproute2 omits /32 and /128 on host routes. Python releases also accepted dotted IPv4 masks.
func netPrefix(raw string) (netip.Prefix, error) {
	if a, e := netip.ParseAddr(raw); e == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	if p, e := netip.ParsePrefix(raw); e == nil {
		return p, nil
	}
	addr, mask, ok := strings.Cut(raw, "/")
	a, e := netip.ParseAddr(addr)
	m := net.ParseIP(mask).To4()
	if !ok || e != nil || !a.Is4() || m == nil {
		return netip.Prefix{}, fmt.Errorf("invalid prefix %q", raw)
	}
	ones, bits := net.IPMask(m).Size()
	if bits != 32 && m[0] == 0 {
		for i := range m {
			m[i] = ^m[i]
		}
		ones, bits = net.IPMask(m).Size()
	}
	if bits != 32 {
		return netip.Prefix{}, fmt.Errorf("invalid netmask")
	}
	return netip.PrefixFrom(a, ones), nil
}
func netPrefixSort(list []string) []string {
	v := netUnique(list)
	sort.Slice(v, func(i, j int) bool {
		a, _ := netPrefix(v[i])
		b, _ := netPrefix(v[j])
		if a.Addr() != b.Addr() {
			return a.Addr().Less(b.Addr())
		}
		return a.Bits() < b.Bits()
	})
	return v
}
func netUnlink(path string) error {
	if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
		return e
	}
	return nil
}
func (n *networkRuntime) hook(name, content string, install bool) error {
	name = filepath.Join(n.hookRoot, name)
	info, err := os.Lstat(name)
	if err == nil {
		if !info.Mode().IsRegular() {
			return E("Путь сетевого обработчика уже занят")
		}
		old, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if string(old) != content {
			if install {
				return E("Путь сетевого обработчика уже занят")
			}
			return nil
		}
		if install {
			return nil
		}
		return netUnlink(name)
	}
	if !os.IsNotExist(err) {
		return err
	}
	if !install {
		return nil
	}
	dir := filepath.Dir(name)
	if err = os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tailscalekeen-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.WriteString(content); err != nil {
		return err
	}
	if err = f.Chmod(0755); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	// Link without clobbering a different owner that acquired the name.
	return os.Link(f.Name(), name)
}
func netState(path string) (M, error) {
	b, e := os.ReadFile(path)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var v M
	if json.Unmarshal(b, &v) != nil || v == nil {
		return nil, E("Повреждён журнал изменения сетевых правил")
	}
	return v, nil
}
func netFinish(primary, rollback error) error { return errors.Join(primary, rollback) }
func netNumber(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case float64:
		if n == float64(int(n)) {
			return int(n)
		}
	case json.Number:
		i, _ := strconv.Atoi(string(n))
		return i
	}
	return 0
}

// Split iptables -S output into argv, including quoted comments. No shell execution.
func netWords(s string) []string {
	var out []string
	var b strings.Builder
	quote := rune(0)
	escape, started := false, false
	for _, r := range s {
		switch {
		case escape:
			b.WriteRune(r)
			escape = false
			started = true
		case r == '\\' && quote != '\'':
			escape = true
			started = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
			started = true
		case r == ' ' || r == '\t':
			if started {
				out = append(out, b.String())
				b.Reset()
				started = false
			}
		default:
			b.WriteRune(r)
			started = true
		}
	}
	if escape || quote != 0 {
		return nil
	}
	if started {
		out = append(out, b.String())
	}
	return out
}
