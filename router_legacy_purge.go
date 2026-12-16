package main

import (
	"errors"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Only migrated hooks can be identified by this journal. Generic netfilter hook
// filenames are not reserved for TailscaleKeen.
func (r *keenRouter) legacyPurgePaths() ([]string, error) {
	rec, err := r.legacyRecord()
	if err != nil {
		return nil, err
	}
	if rec.State == "pending" {
		return nil, E("Не завершена миграция KGTS. Сначала повторите установку", 409)
	}
	paths := []string{}
	if rec.State != "done" {
		return paths, nil
	}
	for _, f := range rec.Files {
		if f.Path != legacyInit && (path.Dir(f.Path) != "/opt/etc/ndm/netfilter.d" || !strings.HasSuffix(f.Path, ".sh") || path.Clean(f.Path) != f.Path) {
			return nil, E("Повреждён список файлов KGTS", 409)
		}
		fi, e := os.Lstat(r.path(f.Path))
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return nil, e
		}
		if !fi.Mode().IsRegular() {
			return nil, E("Изменён тип файла KGTS", 409)
		}
		b, e := os.ReadFile(r.path(f.Path))
		if e != nil {
			return nil, e
		}
		expected := f.After == nativeDigest(legacyNativeHook)
		if f.Path == legacyInit {
			expected = recognizedLegacyInit(f.After)
		}
		if !expected || nativeDigest(string(b)) != f.After {
			return nil, E("Администратор изменил файл KGTS. Автоматическое удаление остановлено", 409)
		}
		if f.Path != legacyInit {
			paths = append(paths, f.Path)
		}
	}
	return paths, nil
}
func (r *keenRouter) purgeLegacy() error {
	paths, err := r.legacyPurgePaths()
	if err != nil {
		return err
	}
	rec, err := r.legacyRecord()
	if err != nil || rec.State != "done" {
		return err
	}
	cfg := readJSON(r.path(legacySettings))
	tableNum, ok := nativeInteger(cfg["specific_table"], 1, 2147483647)
	if !ok || slices.Contains([]int{52, 253, 254, 255}, tableNum) {
		return E("Неверная таблица KGTS", 409)
	}
	table := strconv.Itoa(tableNum)
	excludes := append([]string{gs(cfg, "lan_subnet")}, rec.Excluded...)
	specs := [][]string{{"5", "fwmark", "0x80000/0xff0000", "lookup", "main"}, {"5200", "lookup", "main"}}
	for _, v := range excludes {
		p, ok := nativePrefix(v)
		if !ok || !p.Addr().Is4() || p.Bits() == 0 {
			return E("Неверный префикс KGTS", 409)
		}
		specs = append(specs, []string{"7", "to", p.String(), "lookup", "main"})
	}
	for _, v := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"} {
		specs = append(specs, []string{"8", "to", v, "lookup", table})
	}
	if info, e := os.Lstat(r.path(legacyInit)); e == nil && info.Mode().IsRegular() {
		if err = r.legacyControl("stop"); err != nil {
			return err
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return E("Изменился файл запуска KGTS", 409)
	}
	// Re-read rules and remove exact selectors only after stopping our daemon.
	live, err := r.command(true, "ip", "-4", "rule", "show")
	if err != nil {
		return err
	}
	for _, l := range strings.Split(live.Stdout, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		pr := strings.TrimSuffix(f[0], ":")
		fields := f[1:]
		if len(fields) >= 2 && slices.Equal(fields[:2], []string{"from", "all"}) {
			fields = fields[2:]
		}
		spec := append([]string{pr}, fields...)
		if slices.ContainsFunc(specs, func(a []string) bool { return slices.Equal(a, spec) }) {
			if _, err = r.command(true, append([]string{"ip", "-4", "rule", "del", "pref"}, spec...)...); err != nil {
				return err
			}
		}
	}
	for _, ch := range []integrationChain{{"filter", "INPUT", "KGTS_INPUT"}, {"filter", "FORWARD", "KGTS_FORWARD"}, {"nat", "POSTROUTING", "KGTS_NAT"}} {
		cmd := func(check bool, args ...string) (*RunResult, error) {
			return r.command(check, append([]string{"iptables", "-w", "-t", ch.table}, args...)...)
		}
		check, e := cmd(false, "-S", ch.name)
		if e != nil {
			return e
		}
		if check.Code != 0 {
			continue
		}
		for {
			check, e = cmd(false, "-C", ch.base, "-j", ch.name)
			if e != nil {
				return e
			}
			if check.Code != 0 {
				break
			}
			if _, e = cmd(true, "-D", ch.base, "-j", ch.name); e != nil {
				return e
			}
		}
		if _, e = cmd(true, "-F", ch.name); e != nil {
			return e
		}
		if _, e = cmd(true, "-X", ch.name); e != nil {
			return e
		}
	}
	for _, p := range paths {
		if err = os.Remove(r.path(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
