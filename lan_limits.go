package main

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"tailscalekeen/internal/lanlimits"
)

const (
	lanBadLimit = "Проверьте ограничения выбранных устройств"
	lanNoTime   = "Роутер не подтвердил поддержку расписаний xt_time. Проверьте компоненты прошивки"
)

// Leave the field out of old policies entirely. This preserves their revision
// and keeps an absent field distinguishable from an explicit reset in the UI.
func lanLimits(c M, raw any) error {
	input, ok := raw.(M)
	if !ok || len(input) > 16 {
		return E(lanBadLimit)
	}
	if len(input) == 0 {
		return nil
	}
	if gs(c, "mode") != "selected" || c["device_modes"] == nil || c["grants"] == nil || c["bridges"] == nil {
		return E(lanBadLimit)
	}
	result := M{}
	extra := 0
	for _, row := range netSorted(input) {
		if !slices.Contains(strList(c["devices"]), row) || lanDeviceMode(c, row) == "deny" {
			return E(lanBadLimit)
		}
		l, err := lanlimits.Parse(input[row])
		if err != nil {
			return E(err.Error())
		}
		if l.Empty() {
			continue
		}
		// Reserve space for automatic sources to grow to the policy maximum.
		// Never discover during a refresh that a new subnet won't fit.
		n := len(strList(gm(c, "grants")[row]))
		if lanDeviceMode(c, row) != "manual" || len(strList(gm(c, "public_sources")[row])) > 0 {
			n = 64
		}
		extra += n * (len(l.Matches()) - 1)
		if extra > 2048 {
			return E("Слишком много правил доступа. Сократите число портов или сетей")
		}
		saved := M{"protocol": l.Protocol, "ports": l.Ports}
		if s := l.Schedule; s != nil {
			saved["schedule"] = M{"days": s.Days, "start": s.Start, "end": s.End, "offset": s.Offset}
		}
		result[row] = saved
	}
	if len(result) > 0 {
		c["limits"] = result
	}
	return nil
}

func lanLimitLabel(c M, row string) string {
	raw, present := gm(c, "limits")[row]
	if !present {
		if !slices.Contains(strList(c["devices"]), row) || lanDeviceMode(c, row) == "deny" {
			return ""
		}
		return "Без ограничений"
	}
	l, e := lanlimits.Parse(raw)
	if e != nil {
		return lanBadLimit
	}
	label := strings.ToUpper(l.Protocol)
	switch l.Protocol {
	case "all":
		label = "Все протоколы"
	case "tcpudp":
		label = "TCP + UDP"
	}
	if l.Ports != "" {
		label += " " + l.Ports
	}
	if s := l.Schedule; s != nil {
		days := []string{"Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"}
		label += " ·"
		for _, day := range s.Days {
			label += " " + days[day-'1']
		}
		label += " " + s.Start + "–" + s.End + " UTC" + s.Offset
	}
	return label
}

// Apply the extra constraints in FORWARD, once the egress interface is
// known. PREROUTING must not discard traffic selected by another router
// policy for an overlapping network on e.g. ZeroTier.
func (t lanTable) lanMatches(c M, s lanSource) []string {
	if t.name != "filter" {
		return []string{""}
	}
	if _, set := c["limits"]; set && gm(c, "limits") == nil {
		return nil
	}
	raw, set := gm(c, "limits")[s.address+" "+s.mac]
	if !set {
		return []string{""}
	}
	limit, err := lanlimits.Parse(raw)
	if err != nil {
		return nil
	} // No permit. The guard's last rule drops.
	return limit.Matches()
}

func lanTimed(c M) bool {
	for _, v := range gm(c, "limits") {
		if m, _ := v.(M); m["schedule"] != nil {
			return true
		}
	}
	return false
}

var lanKernelRelease = regexp.MustCompile("^[0-9][0-9A-Za-z._+-]{0,95}$")

// Entware's userspace help is available even when NDM has not loaded the
// kernel match. Only use the module shipped with this running firmware.
func (n *networkRuntime) ensureLANTime() error {
	loaded := func() bool {
		b, e := os.ReadFile(filepath.Join(n.hookRoot, "proc/net/ip_tables_matches"))
		return e == nil && slices.Contains(strings.Fields(string(b)), "time")
	}
	if loaded() {
		return nil
	}
	b, e := os.ReadFile(filepath.Join(n.hookRoot, "proc/sys/kernel/osrelease"))
	release := strings.TrimSpace(string(b))
	if e == nil && lanKernelRelease.MatchString(release) {
		path := filepath.Join(n.hookRoot, "lib/modules", release, "xt_time.ko")
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			// Another service might have loaded it concurrently.
			_ = n.writeCmd("insmod", path)
			if loaded() {
				return nil
			}
		}
	}
	return E(lanNoTime)
}

// If a later firmware loses time support, keep enforcing the policy
// without emitting any scheduled permits. Never persist this fallback.
func lanWithoutTimedPermits(c M) M {
	safe := maps.Clone(c)
	limits := maps.Clone(gm(c, "limits"))
	for row, v := range limits {
		if m, _ := v.(M); m["schedule"] != nil {
			limits[row] = nil
		}
	}
	safe["limits"] = limits
	return safe
}

// Recovery also covers a firmware with the kernel module but no userspace
// extension. A new edit always goes through the full restore --test instead.
func (n *networkRuntime) lanRecoveryPolicy(c M) (M, error) {
	if !lanTimed(c) {
		return c, nil
	}
	if n.ensureLANTime() == nil {
		out, e := n.output(true, "iptables", "-m", "time", "-h")
		if e == nil && strings.Contains(out, "--weekdays") && strings.Contains(out, "--timestart") && strings.Contains(out, "--timestop") {
			return c, nil
		}
	}
	return lanWithoutTimedPermits(c), E(lanNoTime)
}

// iptables -S may reorder extensions and uppercase MACs. Compare the number
// of permits and their time predicates per client to detect a stale restore.
func lanPermitsMatch(c M, tun, live string) bool {
	count := func(lines []string) map[string]int {
		result := map[string]int{}
		for _, line := range lines {
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] != "-A" || fields[1] != "TSKL_FWD_ACCESS" || netArg(fields, "-j") != "ACCEPT" {
				continue
			}
			key := strings.TrimSuffix(netArg(fields, "-s"), "/32") + " " + strings.ToLower(netArg(fields, "--mac-source"))
			if strings.Contains(line, "-m time ") {
				key += " time"
			}
			result[key]++
		}
		return result
	}
	return maps.Equal(count(lanTables[1].body(c, tun)), count(strings.Split(live, "\n")))
}
