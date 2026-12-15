package main

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

// inspectNetfilter is read-only. Unknown means the detected setup cannot be
// checked reliably, never a request to recreate the router's firewall.
func inspectNetfilter(snap M, tun string) (missing []string, checked bool) {
	if !tunRE.MatchString(tun) {
		return nil, false
	}
	if override := os.Getenv("TS_DEBUG_FIREWALL_MODE"); override != "" && override != "iptables" {
		return nil, false
	}
	iface, err := net.InterfaceByName(tun)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return nil, false
	}
	// Only inspect already loaded legacy tables. Querying an unused table
	// through iptables can itself load a kernel module.
	names := func(path string) []string {
		data, _ := os.ReadFile(path)
		return strings.Fields(string(data))
	}
	tables4 := names("/proc/net/ip_tables_names")
	if !slices.Contains(tables4, "filter") || !slices.Contains(tables4, "nat") {
		return nil, false
	}
	tables6 := names("/proc/net/ip6_tables_names")
	v6 := slices.Contains(tables6, "filter") && slices.Contains(names("/proc/net/if_inet6"), tun)
	_, nftErr := exec.LookPath("nft")
	return checkNetfilter(snap, nftErr == nil, v6, slices.Contains(tables6, "nat"),
		func(tool, table string) (string, bool) {
			r, err := run([]string{tool, "-w", "-t", table, "-S"}, 2*time.Second, false, "")
			if err != nil || r.Code != 0 {
				return "", false
			}
			return r.Stdout, true
		}, func() { time.Sleep(500 * time.Millisecond) })
}

func checkNetfilter(snap M, nftAvailable, v6, nat6 bool, read func(tool, table string) (string, bool), retry func()) ([]string, bool) {
	if gs(snap, "backend_state") != "Running" || !gb(snap, "online") {
		return nil, false
	}
	prefs := gm(snap, "prefs")
	mode, _ := prefs["NetfilterMode"].(float64)
	if mode != 1 && mode != 2 { // off, missing or unknown
		return nil, false
	}
	kind := gs(prefs, "NetfilterKind")
	if kind != "iptables" && (kind != "" || nftAvailable) {
		return nil, false
	}
	// Link-local IPv6 alone does not mean the tailnet uses IPv6.
	v6 = v6 && slices.ContainsFunc(strList(gm(snap, "self")["TailscaleIPs"]), func(s string) bool {
		ip, err := netip.ParseAddr(s)
		return err == nil && ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast()
	})
	// A nodivert client owns its ts-* chains, but the routing firmware or
	// administrator owns the choice and placement of jumps into those chains.
	probe := func() ([]string, bool) {
		var missing []string
		table := func(tool, family, name string, chains ...string) bool {
			rules, ok := read(tool, name)
			if !ok {
				return false
			}
			gaps, ok := netfilterGaps(rules, family, mode == 2, chains...)
			missing = append(missing, gaps...)
			return ok
		}
		if !table("iptables", "IPv4", "filter", "INPUT", "FORWARD") ||
			!table("iptables", "IPv4", "nat", "POSTROUTING") {
			return nil, false
		}
		// IPv6 filtering and NAT are independently optional on Keenetic.
		if v6 && table("ip6tables", "IPv6", "filter", "INPUT", "FORWARD") && nat6 {
			table("ip6tables", "IPv6", "nat", "POSTROUTING")
		}
		return missing, true
	}
	missing, checked := probe()
	if len(missing) == 0 {
		return nil, checked
	}
	// NDMS can briefly rebuild tables during a link or policy change.
	retry()
	again, ok := probe()
	if !ok || (len(again) > 0 && !slices.Equal(missing, again)) {
		return nil, false
	}
	return again, true
}

// Parse only complete -S listings with built-in policies. Never include a
// router's raw rules, comments, addresses or command errors in the report.
func netfilterGaps(rules, family string, hooks bool, chains ...string) ([]string, bool) {
	policies, created, jumps := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for line := range strings.SplitSeq(rules, "\n") {
		if !strings.HasPrefix(line, "-P ") && !strings.Contains(line, "ts-") {
			continue
		}
		words := netWords(line)
		switch {
		case len(words) == 3 && words[0] == "-P":
			policies[words[1]] = true
		case len(words) == 2 && words[0] == "-N":
			created[words[1]] = true
		case len(words) >= 4 && words[0] == "-A":
			args := words[2:]
			if len(args) == 6 && args[0] == "-m" && args[1] == "comment" && args[2] == "--comment" {
				args = args[4:]
			}
			if len(args) == 2 && args[0] == "-j" && args[1] == "ts-"+strings.ToLower(words[1]) {
				jumps[words[1]] = true
			}
		}
	}
	var missing []string
	for _, chain := range chains {
		if !policies[chain] {
			return nil, false
		}
		target := "ts-" + strings.ToLower(chain)
		if !created[target] {
			missing = append(missing, family+" "+target)
		} else if hooks && !jumps[chain] {
			missing = append(missing, family+" "+chain+" → "+target)
		}
	}
	return missing, true
}
