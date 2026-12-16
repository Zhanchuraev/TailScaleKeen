package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Fingerprints cover the entire reviewed init script, including the dispatcher.
// Allow different IPv4 literals, never different shell syntax or additional commands.
const (
	blockingInitShape = "1f93812121f135bb7c6c44a44127bec674743e430d1e8c55240fc0ddb4247c35"
	refreshInitShape  = "94ff52ec1907fe38007a4120d66091440e1c994274e6da3e702c7d46996a29c3"
	blockingHook      = "#!/bin/sh\n" + legacyInit + " restart >/dev/null 2>&1\nexit 0\n"
	refreshHook       = "#!/bin/sh\nexec " + legacyInit + " netfilter-refresh >/dev/null 2>&1\n"
)

var hookIPv4 = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
var hookRestart = regexp.MustCompile(`(?m)^[ \t]*(?:exec[ \t]+)?/opt/etc/init[.]d/S07tailscale-policy[ \t]+restart(?:[ \t;]|$)`)
var hookWait = regexp.MustCompile(`(?m)^wait_for_exit_default\(\) \{\n[ \t]+i=0\n[ \t]+while \[ "\$i" -lt ([1-9][0-9]{0,2}) \]; do\n(?:[ \t]+[^\n]*\n){0,8}[ \t]+sleep 1\n[ \t]+i=\$\(\(i \+ 1\)\)\n[ \t]+done\n`)

func initShape(script string) string {
	if strings.ContainsRune(script, 0) {
		return ""
	}
	valid := true
	normalized := hookIPv4.ReplaceAllStringFunc(script, func(addr string) string {
		if _, err := netip.ParseAddr(addr); err != nil {
			valid = false
		}
		return "\x00"
	})
	if !valid {
		return ""
	}
	return nativeDigest(normalized)
}

// Rebuild the existing filter and NAT checks from the reviewed start
// function. The separate refresh step keeps the policy in sync.
// A stand-alone callback survives a panel upgrade and never sources the init file.
const quickFilter = `#!/bin/sh
# TailscaleKeen netfilter refresh v1
PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
init=/opt/etc/init.d/S07tailscale-policy
[ -f "$init" ] && [ ! -L "$init" ] || exit 1
hash="$(sha256sum "$init")" || exit 1
[ "${hash%% *}" = "@digest@" ] || exit 1
if command -v flock >/dev/null 2>&1; then
    exec 9<"$0" || exit 1
    flock -n 9 || exit 1
fi
ensure_rule() {
    table=$1 chain=$2
    shift 2
    iptables -t "$table" -C "$chain" "$@" 2>/dev/null && return 0
    [ "$?" = 1 ] || return 1
    iptables -t "$table" -I "$chain" 1 "$@"
}
status=0
`

var hookCheck = regexp.MustCompile(`^iptables (-t nat )?-C (FORWARD|POSTROUTING|INPUT) ([-a-zA-Z0-9_.,/ ]+)$`)

func filterCallback(script string) string {
	_, body, ok := strings.Cut(script, "\n    configure_headscale_policy\n")
	if !ok {
		return ""
	}
	body, _, ok = strings.Cut(body, "\n}\n\nstop() {")
	if !ok {
		return ""
	}
	var out strings.Builder
	out.WriteString(strings.Replace(quickFilter, "@digest@", nativeDigest(script), 1))
	inLoop, count := false, 0
	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !inLoop && line == "for lan_if in br0 br1 br2; do" {
			inLoop = true
			continue
		}
		if inLoop && line == "done" {
			inLoop = false
			continue
		}
		line = strings.ReplaceAll(line, `"$TS_IF"`, "opkgtun0")
		devices := []string{""}
		if inLoop {
			devices = []string{"br0", "br1", "br2"}
		}
		for _, dev := range devices {
			rule := line
			if inLoop {
				rule = strings.ReplaceAll(rule, `"$lan_if"`, dev)
			}
			check, insert, ok := strings.Cut(rule, " 2>/dev/null || ")
			m := hookCheck.FindStringSubmatch(check)
			if !ok || m == nil || insert != "iptables "+m[1]+"-I "+m[2]+" 1 "+m[3] {
				return ""
			}
			table := "filter"
			if m[1] != "" {
				table = "nat"
			}
			fmt.Fprintf(&out, "ensure_rule %s %s %s || status=1\n", table, m[2], m[3])
			count++
		}
	}
	if inLoop || count == 0 {
		return ""
	}
	routes := refreshRules(script)
	if routes == "" {
		return ""
	}
	return out.String() + routes + "exit \"$status\"\n"
}
