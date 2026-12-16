package main

import (
	"net/netip"
	"regexp"
	"strings"
)

// Extract only IPv4 destinations. No original command line is copied into 95.
var hookNetworks = regexp.MustCompile(`(?m)^    for net in ([^;\n]+); do$`)
var hookDest = regexp.MustCompile(`(?m)^    ip rule add pref ([78]) to ([^ ]+) lookup (main|52) 2>/dev/null \|\| true$`)

func refreshRules(script string) string {
	networks := hookNetworks.FindStringSubmatch(script)
	if networks == nil {
		return ""
	}
	main, ts := strings.Fields(networks[1]), []string{}
	for _, d := range hookDest.FindAllStringSubmatch(script, -1) {
		switch {
		case d[1] == "7" && d[3] == "main":
			main = append(main, d[2])
		case d[1] == "8" && d[3] == "52":
			ts = append(ts, d[2])
		default:
			return ""
		}
	}
	if len(main) == 0 || len(ts) == 0 {
		return ""
	}
	for _, list := range [][]string{main, ts} {
		seen := map[string]bool{}
		for _, s := range list {
			p, e := netip.ParsePrefix(s)
			if e != nil || !p.Addr().Is4() || p.Bits() == 0 || p.Masked().String() != s || seen[s] {
				return ""
			}
			seen[s] = true
		}
	}
	return strings.NewReplacer("@main@", strings.Join(main, " "), "@ts@", strings.Join(ts, " ")).Replace(quickRoutes)
}

// The reviewed init has a separate idempotent helper and uses a dedicated
// policy table. Keep both in sync, without removing rules before a refresh.
// Fail closed on ambiguous policy IDs, a failed lookup or an unrelated default.
const quickRoutes = `
sync_routes() {
    rules="$(ip -4 rule show)" || return 1
    [ -n "$rules" ] || return 1
    rules="$(printf '%s\n' "$rules" | awk '{$1=$1; sub("[/]32 lookup "," lookup "); print}')" || return 1
    nl='
'
    rules="$nl$rules$nl"
    case "$rules" in
        *"${nl}5200: from all lookup main$nl"*) ;;
        *) ip -4 rule add pref 5200 lookup main || return 1 ;;
    esac
    case "$rules" in
        *"${nl}5: from all fwmark 0x80000/0xff0000 lookup main$nl"*) ;;
        *) ip -4 rule add pref 5 fwmark 0x80000/0xff0000 lookup main || return 1 ;;
    esac
    for dst in @main@; do ensure_dst 7 "$dst" main || return 1; done
    for dst in @ts@; do ensure_dst 8 "$dst" 52 || return 1; done
    "$init" smb-route-sync || return 1
    table="$(curl -fsS --noproxy '*' --max-time 1 http://127.0.0.1:79/rci/show/ip/policy | jq -er '[.[] | select(.description=="Headscale")] | select(length==1) | .[0].table4')" || return 1
    case "$table" in ""|*[!0-9]*|0*|52|253|254|255) return 1;; esac
    routes="$(ip -4 route show table 52)" || return 1
    policy="$(ip -4 route show table "$table")" || return 1
    owner="$(printf '%s\n' "$policy" | awk '$1=="default" {if ($2=="dev" && $3=="opkgtun0") own++; else other++} END{print other?"foreign":(own?"yes":"no")}')" || return 1
    if printf '%s\n' "$routes" | grep -Eq '^default dev opkgtun0( |$)'; then
        if [ "$owner" = no ]; then
            ip -4 route add default dev opkgtun0 table "$table" || return 1
        fi
    elif [ "$owner" = yes ] && [ -n "$routes" ]; then
        ip -4 route del default dev opkgtun0 table "$table" || return 1
    fi
}
ensure_dst() {
    case "$rules" in
        *"${nl}$1: from all to ${2%/32} lookup $3$nl"*) ;;
        *) ip -4 rule add pref "$1" to "$2" lookup "$3" || return 1 ;;
    esac
}
sync_routes || status=1
`
