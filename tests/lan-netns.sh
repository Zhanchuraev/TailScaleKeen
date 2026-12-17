#!/bin/sh
# Linux opt-in packet test. Run with sh tests/lan-netns.sh.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
go test -c -o "$work/lan.test" .
if [ "$(id -u)" != 0 ]; then set -- sudo; else set --; fi
"$@" env TSK_PACKET_TEST="$work/lan.test" unshare --mount --net --propagation private sh -eu <<'ROUTER'
# Keep named namespaces, the xtables lock, and all links private to this run.
mount -t tmpfs tmpfs /run
mkdir /run/netns
ip link set lo up
sysctl -qw net.ipv4.ip_forward=1

lan() {
    bridge=$1 name=$2 gateway=$3 address=$4 mac=$5
    ip netns add "$name"
    ip link add "$bridge" type bridge
    ip addr add "$gateway/26" dev "$bridge"
    ip link set "$bridge" up
    ip link add "port-$name" type veth peer name eth0 netns "$name"
    ip link set "port-$name" master "$bridge"
    ip link set "port-$name" up
    ip -n "$name" link set eth0 address "$mac"
    ip -n "$name" addr add "$address/26" dev eth0
    ip -n "$name" link set eth0 up
    ip -n "$name" route add default via "$gateway"
}
lan br0 home 192.0.2.1 192.0.2.2 02:00:00:00:00:01
lan br1 guest 192.0.2.65 192.0.2.66 02:00:00:00:00:02

ip netns add remote
ip link add opkgtun0 type veth peer name eth0 netns remote
ip addr add 203.0.113.1/30 dev opkgtun0
ip link set opkgtun0 up
ip -n remote addr add 203.0.113.2/30 dev eth0
ip -n remote link set eth0 up
ip -n remote link set lo up
ip -n remote addr add 198.51.100.37/32 dev lo
ip -n remote addr add 198.51.100.38/32 dev lo
ip -n remote route add default via 203.0.113.1
for table in main 52; do
    ip route add 198.51.100.37/32 via 203.0.113.2 dev opkgtun0 onlink table "$table"
done

probe() { ip netns exec "$1" ping -n -c 1 -W 2 "${2:-198.51.100.37}"; }
probe home
probe guest
mkdir /run/tailscalekeen-test
touch /run/tailscalekeen-test/.packet-namespace
# Representative neighbours only. This is not an installation of these projects.
# Make sure LAN updates preserve external chains, hooks and policy selectors.
iptables -t mangle -N xkeen
iptables -t mangle -N hrneo
iptables -t mangle -N neofit
iptables -t mangle -A PREROUTING -p tcp --dport 41723 -j xkeen
iptables -t mangle -A PREROUTING -p udp --dport 41724 -j hrneo
iptables -t mangle -A PREROUTING -p tcp --dport 41725 -j neofit
iptables -t mangle -A xkeen -j RETURN
iptables -t mangle -A hrneo -j MARK --set-xmark 0x400/0xff00
iptables -t mangle -A neofit -j RETURN
ip rule add pref 102 fwmark 0x400/0xff00 lookup 4200
ip rule add pref 69 fwmark 0x80000/0xff0000 lookup main
foreign_state() {
    iptables -t mangle -S | grep -E 'xkeen|hrneo|neofit'
    ip rule show | grep -E 'fwmark (0x400/0xff00|0x80000/0xff0000)'
}
foreign_state > /run/tailscalekeen-test/neighbours.expected
TSK_PACKET_NAMESPACE=1 "$TSK_PACKET_TEST" -test.run '^TestSitePacketNamespace$'
if iptables-save | grep -q 'tailscalekeen-sites-v1'; then exit 1; fi
TSK_PACKET_NAMESPACE=1 "$TSK_PACKET_TEST" -test.run '^TestNativeLANPacketNamespace$'

# Simulate Tailscale adding an external exit node to the same route table.
ip route add default via 203.0.113.2 dev opkgtun0 onlink table 52
ip route add throw 192.0.2.0/26 table 52
ip route add throw 192.0.2.64/26 table 52
ip rule add pref 5270 lookup 52
probe home 198.51.100.38
probe guest 198.51.100.38
probe home
if probe guest; then
    echo 'Unexpected access from excluded br1' >&2
    exit 1
fi
# A filter counter proves the negative result came from the intended rule.
iptables -t filter -L TSKL_FWD -nvx | awk '$3 == "DROP" && $1 > 0 { matched=1 } END { exit !matched }'

# The allowed LAN device cannot reach the managed destination through the
# exit node or the old main-table route when the subnet announcement goes away.
ip route del 198.51.100.37/32 table 52
if probe home; then
    echo 'Managed subnet fell back to the exit node or main table' >&2
    exit 1
fi
probe home 198.51.100.38
ip route add 198.51.100.38/32 via 203.0.113.2 dev opkgtun0 onlink table 52
TSK_PACKET_NAMESPACE=1 "$TSK_PACKET_TEST" -test.run '^TestLANPeerPacketNamespace$'
probe home 198.51.100.38
if probe guest 198.51.100.38; then
    echo 'Automatic subnet leaked to the unselected segment' >&2
    exit 1
fi
# Switching to all removes the previous single-source policy. The guest's
# pre-existing exit-node path must not be claimed by this one-client rule.
device_mode() {
    TSK_PACKET_NAMESPACE=1 TSK_PACKET_MODE="$1" "$TSK_PACKET_TEST" -test.run '^TestLANPeerPacketNamespace$'
}
device_mode all
probe home 198.51.100.38
probe guest 198.51.100.38
# Two listening ports, one permitted. Test through the real forwarding path.
ip netns exec remote env TSK_PORT_ROLE=listen "$TSK_PACKET_TEST" -test.run '^TestLANPortNamespace$' &
listener=$!
ready=/run/tailscalekeen-test/ports.ready
for i in $(seq 1 50); do
    if [ -e "$ready" ]; then break; fi
    sleep 0.1
done
test -e "$ready"
ports() { ip netns exec home env TSK_PORT_ROLE="$1" "$TSK_PACKET_TEST" -test.run '^TestLANPortNamespace$'; }
ports both
device_mode limited
ports limited
if probe home 198.51.100.38; then
    echo 'TCP-only rule allowed ICMP' >&2
    exit 1
fi
probe guest 198.51.100.38
rm "$ready"
wait "$listener"
# A preferred ZeroTier route must still reach an overlapping destination.
ip link add zt0 type veth peer name ztremote netns remote
ip addr add 203.0.113.5/30 dev zt0
ip link set zt0 up
ip -n remote addr add 203.0.113.6/30 dev ztremote
ip -n remote link set ztremote up
ip route add 198.51.100.38/32 via 203.0.113.6 dev zt0 table 1515
ip rule add pref 6 to 198.51.100.38/32 lookup 1515
ip -n remote route add 192.0.2.2/32 via 203.0.113.5 dev ztremote
ip route get 198.51.100.38 from 192.0.2.2 iif br0 | grep -q 'dev zt0'
probe home 198.51.100.38
ip rule del pref 6 to 198.51.100.38/32 lookup 1515
ip -n remote route del 192.0.2.2/32 via 203.0.113.5 dev ztremote
# Older installations can have early routing and allow rules outside the panel.
ip rule add pref 8 from 192.0.2.2 to 198.51.100.38 iif br0 lookup 52
iptables -I FORWARD 1 -i br0 -o opkgtun0 -j ACCEPT
device_mode deny
if probe home 198.51.100.38; then
    echo 'Blocked device reached tunnel through legacy rules' >&2
    exit 1
fi
iptables -t filter -L TSKL_FWD -nvx | awk '$3 == "DROP" && $1 > 0 { matched=1 } END { exit !matched }'
probe guest 198.51.100.38
device_mode all
probe home 198.51.100.38
foreign_state > /run/tailscalekeen-test/neighbours.actual
cmp /run/tailscalekeen-test/neighbours.expected /run/tailscalekeen-test/neighbours.actual
ROUTER
