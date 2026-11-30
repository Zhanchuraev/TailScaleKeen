#!/bin/sh
# Run from no-python.sh, reusing its checked, locally built ARM64 panel and client.
set -eu
tmp=$1
mkdir -p "$tmp/client" "$tmp/client-build"
version=$("$tmp/tailscaled" --version)
name=tailscale_${version}_arm64.tgz
printf '%s\n' "$version" > "$tmp/client/VERSION"
cp "$tmp/tailscaled" "$tmp/client-build/tailscale"
cp "$tmp/tailscaled" "$tmp/client-build/tailscaled"
tar -C "$tmp/client-build" -czf "$tmp/client/$name" tailscale tailscaled
(cd "$tmp/client" && sha256sum "$name" >"$name.sha256")
CGO_ENABLED=0 go build -trimpath -o "$tmp/releasefixture" ./tests/testdata/releasefixture
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=fixture \
    -addext 'subjectAltName=DNS:pkgs.tailscale.com' -keyout "$tmp/ca.key" -out "$tmp/ca.crt" >/dev/null 2>&1

docker run --rm -i --init --network none --add-host pkgs.tailscale.com:127.0.0.1 \
    -e NO_PROXY='*' -e SSL_CERT_FILE=/fixture/ca.crt -e MOCK_NEEDS_LOGIN=1 \
    -v "$tmp:/fixture:ro" busybox:1.37.0 sh -eu <<'ROUTER'
export PATH=/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin
state=/opt/etc/tailscale-panel
hook=/opt/etc/ndm/netfilter.d/96-tailscale-panel.sh
clinit=/opt/etc/init.d/S06tailscaled
test ! -e /opt/bin/tailscaled && test ! -e "$clinit" && test ! -e "$state"
if command -v python >/dev/null || command -v python3 >/dev/null; then exit 1; fi
mkdir -p /opt/bin /opt/etc/init.d /opt/etc/ndm/netfilter.d /opt/var/run /tmp/ndm
# A public WAN and a preexisting, unrelated OpkgTun0 must survive purge.
cat >/tmp/ndm/original <<'BASELINE'
hostname fixture
interface ISP
    security-level public
    ip global 700
    up
!
interface OpkgTun0
    description OtherVPN
    up
!
BASELINE
cp /tmp/ndm/original /tmp/ndm/saved
printf 'keep\n' >/opt/etc/ndm/netfilter.d/20-other.sh
cat >/opt/bin/ndmc <<'NDM'
#!/bin/sh
set -eu
d=/tmp/ndm
i=OpkgTun1
running() {
    cat "$d/original"
    if [ -f "$d/tunnel" ]; then
        printf 'interface %s\n' "$i"
        sed 's/^/    /' "$d/tunnel"
        printf '!\n'
    fi
}
case "$2" in
    'show running-config') running; exit 0;;
    'more startup-config') cat "$d/saved"; exit 0;;
    'show interface OpkgTun1')
        [ -f "$d/tunnel" ] && { printf 'id: %s\ntype: OpkgTun\nconnected: yes\n' "$i"; exit 0; }
        echo 'Command::Base error[7405602]: argument parse error.'; exit 123;;
esac
printf '%s\n' "$2" >>"$d/changes"
case "$2" in
    'interface OpkgTun1') test ! -e "$d/tunnel"; printf 'down\n' >"$d/tunnel";;
    'interface OpkgTun1 up') sed -i '/^down$/d' "$d/tunnel"; echo up >>"$d/tunnel";;
    'interface OpkgTun1 '*) test -e "$d/tunnel"; printf '%s\n' "${2#interface OpkgTun1 }" | tr -d '"' >>"$d/tunnel";;
    'system configuration save')
        if [ -e "$d/reject-save-once" ]; then
            rm "$d/reject-save-once"; echo 'Command::Base error[22]: fixture rejected save'; exit 0
        fi
        running >"$d/saved";;
    'no interface OpkgTun1') rm "$d/tunnel";;
    *) echo "unknown NDM mutation: $2" >&2; exit 1;;
esac
NDM
cat >/opt/etc/init.d/rc.func <<'RCFUNC'
# Entware's generic launcher is supplied by Entware, not by the panel.
case "$1" in
    start) /opt/bin/"$PROCS" $ARGS >/dev/null 2>&1 & echo $! >/opt/var/run/tailscaled.pid;;
    stop)
        if [ -s /opt/var/run/tailscaled.pid ]; then
            read -r p </opt/var/run/tailscaled.pid
            kill "$p" || exit 1
            for i in 1 2 3 4 5; do
                kill -0 "$p" 2>/dev/null || break
                sleep 1
            done
            ! kill -0 "$p" 2>/dev/null || exit 1
            rm /opt/var/run/tailscaled.pid
        fi;;
    *) exit 1;;
esac
RCFUNC
cat >/opt/bin/opkg <<'OPKG'
#!/bin/sh
case "$1" in status) exit 0;; *) echo "Unexpected package change: $*" >&2; exit 1;; esac
OPKG
cat >/opt/bin/ip <<'IP'
#!/bin/sh
case "$*" in
    '-4 route show table main default') echo 'default via 192.0.2.1 dev eth0 metric 100';;
    *' rule show'|*' route show '*|*' route flush table 52') :;;
    *) echo "Unexpected ip call: $*" >&2; exit 1;;
esac
IP
cat >/opt/bin/iptables <<'IPTABLES'
#!/bin/sh
case "$*" in *' -S') exit 0;; *) exit 1;; esac
IPTABLES
cp /opt/bin/iptables /opt/bin/ip6tables
chmod 755 /opt/bin/ip /opt/bin/iptables /opt/bin/ip6tables /opt/bin/ndmc /opt/bin/opkg
/fixture/releasefixture /fixture /fixture/ca.crt /fixture/ca.key >/tmp/feed.log 2>&1 &
feed=$!
trap 'rc=$?; if [ "$rc" != 0 ]; then cat /tmp/ndm/changes /tmp/feed.log /tmp/attempt /opt/var/log/tailscale-panel.log 2>/dev/null || true; fi' EXIT
for i in 1 2 3 4 5 6 7 8 9 10; do
    grep -q ':01BB ' /proc/net/tcp && break
    sleep 1
done
kill -0 "$feed"
touch /tmp/ndm/reject-save-once
if sh /fixture/install.sh --source /fixture --port 8163 >/tmp/attempt 2>&1; then echo 'expected NDM failure' >&2; exit 1; fi
grep -q 'system configuration save' /tmp/attempt
test -x /opt/bin/tailscale && test -x /opt/bin/tailscaled && test -x "$clinit"
grep -q -- '--tun=opkgtun1' "$clinit"
grep -q pending "$state/integration.json"
test ! -e /opt/share/tailscale-panel
sh /fixture/install.sh --source /fixture --port 8163
test "$(tailscalekeen --version)" = "$(cat /fixture/VERSION)"
test "$(tailscale version)" = "$(cat /fixture/client/VERSION)"
test "$(tailscaled --version)" = "$(cat /fixture/client/VERSION)"
archive_hash=$(awk 'NR==1 {print $1}' /fixture/client/*.sha256)
grep -Fq "$archive_hash" "$state/client-update/receipt.json"
test "$(grep -Fxc 'interface OpkgTun1' /tmp/ndm/changes)" = 1
test "$(grep -Fxc 'system configuration save' /tmp/ndm/changes)" = 2
grep -q 'ip global 1$' /tmp/ndm/saved
grep -q 'description Tailscale$' /tmp/ndm/saved
grep -q 'description OtherVPN$' /tmp/ndm/saved
test -x "$hook"
daemon=$(cat /opt/var/run/tailscaled.pid)
test "$(readlink -f "/proc/$daemon/exe")" = /opt/bin/tailscaled
tr '\000' '\n' <"/proc/$daemon/cmdline" | grep -Fxq -- '--tun=opkgtun1'
wget -qO /tmp/session http://127.0.0.1:8163/api/session
grep -q '"configured":false' /tmp/session
tailscalekeen status
# Rerun full bootstrap against installed, healthy client (not --panel-only).
cp /tmp/ndm/changes /tmp/expected-changes
cp "$state/client-update/receipt.json" /tmp/client-receipt
printf '{"_machinekey":"test-only"}\n' >/opt/var/tailscaled.state
sh /fixture/install.sh --source /fixture --port 8163
cmp /tmp/ndm/changes /tmp/expected-changes
cmp "$state/client-update/receipt.json" /tmp/client-receipt
grep -q 'test-only' /opt/var/tailscaled.state
test "$(cat /opt/var/run/tailscaled.pid)" = "$daemon"
kill -0 "$daemon"
wget -qO /dev/null http://127.0.0.1:8163/api/session
tailscalekeen uninstall --dry-run > /tmp/purge-plan
grep -q 'OpkgTun1' /tmp/purge-plan
tailscalekeen uninstall --purge
for f in "$state" "$clinit" "$hook" /opt/bin/tailscale /opt/bin/tailscaled /opt/bin/tailscalekeen \
         /opt/share/tailscale-panel /opt/etc/init.d/S98tailscale-panel /opt/var/tailscaled.state /tmp/ndm/tunnel; do
    test ! -e "$f"
done
! kill -0 "$daemon" 2>/dev/null
cmp /tmp/ndm/original /tmp/ndm/saved
grep -Fxq keep /opt/etc/ndm/netfilter.d/20-other.sh
test -x /opt/bin/opkg
if wget -qT 2 -O /dev/null http://127.0.0.1:8163/api/session; then exit 1; fi
ROUTER
