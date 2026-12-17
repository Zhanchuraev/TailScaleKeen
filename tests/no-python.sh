#!/bin/sh
# Exercise the ARM64 production entry points on an isolated router filesystem.
set -eu
cd "$(dirname "$0")/.."
test "$(uname -m)" = aarch64
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
go run -mod=vendor ./scripts/buildrelease
CGO_ENABLED=0 go build -trimpath -o "$tmp/tailscaled" ./tests/testdata/mockclient
cp install.sh VERSION dist/tailscalekeen-linux-arm64 dist/tailscalekeen-linux-arm64.sha256 "$tmp/"
# Local installs from the release need no Python files and no interpreter.
mkdir "$tmp/archive"
tar -xzf dist/tailscalekeen.tar.gz -C "$tmp/archive" install.sh VERSION
cp dist/tailscalekeen-linux-arm64 "$tmp/archive/"
docker run --rm -i --init --network none -v "$tmp:/fixture:ro" busybox:1.37.0 sh -eu <<'ROUTER'
export PATH=/opt/bin:/opt/sbin:/usr/bin:/usr/sbin:/bin:/sbin
if command -v python >/dev/null || command -v python3 >/dev/null; then
    echo "Unexpected Python interpreter in test container" >&2
    exit 1
fi
mkdir -p /opt/bin /opt/var/run /opt/etc/init.d /opt/etc/ndm/netfilter.d
printf '#!/bin/sh\nexit 1\n' > /opt/bin/opkg
chmod 755 /opt/bin/opkg
cp /fixture/tailscaled /opt/bin/tailscaled
cp /fixture/tailscaled /opt/bin/tailscale
cat > /opt/bin/ndmc <<'NDMC'
#!/bin/sh
case "$2" in
  'show running-config'|'more startup-config') printf 'interface OpkgTun0\n    description Tailscale\n    security-level public\n    ip mtu 1280\n    ip tcp adjust-mss pmtu\n    up\n!\n';;
  'show interface OpkgTun0') printf 'connected: yes\n';;
  *) exit 1;;
esac
NDMC
chmod 755 /opt/bin/ndmc
cat > /opt/etc/init.d/S06tailscaled <<'INIT'
#!/bin/sh
case "$1" in
 start) exec /opt/bin/tailscaled --tun=opkgtun0;;
 *) exit 1;;
esac
INIT
chmod 755 /opt/etc/init.d/S06tailscaled
/opt/etc/init.d/S06tailscaled start &
daemon=$!
state=/opt/etc/tailscale-panel
app=/opt/share/tailscale-panel
show_log() { rc=$?; if [ "$rc" != 0 ]; then cat /opt/var/log/tailscale-panel.log 2>/dev/null || true; fi; }
trap show_log EXIT
asset=tailscalekeen-linux-arm64
mkdir /tmp/bad
cp /fixture/VERSION "/fixture/$asset.sha256" /tmp/bad/
printf '#!/bin/sh\ntouch /tmp/unverified\n' >"/tmp/bad/$asset"
if sh /fixture/install.sh --source /tmp/bad --panel-only; then exit 1; fi
if sh /fixture/archive/install.sh --source /tmp/bad --panel-only; then exit 1; fi
(cd /tmp/bad && sha256sum "$asset" | sed "s/$asset/other/" >"$asset.sha256")
if sh /fixture/install.sh --source /tmp/bad --panel-only; then exit 1; fi
test ! -e /tmp/unverified
printf '0.0.0\n' >/tmp/bad/VERSION
cp "/fixture/$asset" "/fixture/$asset.sha256" /tmp/bad/
if sh /fixture/install.sh --source /tmp/bad --panel-only; then exit 1; fi
test ! -e "$state" && test ! -e "$app"
sh /fixture/archive/install.sh --port 8162 --source /fixture/archive --panel-only
test "$(tailscalekeen --version)" = "$(cat /fixture/VERSION)"
tailscalekeen status
wget -qO /tmp/session http://127.0.0.1:8162/api/session
grep -q '"configured":false' /tmp/session
wget -qO /tmp/page http://127.0.0.1:8162/
grep -qi tailscalekeen /tmp/page
wget -qO /tmp/languages http://127.0.0.1:8162/static/i18n.js
test -s /tmp/languages
for module in routing.js routing.css publication.js; do
    wget -qO /tmp/module "http://127.0.0.1:8162/static/$module"
    test -s /tmp/module
done
account_action() {
    wget -S -O /tmp/anonymous http://127.0.0.1:8162/api/session 2>/tmp/headers
    cookie=$(sed -n 's/.*Set-Cookie: \(ts_panel=[^; ]*\);.*/\1/p' /tmp/headers)
    csrf=$(sed -n 's/.*"csrf":"\([^"]*\)".*/\1/p' /tmp/anonymous)
    test -n "$cookie" && test -n "$csrf"
    wget -qO /tmp/signin --header "Cookie: $cookie" --header "X-CSRF-Token: $csrf" \
        --header 'Content-Type: application/json' --post-data '{"username":"owner","password":"smoke-fixture","password_confirm":"smoke-fixture"}' \
        "http://127.0.0.1:8162/api/$1"
    grep -q '"authenticated":true' /tmp/signin
}
account_action setup
printf 'test state\n' >/opt/var/tailscaled.state
printf '{"fixture":"preserve"}\n' > "$state/notes-smoke.json"
sh /fixture/install.sh --source /fixture --panel-only
test "$(cat /opt/var/tailscaled.state)" = 'test state'
grep -q preserve "$state/notes-smoke.json"
wget -qO /dev/null http://127.0.0.1:8162/api/session
kill -0 "$daemon"
test -z "$(find "$app" -name '*.py' -print)"
account_action login
tailscalekeen uninstall --dry-run > /tmp/purge-plan
grep -q OpkgTun0 /tmp/purge-plan
# Inject a foreign hook at the last activation stage and verify recovery.
hook=/opt/etc/ndm/netfilter.d/96-tailscale-panel.sh
cp "$hook" /tmp/expected-hook
printf '#!/bin/sh\n# owned by a different fixture service\n' > "$hook"
if sh /fixture/install.sh --source /fixture --panel-only; then
    echo 'unexpectedly activated with a foreign hook' >&2
    exit 1
fi
grep -q 'different fixture service' "$hook"
grep -q rolled_back "$state/panel-update/transaction.json"
tailscalekeen status
account_action login
test "$(cat /opt/var/tailscaled.state)" = 'test state'
kill -0 "$daemon"
cp /tmp/expected-hook "$hook"
tailscalekeen reset-password
init=/opt/etc/init.d/S98tailscale-panel
test "$(wc -l < "$init")" -eq 2
test "$("$init")" = "$(tailscalekeen status)"
if "$init" reset-password; then exit 1; fi
tailscalekeen stop
if "$init" status >/tmp/stopped 2>/dev/null; then exit 1; fi
grep -qx stopped /tmp/stopped
tailscalekeen start
"$init" restart
test "$("$init" status)" = "running $(cat /opt/var/run/tailscale-panel.pid)"
wget -qO /dev/null http://127.0.0.1:8162/api/session
kill -0 "$daemon"
ROUTER
sh tests/fresh-install.sh "$tmp"
