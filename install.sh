#!/bin/sh
# Bootstrap the native Linux/ARM64 panel on an existing Entware installation.
set -eu
umask 077
PATH=/opt/bin:/opt/sbin:/usr/bin:/usr/sbin:/bin:/sbin
export PATH
repo=https://github.com/Zhanchuraev/TailScaleKeen/releases
source_dir=""
port=8092
only=""
worker=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --source) [ "$#" -ge 2 ] || exit 2; source_dir="$2"; shift 2;;
        --port) [ "$#" -ge 2 ] || exit 2; port="$2"; shift 2;;
        --panel-only) only=--panel-only; shift;;
        --legacy-worker=panel.panel_update) worker=1; shift;;
        *) echo "Unknown option: $1" >&2; exit 2;;
    esac
done
case "$port" in ''|*[!0-9]*) echo 'Invalid port' >&2; exit 2;; esac
[ "$(id -u)" = 0 ] && [ -x /opt/bin/opkg ] && [ "$(uname -m)" = aarch64 ] || { echo 'Requires root and existing ARM64 Entware' >&2; exit 1; }
fetch() {
    if ! command -v curl >/dev/null 2>&1; then opkg update && opkg install curl ca-bundle || return 1; fi
    curl -fLsS --retry 2 --connect-timeout 15 --max-time "$1" "$2" -o "$3"
}
mkdir -p /opt/tmp
tmp="$(mktemp -d /opt/tmp/tailscalekeen-native.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' HUP INT TERM
asset=tailscalekeen-linux-arm64
base="$repo/latest/download"
if [ -n "$worker" ]; then
    [ "$(pwd -P)" = "$(readlink -f /opt/etc/tailscale-panel/panel-update/candidate)" ] || exit 1
    source_dir="$PWD"
fi
if [ -n "$source_dir" ]; then
    source_dir="$(cd "$source_dir" && pwd -P)"
    version="$(cat "$source_dir/VERSION")"
    printf '%s\n' "$version" | grep -Eq '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$' || exit 1
    base="$repo/download/v$version"
    if [ -f "$source_dir/panel/go_binary.py" ]; then
        expected="$(sed -n 's/^ARM64_SHA256 = "\([0-9a-f]\{64\}\)"$/\1/p' "$source_dir/panel/go_binary.py")"
    else
        expected="$(awk 'NR==1 {print $1}' "$source_dir/$asset.sha256")"
    fi
else
    fetch 60 "$base/$asset.sha256" "$tmp/sum"
    expected="$(awk 'NR==1 {print $1}' "$tmp/sum")"
fi
printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' || { echo 'Invalid SHA256' >&2; exit 1; }
if [ -n "$source_dir" ] && [ -f "$source_dir/$asset" ]; then
    cp "$source_dir/$asset" "$tmp/$asset"
else
    fetch 180 "$base/$asset" "$tmp/$asset"
fi
(cd "$tmp" && printf '%s  %s\n' "$expected" "$asset" | sha256sum -c -) || exit 1
chmod 700 "$tmp/$asset"
if [ -n "$worker" ]; then
    # Keep the detached updater PID across exec. Place the executable outside
    # the candidate source tree so activation can remove that obsolete tree.
    file=/opt/etc/tailscale-panel/panel-update/candidate-server
    mv "$tmp/$asset" "$file"
    rm -rf "$tmp"
    exec "$file" panel-worker
fi
"$tmp/$asset" install --port "$port" ${only:+--panel-only}
printf 'TailScaleKeen is installed. Open your configured panel address (default port %s).\n' "$port"
