#!/bin/sh
# Fetch and verify the first Go executable. It handles all installation options.
set -eu
umask 077
PATH=/opt/bin:/opt/sbin:/usr/bin:/usr/sbin:/bin:/sbin
export PATH
[ "$(id -u)" = 0 ] && [ -x /opt/bin/opkg ] && [ "$(uname -m)" = aarch64 ] || { echo 'Requires root and existing ARM64 Entware' >&2; exit 1; }
repo=https://github.com/Zhanchuraev/TailscaleKeen/releases
asset=tailscalekeen-linux-arm64
archive_pin=
src= pending= version= worker=
# Remove only --source, including when mixed with install options. This also
# works with older native releases that have no --source flag.
for arg do
    shift
    if [ -n "$pending" ]; then [ -n "$arg" ] || exit 2; src="$arg"; pending=
    elif [ "$arg" = --source ]; then pending=1
    else set -- "$@" "$arg"
    fi
done
[ -z "$pending" ] || exit 2
if [ "${1-}" = --legacy-worker=panel.panel_update ]; then
    worker=/opt/etc/tailscale-panel/panel-update/candidate-server
    src="$(pwd -P)"
    [ "$#" = 1 ] && [ "$src" = "$(readlink -f "${worker%-server}")" ] || exit 1
fi
fetch() {
    if ! command -v curl >/dev/null 2>&1; then opkg update && opkg install curl ca-bundle || return 1; fi
    curl -q -fLsS --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time "$1" --max-filesize "$2" "$3" -o "$4"
}
checksum() {
    awk -v name="$asset" 'NR!=1 || NF<1 || NF>2 || NF==2 && $2!=name && $2!="*"name {exit 1} {print $1}' "$1"
}
mkdir -p /opt/tmp
tmp="$(mktemp -d /opt/tmp/tailscalekeen-native.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' HUP INT TERM
base="$repo/latest/download"
if [ -n "$src" ]; then
    src="$(CDPATH= cd -- "$src" && pwd -P)"
    version="$(awk 'NR!=1 {exit 1} {print}' "$src/VERSION")"
    printf '%s\n' "$version" | grep -Eq '^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$' || exit 1
    base="$repo/download/v$version"
    if [ -n "$archive_pin" ]; then
        [ "${archive_pin%:*}" = "$version" ] || { echo 'Archive version mismatch' >&2; exit 1; }
        expected="${archive_pin#*:}"
    elif [ -f "$src/panel/go_binary.py" ]; then
        # Older archives carry a data-only digest in the compatibility module.
        expected="$(sed -n 's/^ARM64_SHA256 = "\([0-9a-f]\{64\}\)"$/\1/p' "$src/panel/go_binary.py")"
    else
        expected="$(checksum "$src/$asset.sha256")"
    fi
else
    fetch 60 8192 "$base/$asset.sha256" "$tmp/sum"
    expected="$(checksum "$tmp/sum")"
fi
[ "${#expected}" = 64 ] && printf '%s\n' "$expected" | grep -Eq '^[0-9a-f]{64}$' || { echo 'Invalid SHA256' >&2; exit 1; }
if [ -n "$src" ] && [ -f "$src/$asset" ]; then
    cat "$src/$asset" > "$tmp/$asset"
else
    fetch 180 33554432 "$base/$asset" "$tmp/$asset"
fi
(cd "$tmp" && printf '%s  %s\n' "$expected" "$asset" | sha256sum -c -) || exit 1
chmod 700 "$tmp/$asset"
if [ -n "$worker" ]; then
    # Keep the detached updater PID across exec. Place the executable outside
    # the candidate source tree so activation can remove that obsolete tree.
    [ ! -L "$worker" ] && [ ! -d "$worker" ] || exit 1
    mv "$tmp/$asset" "$worker"
    rm -rf "$tmp"
    exec "$worker" panel-worker
fi
TSK_INSTALL_VERSION="$version" "$tmp/$asset" install "$@"
