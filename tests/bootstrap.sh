#!/bin/sh
# Invoked from TestBootstrap in a fresh temporary directory.
set -eu
test -f original.sh
ROOT="$(pwd -P)"
export ROOT
mkdir -p "$ROOT/opt/bin" "$ROOT/source with spaces" "$ROOT/opt/etc/tailscale-panel/panel-update/candidate"
sed 's@/opt/@"$ROOT"/opt/@g' original.sh > raw.sh
for name in opkg curl id uname; do
  printf '#!/bin/sh\nexit 105\n' > "$ROOT/opt/bin/$name"
  chmod 700 "$ROOT/opt/bin/$name"
done
printf '#!/bin/sh\necho 0\n' > "$ROOT/opt/bin/id"
printf '#!/bin/sh\necho aarch64\n' > "$ROOT/opt/bin/uname"
cat > "$ROOT/opt/bin/curl" <<'CURL'
#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
  case "$1" in
      https://*) url=$1;;
      -o) shift; destination=$1;;
  esac
  shift
done
printf '%s\n' "$url" >> "$ROOT/urls"
case "$url" in
  https://github.com/Zhanchuraev/TailscaleKeen/releases/latest/download/*|https://github.com/Zhanchuraev/TailscaleKeen/releases/download/v1.12.0/*) :;;
  *) exit 107;;
esac
cp "$ROOT/source with spaces/${url##*/}" "$destination"
CURL
src="$ROOT/source with spaces"
asset=tailscalekeen-linux-arm64
printf '1.12.0\n' > "$src/VERSION"
cat > "$src/$asset" <<'NATIVE'
#!/bin/sh
set -eu
printf '%s|%s\n' "${TSK_INSTALL_VERSION-}" "$*" >>"$ROOT/activity"
NATIVE
(cd "$src" && sha256sum "$asset" > "$asset.sha256")
hash="$(awk '{print $1}' "$src/$asset.sha256")"
sed "s/^archive_pin=$/archive_pin=1.12.0:$hash/" raw.sh > archive.sh
sh raw.sh
grep -Fxq '|install' activity
test "$(wc -l < urls)" = 2
echo "one-command bootstrap uses the latest release"
sh raw.sh --panel-only
grep -Fxq '|install --panel-only' activity
test "$(wc -l < urls)" = 4
echo "mock latest, separate digest and executable"
sh raw.sh --port 8112 --source "$src" --panel-only
grep -Fxq '1.12.0|install --port 8112 --panel-only' activity
test "$(wc -l < urls)" = 4
echo "local standalone with whitespace and reordered flags"
mkdir "$src/panel"
printf 'ARM64_SHA256 = "%s"\n' "$hash" >"$src/panel/go_binary.py"
sh raw.sh --source "$src" --panel-only --port 8123
grep -Fxq '1.12.0|install --panel-only --port 8123' activity
echo "old local archive"
mkdir old
cp "$src/VERSION" old/
cp -r "$src/panel" old/
sh raw.sh --source old --panel-only
grep -Fxq 'https://github.com/Zhanchuraev/TailscaleKeen/releases/download/v1.12.0/tailscalekeen-linux-arm64' urls
echo "old local archive with tagged download"
mkdir archive
cp "$src/VERSION" "$src/$asset" archive/
sh archive.sh --source archive --panel-only
test "$(wc -l < urls)" = 5
echo "new local archive without any Python files"
candidate="$ROOT/opt/etc/tailscale-panel/panel-update/candidate"
cp "$src/VERSION" "$candidate"
(cd "$candidate" && sh "$ROOT/archive.sh" --legacy-worker=panel.panel_update)
grep -Fxq '|panel-worker' activity
test "$(wc -l < urls)" = 6
echo "migration worker using exact release download"
reject() {
  count="$(wc -l < activity)"
  if sh "$@" > /dev/null 2>&1; then echo "FAIL accepted $*" >&2; exit 1; fi
  test "$(wc -l < activity)" = "$count" || { echo "FAIL executed before rejection of $*" >&2; exit 1; }
  echo "reject $*"
}
reject raw.sh --source
reject raw.sh --source ""
reject raw.sh --legacy-worker=panel.panel_update
printf '1.15.0\n' > archive/VERSION
reject archive.sh --source archive
cp "$src/VERSION" archive/
printf 'test\n' >> archive/"$asset"
reject archive.sh --source archive
printf '%s  other\n' "$hash" >"archive/$asset.sha256"
cp "$src/$asset" archive/
reject raw.sh --source archive
cat "$src/$asset.sha256" "$src/$asset.sha256" > "archive/$asset.sha256"
reject raw.sh --source archive
printf 'oops\n1.12.0\n' > archive/VERSION
reject raw.sh --source archive
test -z "$(ls -A "$ROOT/opt/tmp")"
