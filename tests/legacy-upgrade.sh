#!/bin/sh
# Exercise the unmodified 1.2.0 button updater (including its detached process)
# on a disposable ARM64 filesystem. Only the previous release uses Python.
set -eu
cd "$(dirname "$0")/.."
test "$(uname -m)" = aarch64
legacy=dfb5ada784fff9c0877579af0bc38cc320558448
git cat-file -e "$legacy^{commit}" 2>/dev/null || git fetch --depth=1 origin "$legacy"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/old"
git archive "$legacy" panel | tar xf - -C "$tmp/old"
go run -mod=vendor ./scripts/buildrelease
cp dist/tailscalekeen* VERSION "$tmp/"
mkdir "$tmp/next"
next=$(awk -F. '{print $1 "." $2 "." $3+1}' VERSION)
printf '%s\n' "$next" > "$tmp/next/VERSION"
CGO_ENABLED=0 go build -mod=vendor -trimpath -ldflags "-X main.releaseVersion=$next" -o "$tmp/next/tailscalekeen-linux-arm64" .
test "$("$tmp/next/tailscalekeen-linux-arm64" --version)" = "$next"
(cd "$tmp/next" && sha256sum tailscalekeen-linux-arm64 > tailscalekeen-linux-arm64.sha256)
CGO_ENABLED=0 go build -trimpath -o "$tmp/releasefixture" ./tests/testdata/releasefixture
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test-release -addext 'subjectAltName=DNS:github.com,DNS:api.github.com,DNS:pkgs.tailscale.com' -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
docker run --rm -i --init --network none --add-host=github.com:127.0.0.1 --add-host=api.github.com:127.0.0.1 -e SSL_CERT_FILE=/fixture/ca.crt -e NO_PROXY=\* -v "$tmp:/fixture:ro" python:3.12-slim sh -eu <<'ROUTER'
state=/opt/etc/tailscale-panel
app=/opt/share/tailscale-panel
mkdir -p "$app" /opt/bin /opt/etc/init.d "$state"
cp -r /fixture/old/panel "$app/"
# Stand-ins for the old service manager and Entware; neither may touch a real router.
printf '#!/bin/sh\n[ "$1" = stop ] && touch /tmp/old-stopped\n' >/opt/etc/init.d/S98tailscale-panel
printf '#!/bin/sh\nexit 1\n' >/opt/bin/opkg
cat >/opt/bin/curl <<'CURL'
#!/bin/sh
set -eu
destination=""
url=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        https://*) url=$1;;
        -o) shift; destination=$1;;
    esac
    shift
done
want="https://github.com/Zhanchuraev/TailscaleKeen/releases/download/v$(cat /fixture/VERSION)/tailscalekeen-linux-arm64"
[ "$url" = "$want" ]
cp /fixture/tailscalekeen-linux-arm64 "$destination"
CURL
chmod 755 /opt/etc/init.d/S98tailscale-panel /opt/bin/curl /opt/bin/opkg
printf '1.2.0\n' > "$app/VERSION"
printf '{"version":"1.2.0","port":8163,"bind":"127.0.0.1","tun":"opkgtun0"}\n' > "$state/config.json"
printf '{"custom":"retain"}\n' > "$state/notes.json"
cd "$app"
export PYTHONDONTWRITEBYTECODE=1
python - <<'LEGACY'
import hashlib, json, os, pathlib, time, urllib.request
from panel import accounts, releases, panel_update
from panel.core import write_json, operation_lock
root = pathlib.Path("/fixture")
state = pathlib.Path("/opt/etc/tailscale-panel")
target = (root/"VERSION").read_text().strip()
password = "fixture-router-password"
write_json(state/"auth.json", {"username":"owner","password_hash":accounts.password_hash(password)})
auth = (state/"auth.json").read_bytes()
# Match the archived Python client, which predates the repository case change.
base = "https://github.com/Zhanchuraev/TailScaleKeen/releases/download/v" + target + "/"
names = ["tailscalekeen.tar.gz", "tailscalekeen.tar.gz.sha256", "tailscalekeen-linux-arm64"]
def download(url, limit):
    if url == "https://api.github.com/repos/Zhanchuraev/TailScaleKeen/releases/latest":
        return json.dumps({"tag_name":"v"+target, "assets":[{"name":n, "browser_download_url":base+n} for n in names]}).encode()
    assert url.startswith(base) and url[len(base):] in names, url
    content = (root/url[len(base):]).read_bytes()
    assert len(content) <= limit
    return content
releases.download = download
tid = "c"*24
with operation_lock(state):
    result = panel_update.PanelUpdater(state).prepare(print, target, tid)
    assert result["transaction"] == tid
    waiting = json.loads((state/"panel-update/transaction.json").read_text())
    assert waiting["worker_pid"] > 1 and waiting["state"] == "prepared"
for _ in range(150):
    rec = json.loads((state/"panel-update/transaction.json").read_text())
    if rec["state"] in ("done", "error", "rolled_back"):
        break
    time.sleep(0.2)
assert rec["state"] == "done" and rec["id"] == tid and rec["from_version"] == "1.2.0", (rec["state"],rec.get("error"))
assert waiting["worker_pid"] == rec["worker_pid"]
assert pathlib.Path("/tmp/old-stopped").exists()
assert (state/"auth.json").read_bytes() == auth and json.loads((state/"notes.json").read_text()) == {"custom":"retain"}
app = pathlib.Path("/opt/share/tailscale-panel")
assert not list(app.rglob("*.py")) and not (state/"panel-update/candidate").exists()
assert hashlib.sha256((app/"tailscalekeen-server").read_bytes()).digest() == hashlib.sha256((root/names[-1]).read_bytes()).digest()
with urllib.request.urlopen("http://127.0.0.1:8163/api/session", timeout=2) as response:
    session = json.load(response)
assert session["configured"] and session["version"] == target
print("1.2.0 panel button -> verified ARM64 executable -> successful receipt", tid)
LEGACY
# Run the Go self-updater end to end with a new binary and the same configured account.
/fixture/releasefixture /fixture /fixture/ca.crt /fixture/ca.key &
fixture_pid=$!
i=0; until python -c 'import socket; socket.create_connection(("127.0.0.1",443),.2).close()' 2>/dev/null; do
    i=$((i+1)); [ "$i" -lt 40 ]; sleep 0.1
done
cd /
/opt/bin/tailscalekeen update >/tmp/native-action.json
python - <<'NATIVE'
import json, pathlib, time, urllib.request
state = pathlib.Path("/opt/etc/tailscale-panel")
action = json.loads(pathlib.Path("/tmp/native-action.json").read_text())
target = pathlib.Path("/fixture/next/VERSION").read_text().strip()
assert action["changed"] and action["panel_update"] and action["message"] and action["version"] == target
for _ in range(250):
    rec = json.loads((state/"panel-update/transaction.json").read_text())
    if rec["state"] in ("done", "error", "rolled_back"): break
    time.sleep(0.2)
assert rec["state"] == "done" and rec["id"] == action["transaction"] and rec["version"] == target, (rec["state"],rec.get("error"))
assert "token" not in rec and "binary_sha256" not in rec
with urllib.request.urlopen("http://127.0.0.1:8163/api/session", timeout=2) as response:
    session = json.load(response)
assert session["configured"] and session["version"] == target
assert (state/"notes.json").exists()
print("Native Go updater installed", target, "and preserved the account")
NATIVE
kill "$fixture_pid"
ROUTER
