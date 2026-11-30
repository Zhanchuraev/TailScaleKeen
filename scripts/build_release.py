"""Build the reproducible, legacy-compatible archive and its verified Go executable."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from panel.core import VERSION
from panel.go_runtime import ASSET, DIGEST_FILE
from panel.releases import ARCHIVE, DOCS, allowed_file


def source_bytes(path):
    data = path.read_bytes()
    return data if path.suffix == ".ttf" else data.replace(b"\r\n", b"\n")


def build_binary(root, output):
    toolchain = (root / "scripts/go-version").read_text().strip()
    env = {**os.environ, "CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "arm64",
           "GOARM64": "v8.0", "GOTOOLCHAIN": "local", "GOWORK": "off", "GOFLAGS": "",
           "GOEXPERIMENT": "", "GOPROXY": "off", "GOENV": "off"}
    actual = subprocess.check_output(["go", "env", "GOVERSION"], env=env, text=True).strip()
    if actual != "go" + toolchain:
        raise ValueError(f"Release builds require Go {toolchain}, found {actual}")
    # Go embed stores exact source bytes. Use canonical LF on Windows and Linux alike.
    includes = [root / "go.mod", *root.glob("go.sum"), *root.glob("*.go"),
                *root.glob("internal/**/*.go"), *root.glob("web/**/*"), root / "VERSION"]
    with tempfile.TemporaryDirectory() as directory:
        module = Path(directory)
        for path in includes:
            if path.is_file():
                dest = module / path.relative_to(root)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(source_bytes(path))
        subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-mod=readonly",
                        "-ldflags=-s -w -buildid=", "-o", str(output.resolve()), "."],
                       cwd=module, env=env, check=True)


def build(root=ROOT):
    root = Path(root)
    if (root / "VERSION").read_text().strip() != VERSION:
        raise ValueError("VERSION mismatch")
    directory = root / "dist"
    directory.mkdir(exist_ok=True)
    binary = directory / ASSET
    build_binary(root, binary)
    with binary.open("rb") as f:
        binary_hash = hashlib.file_digest(f, "sha256").hexdigest()

    files = {p.relative_to(root).as_posix(): source_bytes(p)
             for p in root.rglob("*") if p.is_file() and allowed_file(p.relative_to(root).as_posix())}
    if not DOCS <= set(files):
        raise ValueError("Required documentation missing")
    # The embedded Go UI uses separate assets. Preserve the same working frontend
    # for source-based support tools without adding a path rejected by 1.1.x.
    language_script = b'<script defer src="/static/i18n.js"></script>'
    if files["web/index.html"].count(language_script) != 1:
        raise ValueError("Cannot bundle the legacy-compatible language assets")
    files["web/index.html"] = files["web/index.html"].replace(language_script, b"")
    files["web/app.js"] = source_bytes(root / "web/i18n.js") + b"\n;\n" + files["web/app.js"]
    # 1.1.x accepts panel/*.py but rejects additional top-level binary/web paths.
    # Keep only the tiny checksum here. The updater fetches the actual native asset separately.
    files[DIGEST_FILE] = f'ARM64_SHA256 = "{binary_hash}"\n'.encode("ascii")
    manifest = {"version": VERSION, "files": {n: hashlib.sha256(b).hexdigest() for n, b in files.items()}}
    files["release-manifest.json"] = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    output = directory / ARCHIVE
    with output.open("wb") as f, gzip.GzipFile(filename="", fileobj=f, mode="wb", compresslevel=9, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as archive:
            for name, data in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name == "install.sh" or name.startswith("scripts/") else 0o644
                info.mtime = 0
                archive.addfile(info, io.BytesIO(data))
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    (directory / (ARCHIVE + ".sha256")).write_bytes(f"{digest}  {ARCHIVE}\n".encode("ascii"))
    print(ARCHIVE, output.stat().st_size, digest)
    print(ASSET, binary.stat().st_size, binary_hash)
    return output


if __name__ == "__main__":
    build()
