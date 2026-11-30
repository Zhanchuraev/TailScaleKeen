"""Verify the version-bound Linux ARM64 HTTP server before activating a release."""
import hashlib
import pathlib
import re
import subprocess

from .core import Error, download
from .releases import ASSET, REPOSITORY, version_tuple

EXECUTABLE = "tailscalekeen-server"
DIGEST_FILE = "panel/go_binary.py"
MAX_BINARY = 32 * 1024 * 1024


def install_binary(source, destination, *, probe=False, local_asset=None):
    source = pathlib.Path(source)
    version = (source / "VERSION").read_text(encoding="ascii").strip()
    version_tuple(version)
    metadata = source / DIGEST_FILE
    if not metadata.is_file():
        raise Error("Нет контрольной суммы Go-сервера: используйте собранный релиз")
    checksum = re.fullmatch(r'ARM64_SHA256 = "([a-f0-9]{64})"\n?', metadata.read_text(encoding="ascii"))
    if not checksum:
        raise Error("Неверная контрольная сумма Go-сервера")
    local = pathlib.Path(local_asset) if local_asset is not None else source / ASSET
    if local.is_file() and not local.is_symlink():
        if local.stat().st_size > MAX_BINARY:
            raise Error("Go-сервер превышает допустимый размер")
        data = local.read_bytes()
    else:
        url = f"https://github.com/{REPOSITORY}/releases/download/v{version}/{ASSET}"
        data = download(url, MAX_BINARY)
    if hashlib.sha256(data).hexdigest() != checksum[1]:
        raise Error("Контрольная сумма SHA256 Go-сервера не совпадает")
    if data[:6] != b"\x7fELF\x02\x01" or data[18:20] != b"\xb7\x00":
        raise Error("Требуется ELF64 ARM64-сборка Go-сервера")
    destination = pathlib.Path(destination)
    destination.write_bytes(data)
    destination.chmod(0o755)
    if probe:
        try:
            result = subprocess.run([str(destination), "--version"], stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=10, check=True)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Error("Пробный запуск Go-сервера на этом роутере завершился ошибкой") from exc
        if result.stdout.decode("ascii", errors="replace").strip() != version:
            raise Error("Версия Go-сервера при пробном запуске не совпадает")
