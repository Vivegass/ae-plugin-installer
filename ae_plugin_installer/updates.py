"""GitHub Releases client and in-place replacement for the Windows one-file build."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import __version__

REPO = "Vivegass/ae-plugin-installer"
LATEST = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES = f"https://github.com/{REPO}/releases"
ASSET = "AE.Plugin.Installer.exe"
MAX_SIZE = 256 * 1024 * 1024


class UpdateError(Exception):
    pass


class Cancelled(UpdateError):
    pass


@dataclass(frozen=True)
class Release:
    version: str
    size: int
    digest: str

    @property
    def url(self):
        return f"{RELEASES}/download/v{self.version}/{ASSET}"


def version(text):
    if not isinstance(text, str) or not re.fullmatch(r"[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", text):
        raise UpdateError("GitHub вернул некорректный номер версии.")
    return tuple(map(int, text.split(".")))


def parse_release(data, current):
    if not isinstance(data, dict) or data.get("draft") is not False or data.get("prerelease") is not False:
        raise UpdateError("Ожидался стабильный релиз GitHub.")
    tag = data.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v"):
        raise UpdateError("Ожидался тег вида v1.2.3.")
    if version(tag[1:]) <= version(current):
        return None
    assets = data.get("assets")
    matches = [a for a in assets if isinstance(a, dict) and a.get("name") == ASSET] if isinstance(assets, list) else []
    if len(matches) != 1 or matches[0].get("state") != "uploaded":
        raise UpdateError(f"В релизе {tag} нет готового файла {ASSET}.")
    asset = matches[0]
    digest, size = asset.get("digest"), asset.get("size")
    if (type(size) is not int or not 0 < size <= MAX_SIZE or not isinstance(digest, str)
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)):
        raise UpdateError("Не удалось подтвердить размер или SHA-256 релиза.")
    release = Release(tag[1:], size, digest[7:])
    if asset.get("browser_download_url") != release.url:
        raise UpdateError("Адрес файла не совпадает с адресом релиза проекта.")
    return release


class _GitHubRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if (req.full_url == LATEST or url.scheme != "https"
                or url.netloc != "release-assets.githubusercontent.com"):
            raise UpdateError("GitHub вернул неожиданный адрес загрузки.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url):
    request = Request(url, headers={"User-Agent": f"AE-Plugin-Installer/{__version__}",
                                    "Accept": "application/vnd.github+json" if url == LATEST else "application/octet-stream"})
    return build_opener(_GitHubRedirect()).open(request, timeout=15)


def check():
    with _open(LATEST) as response:
        raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise UpdateError("Слишком большой ответ GitHub.")
        return parse_release(json.loads(raw), __version__)


def identity(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise UpdateError("Для обновления нужна отдельная локальная копия EXE.")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def download(release, directory, cancelled, progress):
    deadline = time.monotonic() + 300
    temp = None
    try:
        with _open(release.url) as response, tempfile.NamedTemporaryFile(
                dir=directory, prefix=".pi-update-", suffix=".tmp", delete=False) as out:
            temp = Path(out.name)
            total = 0
            digest = hashlib.sha256()
            while True:
                if cancelled():
                    raise Cancelled()
                if time.monotonic() > deadline:
                    raise UpdateError("Истекло время загрузки. Повторите попытку.")
                block = response.read(256 * 1024)
                if not block:
                    break
                total += len(block)
                if total > release.size or (total == len(block) and block[:2] != b"MZ"):
                    raise UpdateError("Получен неожиданный файл обновления.")
                out.write(block)
                digest.update(block)
                progress(total * 100 // release.size)
            if total != release.size or digest.hexdigest() != release.digest:
                raise UpdateError("Размер или SHA-256 скачанного EXE не совпадает с релизом.")
            out.flush()
            os.fsync(out.fileno())
        return temp
    except Exception:
        if temp is not None:
            temp.unlink(missing_ok=True)
        raise


def _launch(exe, expected):
    # Keep a read lease excluding writes and renames through CreateProcess.
    import ctypes as c
    from ctypes import wintypes as w
    import msvcrt
    kernel = c.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    create.restype = w.HANDLE
    handle = create(str(exe), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == w.HANDLE(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except Exception:
        kernel.CloseHandle(w.HANDLE(handle))
        raise
    with os.fdopen(fd, "rb") as stream:
        digest = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
        if digest.hexdigest() != expected:
            raise UpdateError("Файл изменился перед запуском.")
        env = dict(os.environ, PYINSTALLER_RESET_ENVIRONMENT="1")
        subprocess.Popen([str(exe)], cwd=exe.parent, env=env)


def switch(exe, original, staged, release):
    """Windows os.rename refuses occupied destinations. Never overwrite another copy."""
    if (os.name != "nt" or exe.suffix.lower() != ".exe" or exe.parent != staged.parent
            or version(release.version) <= version(__version__)
            or identity(exe) != original or identity(staged)[2] != release.size):
        raise UpdateError("Копия приложения изменилась. Перезапустите Pi и проверьте версию.")
    backup = exe.with_name(f"{exe.name}.{__version__}.{secrets.token_hex(4)}.bak")
    exe.rename(backup)
    moved = False
    try:
        if identity(backup) != original:
            raise UpdateError("Исходный EXE изменился.")
        staged.rename(exe)
        moved = True
        _launch(exe, release.digest)
    except Exception:
        try:
            if moved:
                exe.rename(staged)
            backup.rename(exe)
        except OSError as error:
            raise UpdateError(f"Не удалось вернуть предыдущий EXE. Резервная копия: {backup}") from error
        raise
    return backup
