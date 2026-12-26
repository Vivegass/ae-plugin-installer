"""Private builds bind one reviewed Windows artifact to one compiled worker.

No client paths or registration strings are passed to the elevated process.
The installed worker owns its own scope, admission, journal and native prompt.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

from .single_aex import Evidence, SIZE, _ledger, key, need, read

BASE = Path(r"C:\Program Files")
ROOT = BASE / "PiAexPrivate"
EXECUTOR = ROOT / "PiAex.exe"
SOURCES = {
    "ae_plugins": BASE / r"Adobe\Adobe After Effects 2026\Support Files\Plug-ins",
    "mediacore": BASE / r"Adobe\Common\Plug-ins\7.0\MediaCore",
    "cep_x64": BASE / r"Common Files\Adobe\CEP\extensions",
    "cep_x86": Path(r"C:\Program Files (x86)\Common Files\Adobe\CEP\extensions"),
}


def _id(text):
    need(type(text) is str and re.fullmatch("[0-9a-f]{1,16}:[0-9a-f]{1,32}", text))
    volume, index = (int(v, 16) for v in text.split(":"))
    need(volume and index and text == f"{volume:x}:{index:x}")
    return struct.pack("<Q", volume) + index.to_bytes(16, "little")


@dataclass(frozen=True)
class Profile:
    scope: str
    name: str
    id: str
    parent: str
    sha256: str
    size: int
    image: str

    def __post_init__(self):
        need(self.scope in SOURCES and type(self.name) is str)
        if self.panel:
            need(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{1,95}", self.name)
                 and not self.name.lower().startswith(("com.adobe.", "com.redgiant.", "com.maxon."))
                 and not self.name.endswith(".") and self.size <= 32 << 20)
        else:
            need(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_ .+'()-]{0,91}\.[aA][eE][xX]", self.name))
        need(not Path(self.name).is_reserved())
        need(type(self.size) is int and 0 < self.size <= 128 << 20)
        need(_id(self.id)[:8] == _id(self.parent)[:8] and self.id != self.parent)
        for value in (self.sha256, self.image):
            need(type(value) is str and re.fullmatch("[a-f0-9]{64}", value))

    @property
    def panel(self):
        return self.scope in ("cep_x86", "cep_x64")

    @property
    def source(self):
        return SOURCES[self.scope] / self.name

    def matches(self, row):
        if self.panel and (row is None or row.manifest is None or row.manifest.bundle_id != self.name
                           or row.manifest.declared_hosts != ("AEFT",)):
            return False
        return (row is not None and row.kind == ("cep" if self.panel else "aex") and row.source == "filesystem"
                and row.root.kind == self.scope and row.identity_kind == "file_id"
                and row.physical_presence == "present" and row.physical_id == "fs:" + self.id
                and str(row.location) == str(self.source) and row.relative.parts == (self.name,)
                and row.display_origin not in ("adobe_builtin", "bundled_third_party"))

    def check_worker(self):
        for folder in reversed(EXECUTOR.parents):
            key(folder, folder=True)
        need(sha256(read(EXECUTOR, 4 << 20)).hexdigest() == self.image)

    def _verify(self, path, expected, *, panel=False):
        if panel:
            from .machine_panel import capture
            need(key(path, folder=True) == expected)
            data, names = capture(path, self.name)
            need(len(data) == self.size and sha256(data).hexdigest() == self.sha256)
            need(key(path, folder=True) == expected)
            return names
        need(key(path) == expected and path.stat().st_size == self.size)
        digest = sha256()
        with path.open("rb") as stream:
            remaining = self.size
            while remaining:
                block = stream.read(min(1 << 20, remaining))
                need(block)
                digest.update(block)
                remaining -= len(block)
            need(not stream.read(1))
        need(key(path) == expected and digest.hexdigest() == self.sha256)
        return ()

    def observe(self):
        self.check_worker()
        return self._observe(ROOT)

    def _observe(self, root, *, initial=False):
        for folder in reversed(self.source.parents):
            key(folder, folder=True)
        parent, marker = _id(self.parent), _id(self.id)
        need(key(self.source.parent, folder=True) == parent)
        if initial:
            names = self._verify(self.source, marker, panel=self.panel)
            return Evidence(False, marker.hex(), 0, bytes(32), "", None, names)
        vault, copies, journal = root / "quarantine", root / "backup", root / "operations.bin"
        scope = (struct.pack("<I", 1) + key(root, folder=True) + key(vault, folder=True)
                 + key(copies, folder=True) + key(journal))
        need(read(root / "scope.bin", 100) == scope)
        raw = read(journal, SIZE*128)
        if not raw:
            names = self._verify(self.source, marker, panel=self.panel)
            evidence = Evidence(False, marker.hex(), 0, bytes(32), "", None, names)
        else:
            out, tail, receipt, copy = _ledger(raw, scope, parent, marker, self.sha256, self.size)
            saved = copies / (receipt + ".bak")
            stored = vault / (receipt + (".cep" if self.panel else ".aex"))
            current, absent = (stored, self.source) if out else (self.source, stored)
            names = self._verify(current, marker, panel=self.panel)
            self._verify(saved, copy)
            try:
                absent.lstat()
            except FileNotFoundError:
                pass
            else:
                raise ValueError("occupied destination")
            evidence = Evidence(out, marker.hex(), len(raw)//SIZE, tail, receipt, saved, names)
        need(read(journal, SIZE*128) == raw)
        return evidence


def enrolled():
    if not getattr(sys, "frozen", False):
        return None
    try:
        # A private build bundles the approval; no sidecar in the working directory.
        path = Path(sys._MEIPASS) / "pi-approved-aex.json"
        profile = Profile(**json.loads(read(path, 4096)))
        profile.check_worker()
        return profile
    except (AttributeError, OSError, TypeError, ValueError):
        return None
