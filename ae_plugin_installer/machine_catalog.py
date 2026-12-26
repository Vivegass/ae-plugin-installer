"""Reversible quarantine for explicitly selected, bounded Windows inventory items."""
from contextlib import contextmanager, ExitStack
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess
import sys

from .private_aex import BASE, Profile, _id
from .single_aex import SIZE, key, read, need, _ledger
from .machine_panel import capture


def _identity(raw):
    return f"{int.from_bytes(raw[:8], 'little'):x}:{int.from_bytes(raw[8:], 'little'):x}"


def _parts(code, relative):
    parts = relative.split("/")
    need(len(parts) <= (9 if code >= 3 else 1))
    if code >= 20 and len(parts) > 1:
        need(parts[0].lower() not in ("effects", "format", "extensions", "keyframe", "cineware by maxon"))
    for name in parts:
        need(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_ .+'()-]{0,95}", name)
             and not name.endswith((" ", ".")) and " ." not in name
             and not Path(name).is_reserved() and not name.lower().startswith("adobe"))
    name = parts[-1]
    need(name[0].isalnum() and len(name) <= 96)
    if code in (1, 2):
        need(len(name) >= 2 and " " not in name and not name.lower().startswith(
            ("com.adobe.", "com.redgiant.", "com.maxon.", "cc_libraries_panel")))
    else:
        need(name.lower().endswith(".aex"))
    return parts


@dataclass(frozen=True)
class Item(Profile):
    catalog: "Catalog"
    code: int
    relative: str

    def __post_init__(self):
        super().__post_init__()
        need(self.catalog.roots[self.code][0] == self.scope and
             _parts(self.code, self.relative)[-1] == self.name and len(self.relative) <= 391)

    @property
    def source(self):
        return self.catalog.roots[self.code][1] / self.relative

    @property
    def descriptor(self):
        return (bytes([self.code]) + _id(self.parent) + _id(self.id) + self.size.to_bytes(8, "little")
                + self.sha256.encode("ascii") + self.relative.encode("ascii"))

    @property
    def slot(self):
        return self.catalog.vault / sha256(self.descriptor).hexdigest()

    @property
    def worker(self):
        return self.catalog.bin / ("PiPanel.exe" if self.panel else "PiFile.exe")

    def command(self, action, tail=bytes(32)):
        need(action in ("put", "restore", "inspect") and len(tail) == 32)
        return f"{action}:{tail.hex()}:{self.descriptor.hex()}"

    @contextmanager
    def locked_worker(self):
        # Pin the executable and directory names through ShellExecuteEx. The
        # expected image hashes live in the frozen Python archive, not sidecars.
        kernel = C.WinDLL("kernel32", use_last_error=True, winmode=0x800)
        create = kernel.CreateFileW
        create.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE]
        create.restype = W.HANDLE
        kernel.CloseHandle.argtypes = [W.HANDLE]
        with ExitStack() as stack:
            for path in (*reversed(self.worker.parents), self.worker):
                folder = path != self.worker
                handle = create(str(path), 0x80 if folder else 0x80000000,
                                3 if folder else 1, None, 3, 0x02200000, None)
                if handle == W.HANDLE(-1).value:
                    raise C.WinError(C.get_last_error())
                stack.callback(kernel.CloseHandle, handle)
                key(path, folder=folder)
            need(sha256(read(self.worker, 4 << 20)).hexdigest() == self.image)
            yield

    def inspect(self):
        with self.locked_worker():
            return subprocess.run([str(self.worker), self.command("inspect")], cwd=self.worker.parent,
                                  creationflags=subprocess.CREATE_NO_WINDOW, timeout=15).returncode

    def observe(self):
        for folder in reversed(self.catalog.vault.parents):
            key(folder, folder=True)
        try:
            key(self.catalog.vault, folder=True)
            key(self.slot, folder=True)
        except FileNotFoundError:
            return self._observe(self.slot, initial=True)
        need(read(self.slot / "item.bin", 512) == self.descriptor)
        return self._observe(self.slot)


class Catalog:
    def __init__(self, base, base32, binaries, images):
        self.vault = base / "PiQuarantineV1"
        self.bin = binaries
        self.images = images
        self.roots = {
            1: ("cep_x86", base32 / "Common Files/Adobe/CEP/extensions"),
            2: ("cep_x64", base / "Common Files/Adobe/CEP/extensions"),
            3: ("mediacore", base / "Adobe/Common/Plug-ins/7.0/MediaCore"),
            **{year: ("ae_plugins", base / f"Adobe/Adobe After Effects 20{year}/Support Files/Plug-ins")
               for year in range(20, 40)}
        }

    def candidate(self, row):
        if (row is None or row.source != "filesystem" or row.identity_kind != "file_id"
                or row.physical_presence != "present" or row.display_origin in
                ("adobe_builtin", "bundled_third_party") or not row.physical_id.startswith("fs:")):
            return None
        for code, (scope, root) in self.roots.items():
            if scope != row.root.kind or str(root) != str(row.root.path):
                continue
            try:
                _id(row.physical_id[3:])
                rel = row.relative.as_posix()
                name = _parts(code, rel)[-1]
                need(len(rel) <= 391 and str(root / rel) == str(row.location))
                if code < 3:
                    need(row.kind == "cep" and row.manifest and row.manifest.bundle_id == name
                         and row.manifest.declared_hosts == ("AEFT",))
                else:
                    need(row.kind == "aex")
                return code
            except ValueError:
                return None

    def decode(self, raw):
        need(121 < len(raw) <= 512 and raw[0] in self.roots)
        code = raw[0]
        relative = raw[121:].decode("ascii")
        name = _parts(code, relative)[-1]
        item = Item(self.roots[code][0], name, _identity(raw[25:49]), _identity(raw[1:25]),
                    raw[57:121].decode("ascii"), int.from_bytes(raw[49:57], "little"),
                    self.images["PiPanel.exe" if code < 3 else "PiFile.exe"], self, code, relative)
        need(item.descriptor == raw)
        return item

    def prepare(self, row):
        code = self.candidate(row)
        need(code is not None)
        source = row.location
        for folder in reversed(source.parents):
            key(folder, folder=True)
        ident = key(source, folder=code < 3)
        need(ident == _id(row.physical_id[3:]))
        data = capture(source, source.name)[0] if code < 3 else read(source, 128 << 20)
        return self.decode(bytes([code]) + key(source.parent, folder=True) + ident
                           + len(data).to_bytes(8, "little") + sha256(data).hexdigest().encode()
                           + row.relative.as_posix().encode("ascii"))

    def active(self):
        items = []
        skipped = 0
        for folder in reversed(self.vault.parents):
            key(folder, folder=True)
        try:
            key(self.vault, folder=True)
        except FileNotFoundError:
            return [], 0
        with os.scandir(self.vault) as slots:
            for index, entry in enumerate(slots):
                need(index < 4096)
                try:
                    slot = Path(entry.path)
                    key(slot, folder=True)
                    item = self.decode(read(slot / "item.bin", 512))
                    need(item.slot.name == entry.name)
                    journal = slot / "operations.bin"
                    scope = (b"\x01\0\0\0" + key(slot, folder=True) + key(slot / "quarantine", folder=True)
                             + key(slot / "backup", folder=True) + key(journal))
                    need(read(slot / "scope.bin", 100) == scope)
                    raw = read(journal, SIZE*128)
                    if raw and _ledger(raw, scope, _id(item.parent), _id(item.id), item.sha256, item.size)[0]:
                        items.append(item)
                except (OSError, ValueError):
                    skipped += 1
        return sorted(items, key=lambda x: str(x.source).lower()), skipped


def bundled():
    if not getattr(sys, "frozen", False) or not hasattr(sys, "_MEIPASS"):
        return None
    try:
        from pi_worker_hashes import IMAGES
    except ImportError:
        return None
    return Catalog(BASE, Path(r"C:\Program Files (x86)"), Path(sys._MEIPASS) / "workers", IMAGES)
