"""Interactive, whole-package Windows uninstall for reviewed local installations.

The registry command is compared as data, never passed to a shell. Hashes
identify the existing local files, not a publisher signature.
"""
from contextlib import contextmanager, ExitStack
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
import subprocess

from . import registered_products as products
from .inventory_origin import read_version, _version_api
from .single_aex import key, read, need


@dataclass(frozen=True)
class Package:
    name: str
    company: str
    location: str
    exe: Path

    def matches(self, row):
        return (type(row) is products.Registration and row.hive == "HKLM" and row.sid is None
                and row.view == "64" and row.msi is False and row.name == self.name
                and type(row.version) is str and bool(re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}", row.version))
                and row.install_location in (self.location, self.location + "\\")
                and ((row.publisher == self.company and row.subkey == self.name)
                     if self.name != "BorisFX Continuum AE" else
                     (products._group(row.publisher, row.name) in ("boris", "third_party")
                      and row.subkey.endswith("_is1") and bool(products._GUID.fullmatch(row.subkey[:-4])))))


@dataclass(frozen=True)
class Approval:
    registration_id: str
    exe: Path
    image: str
    data: str
    identities: tuple[bytes, bytes]


PACKAGES = (
    Package("Universe", "Maxon Computer GmbH", r"C:\Program Files\Red Giant\Universe",
            Path(r"C:\Program Files\Red Giant\Universe\uninstall.exe")),
    Package("Red Giant", "Maxon Computer GmbH", r"C:\Program Files\Red Giant\Red Giant",
            Path(r"C:\Program Files\Red Giant\Red Giant\uninstall.exe")),
    Package("BorisFX Continuum AE", "Boris FX, Inc", r"C:\Program Files\BorisFX\ContinuumAE",
            Path(r"C:\ProgramData\BorisFX\uninstaller\unins000.exe")),
)


def match(row):
    return next((p for p in PACKAGES if p.matches(row)), None)


def _registration(package, row):
    reader = products._Native()
    with ExitStack() as stack:
        handle, _ = reader._open("HKLM", "64", stack, (row.subkey,))
        need(reader._value(handle, "UninstallString", 2048) == (1, f'"{package.exe}"'))
        for flag in ("NoRemove", "SystemComponent"):
            need(reader._value(handle, flag, 8) in (None, (4, 0)))


def _protected_file(sddl, *, directory=False):
    """Reject writable files and directories next to the executable."""
    trusted = {"BA", "SY", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
    owner, _, rest = sddl.partition("G:")
    _, sep, dacl = rest.partition("D:")
    need(owner.startswith("O:") and owner[2:] in trusted and sep)
    entries = re.findall(r"\([^()]*\)", dacl)
    need(entries and re.fullmatch(r"(?:P|AI|AR)*", dacl.split("(", 1)[0])
         and dacl[dacl.index("("):] == "".join(entries))
    for entry in entries:
        kind, flags, mask, obj, inherited, sid = entry[1:-1].split(";")
        need(kind in ("A", "D") and not obj and not inherited)
        if kind == "D" or sid in trusted or (directory and "IO" in flags):
            continue
        need(mask in ("FR", "FX", "FRFX", "FXFR", "GR", "GRGX")
             or (re.fullmatch(r"0x[0-9a-fA-F]+", mask) and not int(mask, 16) & ~0x1200a9))


@contextmanager
def checked(package, row):
    need(package is not None and match(row) is package)
    _registration(package, row)
    windows = products._Windows()
    kernel = C.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    create = kernel.CreateFileW
    create.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE]
    create.restype = W.HANDLE
    kernel.CloseHandle.argtypes = [W.HANDLE]
    with ExitStack() as stack:
        def lock(path, folder):
            handle = create(str(path), 0x20080 if folder else 0x80000000,
                            3 if folder else 1, None, 3, 0x02200000, None)
            if handle == W.HANDLE(-1).value:
                raise C.WinError(C.get_last_error())
            stack.callback(kernel.CloseHandle, handle)
            if not folder or path in (package.exe.parent, package.exe.parent.parent):
                _protected_file(windows.descriptor(handle)[0], directory=folder)
            return key(path, folder=folder)
        for parent in reversed(package.exe.parents):
            lock(parent, True)
        data = package.exe.with_suffix(".dat")
        ids = lock(package.exe, False), lock(data, False)
        version = read_version(package.exe, _version_api(), product_version=True)
        need(version and version.company == package.company and version.product == row.name
             and version.version == row.version)
        image_bytes, data_bytes = read(package.exe, 32 << 20), read(data, 32 << 20)
        need(image_bytes.startswith(b"MZ") and data_bytes)
        allowed = {package.exe.name, data.name}
        if package.name == "Universe":
            allowed.update(("universe-release.json", "version.json"))
        for path in package.exe.parent.iterdir():
            if path.name not in allowed:
                key(path, folder=True)
            elif path not in (package.exe, data):
                lock(path, False)
        yield Approval(row.id, package.exe, sha256(image_bytes).hexdigest(),
                       sha256(data_bytes).hexdigest(), ids)


def _idle():
    buf = C.create_unicode_buffer(32768)
    kernel = C.WinDLL("kernel32", winmode=0x800)
    need(0 < kernel.GetSystemDirectoryW(buf, len(buf)) < len(buf))
    system = Path(buf.value)
    result = subprocess.run([str(system / "tasklist.exe"), "/fo", "csv", "/nh"],
                            cwd=system, capture_output=True, timeout=10,
                            creationflags=subprocess.CREATE_NO_WINDOW, check=True)
    names = {line.split(b'",', 1)[0].strip(b'"').lower() for line in result.stdout.splitlines()}
    need(b"system" in names or b"explorer.exe" in names)
    return names.isdisjoint({b"afterfx.exe", b"aerender.exe", b"aerendercore.exe", b"adobe premiere pro.exe",
                             b"adobe media encoder.exe", b"dynamiclinkmanager.exe", b"dynamiclinkmediaserver.exe"})


def _launch(exe):
    from .gui import SHELLEXECUTEINFOW
    info = SHELLEXECUTEINFOW()
    info.cbSize = C.sizeof(info)
    info.fMask = 0x40 | 0x100 | 0x400
    info.lpVerb = "open"
    info.lpFile = str(exe)
    info.lpDirectory = str(exe.parent)
    info.nShow = 1
    shell = C.WinDLL("shell32", use_last_error=True, winmode=0x800)
    shell.ShellExecuteExW.argtypes = [C.POINTER(SHELLEXECUTEINFOW)]
    if not shell.ShellExecuteExW(C.byref(info)):
        raise C.WinError(C.get_last_error())
    return info.hProcess


def _wait(handle):
    kernel = C.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    process = W.HANDLE(handle)
    try:
        need(kernel.WaitForSingleObject(process, W.DWORD(0xffffffff)) == 0)
        code = W.DWORD()
        need(kernel.GetExitCodeProcess(process, C.byref(code)))
        return code.value
    finally:
        kernel.CloseHandle(process)


def preview(catalog, row):
    package = match(row)
    need(package is not None and row in catalog.rows)
    session = products.ManualProductSession()
    offer = session.prepare(row.id)
    need(offer.registration == row and offer.catalog == catalog)
    with checked(package, row) as snapshot:
        return snapshot


def remove(catalog, row, approved):
    """Re-resolve the exact product after consent. Never retry a dispatch."""
    package = match(row)
    if package is None or type(approved) is not Approval or approved.registration_id != row.id:
        return "blocked", None
    try:
        if not _idle():
            return "busy", None
        session = products.ManualProductSession()
        offer = session.prepare(row.id)
        need(offer.catalog == catalog and offer.registration == row)
        with checked(package, row) as snapshot:
            need(snapshot == approved and session.recheck(offer))
            _registration(package, row)
            handle = _launch(package.exe)
    except OSError as exc:
        return ("cancelled" if getattr(exc, "winerror", None) == 1223 else "blocked"), None
    except (ValueError, subprocess.SubprocessError):
        return "blocked", None
    if not handle:
        return "unknown", None
    code = _wait(handle)
    return session.observe(offer).status, code
