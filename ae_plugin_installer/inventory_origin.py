"""Conservative DISPLAY-ONLY origin hints for the inventory.

Never installs, loads plugins, follows a manifest's executable references, reads
user scripts or grants ownership/removal authority. VERSIONINFO and PiPL are
self-reported metadata, not signatures. No evidence here proves an installed
file was shipped by Adobe: every non-unknown default hint is only probable.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import ctypes
from ctypes import wintypes
import os
import re
import stat
import struct
from time import monotonic

from . import ae_effect_state as aes


ADOBE_EFFECTS = "https://helpx.adobe.com/after-effects/desktop/apply-effects-and-animation-presets/effects-and-animation-presets/effect-list.html"
ADOBE_BUNDLED = "https://helpx.adobe.com/in/after-effects/desktop/apply-effects-and-animation-presets/effects-and-animation-presets/effects-animation-presets-overview.html"
BORIS_MOCHA = "https://borisfx.com/products/mocha-ae-cc-mocha-for-after-effects/"
CYCORE_LIST = "https://www.cycorefx.com/popups/pluginlist.html"
ADOBE_LIBRARIES = "https://helpx.adobe.com/after-effects/desktop/work-with-other-applications/work-with-creative-cloud-libraries/creative-cloud-libraries.html"
ADOBE_CEP = "https://github.com/adobe-cep/getting-started-guides"
PHYSARUM_VENDOR = "https://www.youtube.com/watch?v=Mz5AvPLZvq4"  # aescripts + aeplugins
FNORD = "https://www.fnord.com/"


@dataclass(frozen=True)
class Hint:
    display_origin: str = "unknown"
    origin_evidence: tuple[str, ...] = ()
    origin_confidence: str = "unknown"


UNKNOWN = Hint()


def probable(origin, *evidence):
    return Hint(origin, tuple(evidence), "probable")


@dataclass(frozen=True)
class Version:
    company: str = ""
    product: str = ""
    original: str = ""
    version: str = ""


_ADOBE_COMPANIES = {"adobe", "adobe inc.", "adobe systems incorporated", "adobe systems inc."}
_VERSION = re.compile(r"[0-9]{1,6}(?:[.][0-9]{1,6}){1,3}")
_HOST_PRODUCT = re.compile(r"adobe after effects (20[0-9]{2})", re.I)
_FIELDS = {"CompanyName": "company", "ProductName": "product", "OriginalFilename": "original", "FileVersion": "version"}
# Fixed limits; missing/error/budget/cancel => unknown, never affects scan completion.
_VERSION_BUFFER = 256 * 1024
_VERSION_FILE = 128 * 1024 * 1024
_VERSION_CALLS = 768
_PIPL_TOTAL = 96 * 1024 * 1024
_PIPL_FILE = 40 * 1024 * 1024  # selected mocha shape is ~30 MB; never all plugin bodies
_PIPL_CALLS = 112
_TIME_LIMIT = 12.0


def _version_api():
    """OS resource data only; load the Windows system library, not the plugin."""
    lib = ctypes.WinDLL("version.dll", winmode=0x800)
    size = lib.GetFileVersionInfoSizeW
    size.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    size.restype = wintypes.DWORD
    info = lib.GetFileVersionInfoW
    info.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    info.restype = wintypes.BOOL
    query = lib.VerQueryValueW
    query.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p),
                      ctypes.POINTER(wintypes.UINT)]
    query.restype = wintypes.BOOL
    return size, info, query


def read_version(path, api, *, product_version=False):
    """Bound Windows VERSIONINFO translation/strings; reject inconsistent locales."""
    size_fn, info, query = api
    unused = wintypes.DWORD()
    size = size_fn(str(path), ctypes.byref(unused))
    if not 0 < size <= _VERSION_BUFFER:
        return None
    data = ctypes.create_string_buffer(size)
    if not info(str(path), 0, size, data):
        return None
    base = ctypes.addressof(data)

    def get(sub, unit=1, limit=None):
        p = ctypes.c_void_p()
        n = wintypes.UINT()
        if not query(data, sub, ctypes.byref(p), ctypes.byref(n)):
            return None
        length = n.value * unit
        if not p.value or not 0 < length or length > size or (limit is not None and length > limit):
            raise ValueError("invalid VERSIONINFO span")
        if not base <= p.value <= base + size - length:
            raise ValueError("foreign VERSIONINFO pointer")
        return ctypes.string_at(p.value, length)

    langs = get(r"\VarFileInfo\Translation", limit=64)
    if not langs or len(langs) % 4:
        return None
    fields = dict(_FIELDS)
    if product_version:
        fields["ProductVersion"] = fields.pop("FileVersion")
    values = {key: set() for key in fields}
    for lang, page in set(struct.iter_unpack("<HH", langs)):
        for field in values:
            data_bytes = get(f"\\StringFileInfo\\{lang:04x}{page:04x}\\{field}", 2, limit=514)
            if data_bytes is None:
                continue
            value = data_bytes.decode("utf-16-le")
            if not value.endswith("\0") or "\0" in value[:-1]:
                return None
            value = value[:-1].strip()
            if any(ord(c) < 32 for c in value) or len(value) > 256:
                return None
            if value:
                values[field].add(value)
    if any(len(v) > 1 for v in values.values()):
        return None
    return Version(**{fields[k]: next(iter(v), "") for k, v in values.items()})


def _version_tuple(value):
    return tuple(map(int, value.split("."))) if _VERSION.fullmatch(value) else ()


def _host_year(host):
    if host is None or host.company.casefold() not in _ADOBE_COMPANIES:
        return None
    if host.original.casefold() != "afterfx.exe" or not _version_tuple(host.version):
        return None
    m = _HOST_PRODUCT.fullmatch(host.product)
    return m.group(1) if m else None


# Manufacturer/version information is untrusted metadata. These known standalone
# vendor families need both their exact inventory grouping AND corroborating
# non-Adobe company/product/original-filename resource metadata.
_VENDOR_COMPANIES = {
    "BCC": {"boris fx", "boris fx inc.", "boris fx, inc.", "boris fx, inc"},
    "Sapphire": {"boris fx", "boris fx inc.", "boris fx, inc.", "boris fx, inc", "genarts", "genarts, inc."},
    "Red Giant": {"red giant", "red giant software", "red giant, llc", "maxon", "maxon computer gmbh",
                  "maxon computer, inc.", "maxon computer inc."},
    "RE:Vision": {"re:vision effects", "re:vision effects, inc.", "re:vision effects inc.", "revision effects"},
}


# Exact vendor-published CC effect names, not an arbitrary "CC " prefix.
_CYCORE_NAMES = frozenset("CC " + s for s in (
    "Cross Blur", "Radial Blur", "Radial Fast Blur", "Vector Blur", "Composite",
    "Color Neutralizer", "Color Offset", "Kernel", "Toner", "Bend It", "Bender",
    "Blobbylize", "Flo Motion", "Griddler", "Lens", "Page Turn", "Power Pin",
    "Ripple Pulse", "Slant", "Smear", "Split", "Split 2", "Tiler", "Glue Gun",
    "Light Burst 2.5", "Light Rays", "Light Sweep", "Threads", "Simple Wire Removal",
    "Cylinder", "Environment", "Sphere", "Spotlight", "Ball Action", "Bubbles", "Drizzle",
    "Hair", "Mr. Mercury", "Particle Systems II", "Particle World", "Pixel Polly", "Rain",
    "Rainfall", "Scatterize", "Snow", "Snowfall", "Star Burst", "Block Load", "Burn Film",
    "Glass", "HexTile", "Kaleida", "Mr. Smoothie", "Plastic", "Repetile", "Threshold",
    "Threshold RGB", "Vignette", "Force Motion Blur", "Time Blend", "Time Blend FX",
    "Wide Time", "Glass Wipe", "Grid Wipe", "Image Wipe", "Jaws", "Light Wipe",
    "Line Sweep", "Radial Scale Wipe", "Scale Wipe", "Twister", "Warpomatic", "Overbrights"
))
_MOCHA = {
    ("effects", "mochaae", "mochaae.bundle", "contents", "win64", "mochaae.aex"): "mochaAECC",
    ("effects", "mochaae", "mochashape4ae_adobe.aex"): "ISL MochaShapeImporter",
}
_MOCHA_AEGP = ("effects", "mochaae", "mochaae aegp.bundle", "contents", "win64", "mochaaeaegp.aex")
# Actual AE 26.3 component spells both product and bundle without a space.
_MOCHA_AEGP = ("effects", "mochaae", "mochaaeaegp.bundle", "contents", "win64", "mochaaeaegp.aex")
_KEYLIGHT = ("effects", "keylight", "keylightpro.aex")
_PROEXR = ("format", "openexr.aex")
_LIB_DIR = re.compile(r"CC_LIBRARIES_PANEL_EXTENSION_([0-9]+)_([0-9]+)_([0-9]+)", re.I)
_LIB_ID = "com.adobe.DesignLibraries.angular.2015.1"


def _parts(row):
    return tuple(p.casefold() for p in row.relative.parts)


def _pipl_candidate(row, exact_host):
    rel = _parts(row)
    if row.kind != "aex":
        return False
    if rel[-1:] == ("physarum.aex",):
        return True
    return exact_host and (rel in _MOCHA or rel == _MOCHA_AEGP or rel == _KEYLIGHT or
                           (len(rel) == 3 and rel[:2] == ("effects", "cycorefxhd")))


def _aegp_name(data):
    """Only recognize this exact non-effect PiPL component. No general AEGP loader."""
    limits = aes.Limits()
    names = set()
    for _rid, _lang, _machine, blob in aes._pe_resources(data, limits):
        if blob[:6] != b"\x01\x00\x00\x00\x00\x00" or len(blob) < 10:
            return False
        count = struct.unpack_from("<I", blob, 6)[0]
        if not 0 < count <= limits.properties:
            return False
        pos, fields = 10, {}
        for _ in range(count):
            if pos + 16 > len(blob):
                return False
            vendor, key, _, length = struct.unpack_from("<4s4sII", blob, pos)
            pos += 16
            stop = pos + ((length + 3) & ~3)
            if stop > len(blob):
                return False
            if vendor == b"MIB8" and key in (b"dnik", b"eman"):
                if key in fields:
                    return False
                fields[key] = blob[pos:pos + length]
            pos = stop
        if pos != len(blob) or fields.get(b"dnik") != b"xgEA":
            return False
        label = fields.get(b"eman", b"")
        if not label or label[0] != 11 or label[1:12] != b"mochaAEAEGP" or any(label[12:]):
            return False
        names.add("mochaAEAEGP")
    return names == {"mochaAEAEGP"}


def classify(row, *, exact_host=False, host=None, version=None, effects=(), aegp=False,
             common_cep=False):
    """Pure display evidence classification; never consult owner/product_id/mutation."""
    rel = _parts(row)
    if row.kind == "cep":
        m = row.manifest
        folder = _LIB_DIR.fullmatch(row.relative.name)
        if (common_cep and len(rel) == 1 and folder is not None and m is not None
                and m.bundle_id == _LIB_ID and m.version == ".".join(folder.groups())
                and "AEFT" in m.declared_hosts):
            return probable("adobe_builtin",
                            "CC Libraries: совпали расположение общей CEP-панели, идентификатор пакета и версия.",
                            "В манифесте указан AEFT. Это метаданные пакета, не подтверждение его подлинности.",
                            ADOBE_LIBRARIES, ADOBE_CEP)
        return UNKNOWN
    if row.kind not in {"aex", "prm", "ofx"}:
        # Presets, JSX, ScriptUI/startup may mix original Adobe and user-installed
        # assets; location is not proof and no script/preset bytes are read here.
        return UNKNOWN
    if row.kind == "aex":
        names = frozenset(effects)
        if rel[-1:] == ("physarum.aex",) and names == {"ADBE Phisarium"}:
            return probable("third_party",
                            "Physarum: совпали имя файла и статический PiPL match name ADBE Phisarium.",
                            "Префикс ADBE задан разработчиком; подтверждение названия продукта на странице aescripts.", PHYSARUM_VENDOR)
        if exact_host:
            if rel in _MOCHA and names == {_MOCHA[rel]}:
                return probable("bundled_third_party",
                                "Mocha AE: документация Boris FX, точное расположение в AE и PiPL совпадают.",
                                BORIS_MOCHA, ADOBE_BUNDLED)
            if rel == _MOCHA_AEGP and aegp:
                return probable("bundled_third_party",
                                "Компонент Mocha AE: совпали расположение в AE, тип и имя в PiPL AEGP.",
                                BORIS_MOCHA)
            if rel == _KEYLIGHT and names == {"Keylight 906"}:
                return probable("bundled_third_party",
                                "Keylight: документация Adobe о комплекте AE, расположение и PiPL совпадают.",
                                ADOBE_BUNDLED)
            if len(rel) == 3 and rel[:2] == ("effects", "cycorefxhd") and names and names <= _CYCORE_NAMES:
                return probable("bundled_third_party",
                                "CycoreFXHD: расположение в AE и имена PiPL совпадают со списком разработчика.",
                                CYCORE_LIST, ADOBE_BUNDLED)
            if rel == _PROEXR and version is not None and version.product.casefold() == "proexr" and _version_tuple(version.version):
                return probable("bundled_third_party",
                                "ProEXR: совпали расположение модуля OpenEXR и название/версия из VERSIONINFO.", FNORD, ADOBE_BUNDLED)
        if _pipl_candidate(row, exact_host):
            return UNKNOWN
    if version is None:
        return UNKNOWN
    if (exact_host and (year := _host_year(host)) is not None and
            version.company.casefold() in _ADOBE_COMPANIES and
            version.product.casefold() in {f"adobe dva {year}", host.product.casefold()} and
            _version_tuple(version.version)[:2] == _version_tuple(host.version)[:2] and
            version.original.casefold() == row.relative.name.casefold()):
        return probable("adobe_builtin",
                        "Adobe VERSIONINFO: совпали компания, продукт/год, исходное имя файла и major/minor версии AE.",
                        f"AE: {host.product} {host.version}; модуль: {version.product} {version.version}.",
                        "Ресурс версии не подтверждает подпись или происхождение установки.",
                        ADOBE_EFFECTS)
    if (row.group and version.company.casefold() in _VENDOR_COMPANIES.get(row.group[0], set()) and
            version.product and _version_tuple(version.version) and
            version.original.casefold() == row.relative.name.casefold()):
        return probable("third_party",
                        f"Группа {row.group[0]} согласуется с компанией, продуктом и именем файла в VERSIONINFO.",
                        "Метаданные файла не подтверждают принадлежность установки.")
    return UNKNOWN


class Classifier:
    """Scan-local budget and identity checks. No extra traversal or persistent cache."""

    def __init__(self, selection, checked, identity, stopped, *, version_reader=None):
        self._hosts = frozenset(selection.ae_hosts)
        self._checked = checked
        self._identity = identity
        self._stopped = stopped
        self._remaining_versions = _VERSION_CALLS
        self._remaining_pipl = _PIPL_CALLS
        self._remaining_bytes = _PIPL_TOTAL
        self._deadline = monotonic() + _TIME_LIMIT
        self._host_cache = {}
        self._reader = version_reader
        self._api = None
        self._cep_roots = frozenset(
            Path(value) / "Adobe" / "CEP" / "extensions"
            for variable in ("CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432")
            if (value := os.environ.get(variable))
        )

    def _time(self):
        return not self._stopped() and monotonic() < self._deadline

    @staticmethod
    def _revision(st):
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    def _check(self, path, physical=None):
        st = self._checked(path)
        if (not stat.S_ISREG(st.st_mode) or not st.st_dev or not st.st_ino or
                (physical is not None and self._identity(path, st) != ("file_id", physical))):
            raise ValueError("not a current file")
        return st

    def _version(self, path, physical=None):
        if not self._time() or self._remaining_versions <= 0:
            return None
        if self._reader is None and os.name != "nt":
            return None
        self._remaining_versions -= 1
        try:
            st = self._check(path, physical)
            if not 0 < st.st_size <= _VERSION_FILE:
                return None
            if self._reader is not None:
                value = self._reader(path)
            else:
                if self._api is None:
                    self._api = _version_api()
                value = read_version(path, self._api)
            if not self._time() or self._revision(self._check(path, physical)) != self._revision(st):
                return None
            return value
        except (OSError, ValueError, UnicodeError, AttributeError, ctypes.ArgumentError, TypeError):
            return None

    def _pipl(self, row, exact_host):
        """Read only explicitly named candidates under a hard per-scan byte budget."""
        if not _pipl_candidate(row, exact_host) or not self._time() or self._remaining_pipl <= 0:
            return (), False
        self._remaining_pipl -= 1
        try:
            st = self._check(row.location, row.physical_id)
            if not 0 < st.st_size <= min(_PIPL_FILE, self._remaining_bytes):
                return (), False
            self._remaining_bytes -= st.st_size
            with row.location.open("rb") as f:
                opened = os.fstat(f.fileno())
                # Match physical identity/size/mtime before reading; ctime can
                # differ across Windows handle and path, compare within each API.
                if self._revision(st)[:4] != self._revision(opened)[:4]:
                    return (), False
                data = f.read(st.st_size + 1)
                if self._revision(opened) != self._revision(os.fstat(f.fileno())):
                    return (), False
            if len(data) != st.st_size or self._revision(self._check(row.location, row.physical_id)) != self._revision(st):
                return (), False
            if not self._time():
                return (), False
            if _parts(row) == _MOCHA_AEGP:
                return (), _aegp_name(data)
            result = aes.inspect_aex(data, file_identity=row.physical_id)
            return tuple(e.match_name for e in result.effects), False
        except (OSError, ValueError, UnicodeError, struct.error, aes._Unsupported):
            return (), False

    def __call__(self, row):
        if row.identity_kind != "file_id" or not self._time():
            return UNKNOWN
        exact_host = (row.root.kind == "ae_plugins" and row.root.host in self._hosts and
                      row.root.path == row.root.host / "Support Files" / "Plug-ins")
        if row.kind == "cep":
            common = row.root.kind in {"cep_x64", "cep_x86"} and row.root.path in self._cep_roots
            return classify(row, common_cep=common)
        if row.kind not in {"aex", "prm", "ofx"}:
            return UNKNOWN
        host_info = None
        if exact_host:
            if row.root.host not in self._host_cache:
                self._host_cache[row.root.host] = self._version(row.root.host / "Support Files" / "AfterFX.exe")
            host_info = self._host_cache[row.root.host]
            # Do not treat caller-supplied AE root as packaging evidence without
            # an actual compatible Adobe host VERSIONINFO observation.
            exact_host = _host_year(host_info) is not None
        effects, aegp = self._pipl(row, exact_host)
        hint = classify(row, exact_host=exact_host, host=host_info, effects=effects, aegp=aegp)
        if hint != UNKNOWN:
            return hint
        # Limit extra OS metadata to plausible native candidates. Never inspect script files.
        version = self._version(row.location, row.physical_id) if exact_host or row.group else None
        return classify(row, exact_host=exact_host, host=host_info, version=version)
