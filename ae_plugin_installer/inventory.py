"""PI-04: a read-only inventory, not an installation ledger or removal planner.

scan() only visits explicitly supplied roots. submit_scan() runs that same entry
point in a caller-owned executor. No registry, AE profile, discovery, hashing or
plugin loading on import. Rows describe observations; no row grants write access.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
import ctypes
import hashlib
import os
import re
from pathlib import Path
import stat
from uuid import uuid4
from xml.parsers import expat

from . import core, inventory_origin


_TYPES = {
    "ae_plugins": {".aex", ".prm", ".blaceplugin"},
    "mediacore": {".aex", ".prm", ".blaceplugin"},
    "scripts": {".jsx", ".jsxbin", ".js"},
    "scriptui": {".jsx", ".jsxbin", ".js"},
    "startup": {".jsx", ".jsxbin", ".js"},
    "presets": {".ffx"},
    "ofx": {".ofx"},
}
_CEP = {"cep_x86", "cep_x64", "cep_user"}
_MANIFEST_LIMIT = 1024 * 1024


def _windows_local_drive(drive):
    """Only local disk device mappings. Query the local DOS namespace, not a UNC target."""
    if not re.fullmatch(r"[A-Za-z]:", drive):
        return False
    try:
        buf = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.QueryDosDeviceW(drive, buf, len(buf))
        # Reject network mappings, SUBST, unrecognised devices and lookup failures.
        return bool(length and re.fullmatch(r"\\Device\\HarddiskVolume\d+", buf.value, re.I))
    except (OSError, AttributeError):
        return False


def _absolute(path):
    p = Path(path)
    if not p.is_absolute() or p == Path(p.anchor) or ".." in p.parts:
        raise ValueError("expected an explicit absolute directory or file below the volume root")
    if os.name == "nt":
        parts = p.parts[1:]
        if (not re.fullmatch(r"[A-Za-z]:", p.drive)
                or any(any(ord(ch) < 32 or ch in '<>:"|?*' for ch in part)
                       or part.endswith((" ", ".")) or Path(part).is_reserved() for part in parts)
                or not _windows_local_drive(p.drive)):
            raise ValueError("non-local, special or unverified Windows scope")
    return p


def _sortpath(path):
    s = str(path)
    return (s.casefold(), s)


@dataclass(frozen=True)
class ScanRoot:
    kind: str
    path: Path
    host: Path | None = None  # verified host install when collected from AE
    sid: str | None = None   # supplied by caller; never inferred

    def __post_init__(self):
        if self.kind not in _TYPES and self.kind not in _CEP:
            raise ValueError(f"unsupported scope: {self.kind}")
        object.__setattr__(self, "path", _absolute(self.path))
        if self.host is not None:
            object.__setattr__(self, "host", _absolute(self.host))

    @property
    def shared(self):
        return self.kind in {"mediacore", "ofx"} | _CEP


@dataclass(frozen=True)
class Issue:
    code: str
    path: Path
    source: str = "filesystem"


@dataclass(frozen=True)
class RootReport:
    root: ScanRoot
    status: str


@dataclass(frozen=True)
class Roots:
    roots: tuple[ScanRoot, ...]
    ae_hosts: tuple[Path, ...] = ()
    issues: tuple[Issue, ...] = ()


class _Reparse(OSError):
    pass


def _plain(st):
    if (stat.S_ISLNK(st.st_mode) or
            getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise _Reparse("reparse")
    return st


def _checked(path):
    """Check ancestors before looking inside a root/CEP manifest path."""
    _absolute(path)
    for parent in reversed(path.parents):
        _plain(parent.lstat())
    return _plain(path.lstat())


def collect_roots(ae_installs=(), *, mediacore=None, ofx=None, cep_x86=None,
                  cep_x64=None, cep_user=None, user_sid=None) -> Roots:
    """Resolve explicit shared paths and AE candidates (including custom installs).

    A Windows caller may supply core.find_ae_installs() as candidates. This entry
    point does not look up register values, enumerate profiles or infer a SID.
    """
    roots, hosts, issues = [], set(), []
    for candidate in ae_installs:
        try:
            path = _absolute(candidate)
        except ValueError:
            issues.append(Issue("nonlocal_scope", Path(candidate)))
            continue
        host = path.parent if path.name.casefold() == "support files" else path
        try:
            exe = host / "Support Files" / "AfterFX.exe"
            if not stat.S_ISREG(_checked(exe).st_mode) or core.ae_install_root(path) != host:
                issues.append(Issue("ae_not_verified", path))
                continue
        except FileNotFoundError:
            issues.append(Issue("ae_not_verified", path))
            continue
        except (OSError, ValueError) as exc:
            issues.append(Issue("reparse" if isinstance(exc, _Reparse) else "ae_unavailable", path))
            continue
        if host in hosts:
            continue
        hosts.add(host)
        sf = exe.parent
        for kind, relative in (("ae_plugins", "Plug-ins"), ("scripts", "Scripts"),
                               ("scriptui", "Scripts/ScriptUI Panels"),
                               ("startup", "Scripts/Startup"), ("presets", "Presets")):
            roots.append(ScanRoot(kind, sf / relative, host))
    for k, p in (("mediacore", mediacore), ("ofx", ofx), ("cep_x86", cep_x86),
                 ("cep_x64", cep_x64), ("cep_user", cep_user)):
        if p is not None:
            try:
                roots.append(ScanRoot(k, p, sid=user_sid if k == "cep_user" else None))
            except ValueError:
                issues.append(Issue("nonlocal_scope", Path(p)))
    return Roots(tuple(roots), tuple(sorted(hosts, key=_sortpath)), tuple(issues))


@dataclass(frozen=True)
class Manifest:
    bundle_id: str
    version: str
    schema_version: str
    declared_hosts: tuple[str, ...]  # declaration, not a list of hosts that loaded it
    source: str = "CSXS/manifest.xml"


@dataclass(frozen=True)
class EffectFact:
    match_name: str
    state: str = "unknown"

    def __post_init__(self):
        if not self.match_name or self.state not in {"enabled", "disabled", "unknown"}:
            raise ValueError("invalid native effect observation")


@dataclass(frozen=True)
class EffectCatalog:
    """Explicit PI-12 adapter input. No matching by filenames or display names."""
    path: Path
    physical_id: str
    host_build: str
    profile: str
    source: str
    complete: bool
    effects: tuple[EffectFact, ...]
    sha256: str | None = None  # digest of the exact binary witnessed by the source

    def __post_init__(self):
        object.__setattr__(self, "path", _absolute(self.path))
        if not (self.host_build and self.profile and self.source):
            raise ValueError("native evidence requires a host build, profile and source")


@dataclass(frozen=True)
class LogicalEffect:
    match_name: str
    state: str
    host_build: str
    profile: str
    sources: tuple[str, ...]


@dataclass(frozen=True)
class InventoryEntry:
    root: ScanRoot
    relative: Path
    kind: str
    physical_id: str
    identity_kind: str
    group: tuple[str, ...]
    group_evidence: str | None
    manifest: Manifest | None = None
    effects: tuple[LogicalEffect, ...] = ()
    effects_complete: bool = False
    native_status: str = "unknown"
    source: str = "filesystem"
    physical_presence: str = "present"
    product_id: str | None = None  # reserved for a separately proven product match
    owner: str | None = None
    # Read-only presentation only. Never interpreted as ownership or deletion eligibility.
    display_origin: str = "unknown"
    origin_evidence: tuple[str, ...] = ()
    origin_confidence: str = "unknown"

    @property
    def location(self):
        return self.root.path / self.relative


@dataclass(frozen=True)
class PhysicalResource:
    id: str                  # file_id or explicitly weaker display-path fallback
    identity_kind: str
    locations: tuple[Path, ...]


@dataclass(frozen=True)
class InventorySnapshot:
    revision: str
    ae_hosts: tuple[Path, ...]
    root_reports: tuple[RootReport, ...]
    entries: tuple[InventoryEntry, ...]
    resources: tuple[PhysicalResource, ...]
    issues: tuple[Issue, ...]
    cancelled: bool

    @property
    def complete(self):
        return not self.cancelled and not self.issues and all(
            r.status == "scanned" for r in self.root_reports)


def _identity(p, st):
    if st.st_dev and st.st_ino:
        return "file_id", f"fs:{st.st_dev:x}:{st.st_ino:x}"
    # Never use this key to unify distinct paths, authorize mutations or attach native data.
    return "path_only", "path:" + str(p)


_GROUPS = {
    "bcc": ("BCC",), "continuum": ("BCC",), "bcc continuum": ("BCC",),
    "sapphire": ("Sapphire",), "sapphire plug-ins": ("Sapphire",),
    "revision": ("RE:Vision",), "re:vision effects": ("RE:Vision",),
    "revisioneffects": ("RE:Vision",), "re-vision effects": ("RE:Vision",),
    "red giant": ("Red Giant",), "redgiant": ("Red Giant",),
}
for _label in ("Universe", "Trapcode", "Magic Bullet"):
    _grp = ("Red Giant", _label)
    for _name in (_label.lower(), "red giant " + _label.lower()):
        _GROUPS[_name] = _grp


# Exact catalogued folder patterns; a match only labels the view.
_REV = re.compile(r"(?:twixtor|deflicker|denoise|fieldskit|pvfeather|refill|reflex|regrade|"
                  r"relens|remap|rematch|rezup|rsmb|shadeshape|smoothkit|videogogh)\d+(?:ae|ofx)")
for _product_dir in ("magic bullet bez friend", "magic bullet colorista", "magic bullet cosmo",
                     "magic bullet denoiser", "magic bullet mojo", "magic bullet renoiser",
                     "mbfilm", "mblooks"):
    _GROUPS[_product_dir] = ("Red Giant", "Magic Bullet")


def _group(relative):
    # Use exact directory components, never an effect display name or a substring of a filename.
    hits = [(part, _GROUPS[part.casefold()]) for part in relative.parts[:-1]
            if part.casefold() in _GROUPS]
    hits.extend((p, ("RE:Vision",)) for p in relative.parts[:-1] if _REV.fullmatch(p.casefold()))
    if not hits:
        return (), None
    if len({g[0] for _, g in hits}) != 1 or len({g for _, g in hits if len(g) > 1}) > 1:
        return (), None  # ambiguous path
    label, group = max(hits, key=lambda hit: len(hit[1]))
    return group, "directory:" + label


class _ManifestError(ValueError):
    pass


def _manifest(path, before):
    """Parse bounded local data only; forbid DTDs and external entities."""
    if not stat.S_ISREG(before.st_mode) or before.st_size > _MANIFEST_LIMIT:
        raise _ManifestError("not a bounded regular file")
    # A file changed between enumeration and open: do not read its bytes.
    with path.open("rb") as handle:
        opened = os.fstat(handle.fileno())
        if not os.path.samestat(before, opened):
            raise _ManifestError("file changed")
        data = handle.read(_MANIFEST_LIMIT + 1)
    if len(data) > _MANIFEST_LIMIT:
        raise _ManifestError("oversize")
    parser = expat.ParserCreate(namespace_separator="}")
    stack, hosts, bundle = [], set(), {}
    def reject(*_):
        raise _ManifestError("DTD not supported")
    def start(name, attrs):
        element = name.rsplit("}", 1)[-1]
        stack.append(element)
        if len(stack) > 64:
            raise _ManifestError("nested manifest")
        if len(stack) == 1:
            if element != "ExtensionManifest":
                raise _ManifestError("wrong root element")
            bundle["id"] = attrs.get("ExtensionBundleId", "").strip()
            bundle["version"] = attrs.get("ExtensionBundleVersion", "").strip()
            bundle["schema"] = attrs.get("Version", "").strip()
        if stack == ["ExtensionManifest", "ExecutionEnvironment", "HostList", "Host"]:
            if name := attrs.get("Name", "").strip():
                hosts.add(name)
    parser.StartDoctypeDeclHandler = reject
    parser.ExternalEntityRefHandler = reject
    parser.StartElementHandler = start
    parser.EndElementHandler = lambda _: stack.pop()
    parser.Parse(data, True)
    if not all(bundle.values()) or not hosts:
        raise _ManifestError("missing required CEP metadata or host declarations")
    return Manifest(bundle["id"], bundle["version"], bundle["schema"], tuple(sorted(hosts)))


def _sortroot(root):
    return (_sortpath(root.path), root.kind, str(root.host or ""), root.sid or "")

def _windows_registry_candidates():
    """Read only local registry strings. Do not test candidate paths here."""
    import winreg
    found, issues = [], []
    queries = ((r"SOFTWARE\Adobe\After Effects", ("InstallPath",), True),
               (r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\AfterFX.exe",
                ("", "Path"), False))
    def read_key(key, names):
        for name in names:
            try:
                value, kind = winreg.QueryValueEx(key, name)
            except FileNotFoundError:
                continue
            if kind in {winreg.REG_SZ, winreg.REG_EXPAND_SZ} and isinstance(value, str) and value.strip():
                value = value.strip().strip('"')
                path = Path(os.path.expandvars(value) if kind == winreg.REG_EXPAND_SZ else value)
                found.append(path.parent if path.suffix.casefold() == ".exe" else path)
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            for keyname, names, children in queries:
                try:
                    with winreg.OpenKey(hive, keyname, 0, winreg.KEY_READ | view) as key:
                        read_key(key, names)
                        if children:
                            for i in range(winreg.QueryInfoKey(key)[0]):
                                child = winreg.EnumKey(key, i)
                                with winreg.OpenKey(key, child, 0, winreg.KEY_READ | view) as sub:
                                    read_key(sub, names)
                except FileNotFoundError:
                    continue
                except OSError:
                    issues.append(Issue("registry_unavailable", Path(keyname), "local_registry"))
    return found, issues


def windows_roots(*, ae_candidates=None, env=None, user_sid=None, registry_candidates=None) -> Roots:
    """Explicit local-only discovery. Supplying env or candidates disables real registry reads.

    ae_candidates replaces all discovery; registry_candidates is an inert list of raw strings
    or paths and still permits checking the validated, supplied ProgramFiles/Adobe directory.
    The core AE executable check is used *after* lexical and local-volume checks.
    """
    native = env is None and ae_candidates is None and registry_candidates is None
    env = os.environ if env is None else env
    common = Path(env.get("CommonProgramFiles", r"C:\Program Files\Common Files"))
    common32 = Path(env.get("CommonProgramFiles(x86)", r"C:\Program Files (x86)\Common Files"))
    program = Path(env.get("ProgramFiles", r"C:\Program Files"))
    appdata = env.get("APPDATA")
    issues = []
    if ae_candidates is None:
        candidates = []
        base = program / "Adobe"
        try:
            _checked(base)  # refuse UNC, mounted network drives and reparse points before scandir
            with os.scandir(base) as items:
                candidates.extend(base / item.name for item in items
                                  if item.name.casefold().startswith("adobe after effects"))
        except FileNotFoundError:
            pass
        except ValueError:
            issues.append(Issue("nonlocal_scope", base))
        except OSError as exc:
            issues.append(Issue("reparse" if isinstance(exc, _Reparse) else "ae_unavailable", base))
        if native and os.name == "nt":
            registered, reg_issues = _windows_registry_candidates()
            candidates.extend(registered)
            issues.extend(reg_issues)
        elif registry_candidates is not None:
            candidates.extend(registry_candidates)
    else:
        candidates = ae_candidates
    result = collect_roots(candidates, mediacore=program / "Adobe/Common/Plug-ins/7.0/MediaCore",
                           ofx=common / "OFX/Plugins", cep_x86=common32 / "Adobe/CEP/extensions",
                           cep_x64=common / "Adobe/CEP/extensions",
                           cep_user=Path(appdata) / "Adobe/CEP/extensions" if appdata else None,
                           user_sid=user_sid)
    return replace(result, issues=result.issues + tuple(issues))


def _mapped_revision(row, stopped):
    """Check bytes only for a native mapping that supplies a digest, never for all plugins."""
    path = row.location
    def revision(st):
        return (_identity(path, st), st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    try:
        before = _checked(path)
        if not stat.S_ISREG(before.st_mode) or _identity(path, before) != ("file_id", row.physical_id):
            return None
        token = revision(before)
        with path.open("rb") as f:
            fd_token = revision(os.fstat(f.fileno()))
            # st_ctime can differ for a hardlink path and a Windows file handle.
            # Check it within each API, compare their shared identity/size/mtime across APIs.
            if fd_token[:3] != token[:3]:
                return None
            digest = hashlib.sha256()
            while not stopped():
                chunk = f.read(1024 * 1024)
                if not chunk:
                    if revision(os.fstat(f.fileno())) == fd_token and revision(_checked(path)) == token:
                        return digest.hexdigest()
                    break
                digest.update(chunk)
    except (OSError, ValueError):
        pass
    return None


def _join_effects(row, catalogs):
    """Matched catalogs refer to this path AND physical identity. Preserve profiles."""
    by_effect = defaultdict(lambda: defaultdict(set))
    complete_lists = defaultdict(set)
    all_lists = defaultdict(set)
    for c in catalogs:
        scope = (c.host_build, c.profile)
        names = frozenset(f.match_name for f in c.effects)
        all_lists[scope].update(names)
        if c.complete:
            complete_lists[scope].add(names)
        for f in c.effects:
            by_effect[(*scope, f.match_name)][f.state].add(c.source)
    conflict = any(len(sets) != 1 or next(iter(sets)) != all_lists[scope]
                   for scope, sets in complete_lists.items())
    facts = []
    for (build, profile, name), states in sorted(by_effect.items()):
        known = states.keys() - {"unknown"}
        if len(known) > 1:
            conflict = True
        facts.append(LogicalEffect(name, next(iter(known)) if len(known) == 1 else "unknown",
                                   build, profile, tuple(sorted(set().union(*states.values())))))
    return (replace(row, effects=tuple(facts),
                    effects_complete=not conflict and set(all_lists) == set(complete_lists),
                    native_status="per_effect" if facts else "unknown"), conflict)


def _entry(root, path, st, kind, manifest=None):
    rel = path.relative_to(root.path)
    identity, key = _identity(path, st)
    group, evidence = _group(rel)
    return InventoryEntry(root, rel, kind, key, identity, group, evidence, manifest,
                          native_status="unknown" if kind == "aex" else "unavailable")


def _root_rows(root, stopped, issues, tick):
    """Yield a row per location. Unknown sidecars are not actionable inventory."""
    todo = [root.path]
    while todo and not stopped():
        directory = todo.pop()
        try:
            _checked(directory)
            with os.scandir(directory) as children:
                for child in children:
                    if stopped():
                        return
                    path = directory / child.name
                    tick()
                    try:
                        # Use Path.lstat, not DirEntry.stat: Windows DirEntry may omit file IDs.
                        st = _plain(path.lstat())
                        if stat.S_ISDIR(st.st_mode):
                            if root.kind in _CEP:
                                mpath = path / "CSXS/manifest.xml"
                                try:
                                    mst = _checked(mpath)
                                except FileNotFoundError:
                                    continue  # arbitrary directory, not a CEP bundle
                                try:
                                    manifest = _manifest(mpath, mst)
                                except (ValueError, LookupError, expat.ExpatError):
                                    issues.append(Issue("invalid_manifest", mpath))
                                    manifest = None
                                yield _entry(root, path, st, "cep", manifest)
                            elif not (root.kind == "scripts" and directory == root.path and
                                      child.name.casefold() in {"scriptui panels", "startup"}):
                                todo.append(path)
                        elif stat.S_ISREG(st.st_mode) and root.kind not in _CEP:
                            ext = path.suffix.casefold()
                            if ext in _TYPES[root.kind]:
                                yield _entry(root, path, st, ext[1:])
                    except (OSError, ValueError) as exc:
                        issues.append(Issue("reparse" if isinstance(exc, _Reparse)
                                            else "unavailable_entry", path))
        except OSError as exc:
            if isinstance(exc, _Reparse):
                code = "reparse"
            elif directory == root.path:
                code = "missing_root" if isinstance(exc, FileNotFoundError) else "unavailable_root"
            else:
                code = "unavailable_directory"
            issues.append(Issue(code, directory))


def scan(roots, *, sources=(), cancelled=None, progress=None) -> InventorySnapshot:
    """Observe roots. Supply native catalogs as inert observations, never as readers.

    Cancellation is cooperative: callback/progress run on the scanning thread. A
    cancelled result always carries cancelled=True; unvisited roots are marked.
    A missing root, unreadable subtree or unresolved source is never reported as
    a successful empty scan. Physical IDs are observations, not lifetime identities.
    """
    selection = roots if isinstance(roots, Roots) else Roots(tuple(roots))
    wanted = sorted(set(selection.roots), key=_sortroot)
    issues = list(selection.issues)
    reports, rows = [], []
    stopped = cancelled if cancelled is not None else lambda: False
    origins = inventory_origin.Classifier(selection, _checked, _identity, stopped)
    count = 0
    def tick():
        nonlocal count
        count += 1
        if progress is not None:
            progress(count)

    # Capture which inputs actually matched. Duplicate source rows need no extra I/O.
    catalogs = defaultdict(list)
    for i, catalog in enumerate(sources):
        if stopped():
            break
        catalogs[(catalog.path, catalog.physical_id)].append((i, catalog))
    matched = set()
    was_cancelled = stopped()
    for root in wanted:
        if was_cancelled or stopped():
            reports.append(RootReport(root, "not_scanned"))
            was_cancelled = True
            continue
        start = len(issues)
        for row in _root_rows(root, stopped, issues, tick):
            matches = (catalogs.get((row.location, row.physical_id), ())
                       if row.kind == "aex" and row.identity_kind == "file_id" else ())
            if matches:
                # File IDs can survive in-place replacement. A catalog from other bytes is stale.
                digest = (_mapped_revision(row, stopped) if any(isinstance(c.sha256, str)
                          and re.fullmatch(r"[0-9a-fA-F]{64}", c.sha256) for _, c in matches) else None)
                verified = []
                for i, c in matches:
                    matched.add(i)
                    if digest is not None and isinstance(c.sha256, str) and c.sha256.lower() == digest:
                        verified.append((i, c))
                    else:
                        issues.append(Issue("unverified_revision", row.location, c.source))
                matches = verified
            if matches:
                row, conflict = _join_effects(row, [c for _, c in matches])
                if conflict:
                    issues.append(Issue("conflicting_effects", row.location, "effect_catalog"))
            # Optional bounded metadata hints never change inventory completeness or ownership.
            try:
                hint = origins(row)
                row = replace(row, display_origin=hint.display_origin,
                              origin_evidence=hint.origin_evidence,
                              origin_confidence=hint.origin_confidence)
            except Exception:
                pass  # metadata unavailable => default unknown
            rows.append(row)
        was_cancelled |= stopped()
        missing_codes = {"missing_root", "unavailable_root", "reparse"}
        new = issues[start:]
        if was_cancelled:
            status = "cancelled"
        elif any(i.path == root.path and i.code in missing_codes for i in new):
            status = "unavailable"
        else:
            status = "partial" if new else "scanned"
        reports.append(RootReport(root, status))

    if not was_cancelled:
        for observations in catalogs.values():
            for i, catalog in observations:
                if i not in matched:
                    issues.append(Issue("unmatched_source", catalog.path, catalog.source))
    rows.sort(key=lambda r: (_sortroot(r.root), _sortpath(r.relative)))
    grouped = defaultdict(set)
    for row in rows:
        grouped[(row.physical_id, row.identity_kind)].add(row.location)
    resources = tuple(PhysicalResource(key, kind, tuple(sorted(paths, key=_sortpath)))
                      for (key, kind), paths in sorted(grouped.items()))
    return InventorySnapshot(uuid4().hex, selection.ae_hosts, tuple(reports), tuple(rows),
                             resources, tuple(sorted(set(issues), key=lambda i: (
                                 _sortpath(i.path), i.code, i.source))), bool(was_cancelled))


def submit_scan(executor, roots, **options):
    """Use the caller's executor so Pi controls thread lifetime and cancellation."""
    return executor.submit(scan, roots, **options)


@dataclass(frozen=True)
class GroupNode:
    """Read-only presentation node, not an installed product or a deletion unit."""
    label: str | None
    children: tuple[GroupNode, ...]
    entries: tuple[InventoryEntry, ...]


def presentation_tree(entries) -> GroupNode:
    """Build family -> subgroup -> rows. Ungrouped rows remain directly at root.

    Apply scope/host/filter to the input rows first. Group labels never unify
    instances, inferred owners or logical IDs across versions.
    """
    def build(label, rows, depth):
        children = defaultdict(list)
        direct = []
        for r in rows:
            if len(r.group) <= depth:
                direct.append(r)
            else:
                children[r.group[depth]].append(r)
        return GroupNode(label, tuple(build(k, children[k], depth + 1)
                                      for k in sorted(children, key=str.casefold)),
                         tuple(sorted(direct, key=lambda r: (
                             _sortpath(r.location), _sortroot(r.root)))))
    return build(None, entries, 0)

