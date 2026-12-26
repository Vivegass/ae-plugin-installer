"""PI-12/E1: explicit read-only refresh over independently verified local inputs.

There is deliberately no default OS provider. The port is an internal capability,
not a UI/IPC schema; making one safe for live Windows is separate work. This
module does not discover profiles itself, load code, write state or permit an
EffectBinding. No path, profile, historical digest or completeness claim comes
from GUI data. Caller-supplied inventory must be an actual current internal
scan, and authorization must enumerate and bind all candidate bytes in scope.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
from pathlib import Path, PureWindowsPath
import re
from typing import Protocol

from . import ae_effect_state as aes
from . import inventory as inv
from .receipts import FileProof


_BUILD = "26.3"
_SID = re.compile(r"S-1-5-21-(?:[1-9][0-9]{0,9}-){3}[1-9][0-9]{0,9}")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
_FILE_ID = re.compile(r"fs:[0-9a-f]{1,32}:[0-9a-f]{1,32}")
_SHA = re.compile(r"[0-9a-f]{64}")
_SHORT_NAME = re.compile(r"~[0-9]+(?:[.]|$)")
_SOURCE = "ae26.3_saved_pipl_refresh"
_MAX_FILES = 512
_MAX_AEX_BYTES = 512 * 1024 * 1024
_MAX_EFFECTS = 2048
_MAX_PREFS_WORK = 64 * 1024 * 1024
_LIMITS = aes.Limits()


class RefreshStatus(str, Enum):
    OBSERVED = "observed_saved_only"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Budgets:
    aex_files: int = _MAX_FILES
    total_aex_bytes: int = _MAX_AEX_BYTES  # Limit per pass; two read-only verification passes.
    effects: int = _MAX_EFFECTS
    prefs_work_bytes: int = _MAX_PREFS_WORK  # Effect count × prefs size (one parse per descriptor).

    def __post_init__(self):
        for value, maximum in (
            (self.aex_files, _MAX_FILES), (self.total_aex_bytes, _MAX_AEX_BYTES),
            (self.effects, _MAX_EFFECTS), (self.prefs_work_bytes, _MAX_PREFS_WORK),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("invalid bounded reader budget")


@dataclass(frozen=True)
class LocalContext:
    """Port-attested confirmed installed host and current token-owned profile.

    These are canonical local scopes, not environment overrides or arbitrary
    directory selections. The port independently binds the build/host executable,
    MediaCore root, the current Windows process/effective user token, profile
    owner and verified Known Folder from that same token.
    """
    host: Path
    build: str
    host_identity: str
    host_generation: str
    current_sid: str = field(repr=False)
    profile_sid: str = field(repr=False)
    profile_root: Path = field(repr=False)
    roaming_root: Path = field(repr=False)
    profile_identity: str
    profile_generation: str
    media_core_root: Path


@dataclass(frozen=True)
class AuthorizedAex:
    """One exact ID and pre-existing independent digest, from trusted selection."""
    physical_id: str
    sha256: str


@dataclass(frozen=True)
class FileWitness:
    """Port-attested canonical, local, plain *regular* file and ancestor chain."""
    path: Path = field(repr=False)
    physical_id: str
    generation: str
    size: int
    links: int
    local: bool
    reparse_free: bool
    canonical: bool


@dataclass(frozen=True)
class ReadBlob:
    witness: FileWitness
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class RootWitness:
    path: Path = field(repr=False)
    physical_id: str
    local: bool
    reparse_free: bool
    canonical: bool


@dataclass(frozen=True)
class AexMembership:
    """One fresh and complete metadata-only walk of both confirmed load roots."""
    context: LocalContext
    complete: bool
    roots: tuple[RootWitness, ...]
    files: tuple[FileWitness, ...]


class ReadPort(Protocol):
    """Privileged internal boundary. E1 supplies no live implementation.

    None means unknown. stat_file must establish local physical identity,
    exact canonical spelling and no aliases/reparse points across the entire
    chain before any contents can be read. read_file must revalidate that chain
    from trusted roots and pin and match a no-follow regular-file handle *before*
    reading any bytes; enforce the cap; and verify the same object and generation
    after the read. Both methods must enforce the supplied context, including
    current SID/profile identity, before touching the supplied path; a profile
    that changed since discovery is not a read authority. An lstat/open-only
    adapter is not a trusted Windows port. Never follow network paths, redirects,
    short aliases, hardlinks or a changed profile. File IDs must use the same normalized format as PI-04 on the same
    observation. current_inventory_revision must refer to the current
    internally retained InventorySnapshot, not echo a UI revision. That UUID
    does not establish current load-root membership. observe_aex_membership must
    independently walk current metadata in both exact confirmed roots on every
    invocation; do not cache it or reconstruct it from previously selected paths.
    Pin/verify root identities, scope, complete tree coverage and same-generation
    observations for the duration of a walk. Never open AEX data in this method.
    Unknown, partial, denied, redirected, race-affected or over-limit walks
    return None/complete=False. Plain irrelevant sidecars are outside the set;
    unproved possible effect modules (.prm/.blaceplugin) and uninspectable
    subtrees must not silently disappear. The native port must cap nonmatching
    entries and directories as well as max_files.
    """

    def current_context(self, host: Path) -> LocalContext | None: ...
    def current_inventory_revision(self) -> str | None: ...
    def observe_aex_membership(self, context: LocalContext, max_files: int) -> AexMembership | None: ...
    def stat_file(self, context: LocalContext, path: Path) -> FileWitness | None: ...
    def read_file(self, context: LocalContext, expected: FileWitness, limit: int) -> ReadBlob | None: ...


@dataclass(frozen=True)
class EffectObservation:
    descriptor: aes.EffectDescriptor
    saved: aes.SavedReading


@dataclass(frozen=True)
class BinaryObservation:
    """Independent data for a later PI-06 binding; not an EffectBinding or grant."""
    path: Path = field(repr=False)
    inventory_revision: str
    context: LocalContext
    binary: FileProof
    binary_generation: str
    prefs: FileProof
    prefs_generation: str
    membership_generation: str
    map_revision: str
    effects: tuple[EffectObservation, ...]

    def to_inventory_catalog(self) -> inv.EffectCatalog:
        """Attach identity conservatively; PI-04 states do not label saved vs active.

        The live UI must consume saved separately. A catalog with any unresolved
        effect never claims complete coverage. If a separate re-scan is used to
        attach it, this observation does not authorize an EffectBinding on the
        resulting new revision.
        """
        names = tuple(dict.fromkeys(effect.descriptor.match_name for effect in self.effects))
        return inv.EffectCatalog(
            self.path, self.binary.identity, self.context.build, self.context.current_sid,
            _SOURCE, bool(self.effects) and all(f.saved.evidence is not None for f in self.effects),
            tuple(inv.EffectFact(name, "unknown") for name in names), self.binary.sha256,
        )


@dataclass(frozen=True)
class RefreshResult:
    status: RefreshStatus
    reason: str
    binaries: tuple[BinaryObservation, ...] = ()


class _Unknown(Exception):
    """Only fixed diagnostic codes; never external paths or preference bytes."""


def _need(condition, reason):
    if not condition:
        raise _Unknown(reason)


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _same_path(left: Path, right: Path) -> bool:
    # WindowsPath compares case-insensitively; that is too weak for spelling evidence.
    return str(left) == str(right)


def _plain_absolute(path):
    if not isinstance(path, Path) or not path.is_absolute() or len(str(path)) > 1024:
        return False
    if path.drive:
        if re.fullmatch(r"[A-Za-z]:", path.drive) is None:
            return False  # UNC, extended namespaces and device names.
    elif path.anchor != "/":
        return False  # POSIX is used only by fixture adapters.
    return len(path.parts) > 1 and all(
        part not in (".", "..") and not part.endswith((" ", "."))
        and not PureWindowsPath(part).is_reserved() and _SHORT_NAME.search(part) is None
        and not any(ord(ch) < 32 or ch in '<>:"/\\|?*' for ch in part)
        for part in path.parts[1:]
    )


def _root_key(root: inv.ScanRoot):
    return (root.kind, str(root.path), str(root.host) if root.host is not None else None, root.sid)


def _ctx(port, host):
    context = port.current_context(host)
    _need(type(context) is LocalContext and context.build == _BUILD and _same_path(context.host, host)
          and all(_matches(_ID, part) for part in (context.host_identity, context.host_generation,
                                                  context.profile_identity, context.profile_generation))
          and _matches(_SID, context.current_sid) and context.profile_sid == context.current_sid,
          "unverified_host_or_profile")
    _need(_plain_absolute(context.host) and _plain_absolute(context.media_core_root)
          and _plain_absolute(context.profile_root), "unverified_local_scope")
    _need(_plain_absolute(context.roaming_root) and
          _same_path(context.roaming_root, context.profile_root / "AppData" / "Roaming"),
          "unverified_roaming_root")
    host_folded = str(context.host).casefold()
    shared_folded = str(context.media_core_root).casefold()
    profile_folded = str(context.profile_root).casefold()
    separator = "\\" if host.drive else "/"
    roots = (host_folded, shared_folded, profile_folded)
    _need(all(a != b and not a.startswith(b + separator) for i, a in enumerate(roots)
              for j, b in enumerate(roots) if i != j), "overlapping_local_scope")
    return context


def _same_context(current, expected):
    return type(current) is LocalContext and current == expected and all(
        _same_path(getattr(current, key), getattr(expected, key))
        for key in ("host", "profile_root", "roaming_root", "media_core_root")
    )


def _fresh(port, context, revision):
    _need(port.current_inventory_revision() == revision, "inventory_revision_changed")
    _need(_same_context(port.current_context(context.host), context), "context_changed_during_refresh")


def _authorized_rows(inventory, context, grants, budgets):
    plugin_root = context.host / "Support Files" / "Plug-ins"
    wanted = {("ae_plugins", str(plugin_root), str(context.host), None),
              ("mediacore", str(context.media_core_root), None, None)}
    reports = [_root_key(report.root) for report in inventory.root_reports
               if report.root.kind == "mediacore" or (report.root.kind == "ae_plugins"
                   and report.root.host is not None and _same_path(report.root.host, context.host))]
    _need(len(reports) == len(wanted) and set(reports) == wanted, "unverified_inventory_roots")
    scoped = tuple(row for row in inventory.entries if _root_key(row.root) in wanted)
    _need(not any(row.kind in ("prm", "blaceplugin") or row.location.suffix.casefold() in
                  (".prm", ".blaceplugin") for row in scoped), "unsupported_module_coverage")
    selected = tuple(row for row in scoped if row.kind == "aex" or row.location.suffix.casefold() == ".aex")
    _need(0 < len(selected) <= budgets.aex_files, "aex_file_limit")
    _need(type(grants) is tuple and len(grants) <= budgets.aex_files, "invalid_authorization_set")
    by_id = {}
    for grant in grants:
        _need(type(grant) is AuthorizedAex and _matches(_FILE_ID, grant.physical_id)
              and _matches(_SHA, grant.sha256) and grant.physical_id not in by_id,
              "invalid_authorization_set")
        by_id[grant.physical_id] = grant.sha256

    resources = {}
    for resource in inventory.resources:
        resources.setdefault(resource.id, []).append(resource)
    seen, seen_paths = set(), set()
    for row in selected:
        path = row.location
        _need(row.kind == "aex" and row.identity_kind == "file_id"
              and row.physical_presence == "present" and _matches(_FILE_ID, row.physical_id)
              and _plain_absolute(path) and not row.relative.is_absolute()
              and path.suffix.casefold() == ".aex", "unsafe_inventory_entry")
        matches = resources.get(row.physical_id, ())
        folded = str(path).casefold()
        _need(row.physical_id not in seen and folded not in seen_paths
              and len(matches) == 1 and matches[0].identity_kind == "file_id"
              and len(matches[0].locations) == 1 and _same_path(matches[0].locations[0], path),
              "unverified_physical_resource")
        seen.add(row.physical_id)
        seen_paths.add(folded)
    _need(seen == set(by_id), "authorization_set_incomplete")
    return tuple((row, by_id[row.physical_id]) for row in selected)


def _safe_witness(f, limit):
    return (type(f) is FileWitness and _plain_absolute(f.path)
            and _matches(_FILE_ID, f.physical_id) and _matches(_ID, f.generation)
            and type(f.size) is int and 0 < f.size <= limit
            and type(f.links) is int and f.links == 1
            and f.local is True and f.reparse_free is True and f.canonical is True)


def _stat(port, context, path, limit, required_id=None):
    f = port.stat_file(context, path)
    _need(_safe_witness(f, limit) and _same_path(f.path, path)
          and (required_id is None or f.physical_id == required_id), "unverified_source_file")
    return f


def _membership(port, context, rows, limit):
    """Match actual load-root membership to the authorized paths/identities.

    Membership reads metadata only. Content is never opened for a new path,
    and the two bounded content sweeps separately check each authorized SHA.
    """
    observed = port.observe_aex_membership(context, limit)
    _need(type(observed) is AexMembership and observed.complete is True
          and _same_context(observed.context, context) and type(observed.roots) is tuple
          and len(observed.roots) == 2 and type(observed.files) is tuple
          and len(observed.files) <= limit, "unverified_aex_membership")
    roots = {}
    root_ids = set()
    for root in observed.roots:
        _need(type(root) is RootWitness and _plain_absolute(root.path)
              and _matches(_FILE_ID, root.physical_id) and root.physical_id not in root_ids
              and root.local is True and root.reparse_free is True and root.canonical is True,
              "unverified_aex_membership")
        roots[str(root.path)] = root.physical_id
        root_ids.add(root.physical_id)
    _need(set(roots) == {str(context.host / "Support Files" / "Plug-ins"), str(context.media_core_root)},
          "unverified_aex_membership")

    expected = {str(row.location): (row.physical_id, digest) for row, digest in rows}
    files, seen = {}, set()
    for witness in observed.files:
        _need(_safe_witness(witness, _LIMITS.pe_bytes), "unverified_source_file")
        path = str(witness.path)
        _need(path in expected and path not in files and witness.physical_id not in seen
              and witness.physical_id not in root_ids and witness.physical_id == expected[path][0],
              "aex_membership_changed")
        files[path] = witness
        seen.add(witness.physical_id)
    _need(files.keys() == expected.keys(), "aex_membership_changed")

    # Exact spellings, live object generations and approved content SHA are all scoped
    # to the root identities. No stale inventory revision masquerades as a walk token.
    identity = sha256()
    for path, physical_id in sorted(roots.items()):
        identity.update(b"root\0" + f"{path}\0{physical_id}\0".encode("utf-8"))
    for path, witness in sorted(files.items()):
        identity.update(b"file\0" + "\0".join((
            path, witness.physical_id, witness.generation, str(witness.size), expected[path][1], "",
        )).encode("utf-8"))
    return identity.hexdigest(), files


def _read(port, context, expected, limit):
    block = port.read_file(context, expected, limit)
    _need(type(block) is ReadBlob and type(block.witness) is FileWitness and block.witness == expected
          and _same_path(block.witness.path, expected.path)
          and type(block.data) is bytes and len(block.data) == expected.size <= limit,
          "unverified_file_read")
    return block.data


def _still_same(port, context, witness, limit):
    after = _stat(port, context, witness.path, limit, witness.physical_id)
    _need(after == witness, "source_changed_during_refresh")
    return after


def _refreshed(port, context, witness, digest, limit):
    after = _still_same(port, context, witness, limit)
    _need(sha256(_read(port, context, after, limit)).hexdigest() == digest,
          "source_changed_during_refresh")


def _map_revision(revision, context, membership_generation, sources):
    values = (revision, context.build, context.host_identity, context.host_generation,
              context.current_sid, context.profile_identity, context.profile_generation, membership_generation,
              *(value for w, d in sources for value in (w.physical_id, w.generation, d)))
    return sha256("\0".join(values).encode("ascii")).hexdigest()


def refresh_effects(inventory: inv.InventorySnapshot, host: Path, authorized: tuple[AuthorizedAex, ...],
                    *, port: ReadPort | None = None, budgets: Budgets = Budgets()) -> RefreshResult:
    """One explicit, bounded refresh; never background scan/import or UI-path reads.

    Discard an observation altogether if conservation of scope, source identity,
    freshness or required static coverage fails. A valid read lacking an exact
    section still returns an explicit UNKNOWN saved finding for that descriptor.
    No runtime/pending state is inferred or persisted. An observation can become
    stale the moment this function returns; a later writer cannot trust it as a
    transaction or compare-and-swap.
    """
    if port is None:
        return RefreshResult(RefreshStatus.UNKNOWN, "read_provider_unavailable")
    try:
        _need(type(budgets) is Budgets, "invalid_refresh_budget")
        _need(type(inventory) is inv.InventorySnapshot and _matches(_ID, inventory.revision)
              and inventory.complete, "incomplete_inventory")
        _need(_plain_absolute(host) and sum(_same_path(host, candidate) for candidate in inventory.ae_hosts) == 1,
              "unverified_inventory_host")
        _need(port.current_inventory_revision() == inventory.revision, "inventory_revision_changed")
        context = _ctx(port, host)
        rows = _authorized_rows(inventory, context, authorized, budgets)
        membership_generation, members = _membership(port, context, rows, budgets.aex_files)
        raw_sources, total = [], 0
        # All entries, identities and the total size are checked before any file contents.
        for row, digest in rows:
            proof = _stat(port, context, row.location, _LIMITS.pe_bytes, row.physical_id)
            _need(proof == members[str(row.location)], "aex_membership_changed")
            _need(proof.physical_id not in (context.host_identity, context.profile_identity), "aliased_aex_file")
            total += proof.size
            _need(total <= budgets.total_aex_bytes, "aex_byte_limit")
            raw_sources.append((proof, digest))

        _fresh(port, context, inventory.revision)
        by_binary, effect_count = [], 0
        for proof, digest in raw_sources:
            data = _read(port, context, proof, _LIMITS.pe_bytes)
            _need(sha256(data).hexdigest() == digest, "aex_digest_changed")
            static = aes.inspect_aex(data, file_identity=proof.physical_id)
            _need(static.status == aes.ScanStatus.VERIFIED and static.effects,
                  "unverified_static_effect_inventory")
            effect_count += len(static.effects)
            _need(effect_count <= budgets.effects, "static_effect_limit")
            by_binary.append((proof, digest, static.effects))

        _fresh(port, context, inventory.revision)
        current_membership, _ = _membership(port, context, rows, budgets.aex_files)
        _need(current_membership == membership_generation, "aex_membership_changed")
        prefs_path = (context.roaming_root / "Adobe" / "After Effects" / _BUILD /
                      f"Adobe After Effects {_BUILD} Prefs-effects.txt")
        _need(_plain_absolute(prefs_path), "unverified_prefs_path")
        prefs = _stat(port, context, prefs_path, _LIMITS.prefs_bytes)
        _need(prefs.physical_id not in {f.physical_id for f, _ in raw_sources}
              and prefs.physical_id not in (context.profile_identity, context.host_identity),
              "aliased_prefs_file")
        _need(prefs.size * effect_count <= budgets.prefs_work_bytes, "prefs_projection_limit")
        _fresh(port, context, inventory.revision)
        data = _read(port, context, prefs, _LIMITS.prefs_bytes)
        prefs_digest = sha256(data).hexdigest()
        scope = aes.HostScope(context.build, f"{context.current_sid}:{context.profile_identity}", prefs.physical_id)
        map_revision = _map_revision(inventory.revision, context, membership_generation, raw_sources)
        effect_map = aes.EffectMap(scope, map_revision, True, tuple(e for _, _, effects in by_binary for e in effects))
        snapshot = aes.PrefsSnapshot(scope, prefs.generation, data)
        prefs_proof = FileProof(prefs_digest, prefs.size, prefs.physical_id)
        observations = tuple(
            BinaryObservation(w.path, inventory.revision, context, FileProof(d, w.size, w.physical_id),
                              w.generation, prefs_proof, prefs.generation, membership_generation, map_revision, tuple(
                                  EffectObservation(effect, aes.read_saved(snapshot, effect_map, effect))
                                  for effect in effects))
            for w, d, effects in by_binary
        )

        _fresh(port, context, inventory.revision)
        for witness, digest in raw_sources:
            _refreshed(port, context, witness, digest, _LIMITS.pe_bytes)
        _fresh(port, context, inventory.revision)
        _refreshed(port, context, prefs, prefs_digest, _LIMITS.prefs_bytes)
        for witness, _ in raw_sources:
            _still_same(port, context, witness, _LIMITS.pe_bytes)
        _still_same(port, context, prefs, _LIMITS.prefs_bytes)
        final_membership, _ = _membership(port, context, rows, budgets.aex_files)
        _need(final_membership == membership_generation, "aex_membership_changed")
        _fresh(port, context, inventory.revision)
    except _Unknown as error:
        return RefreshResult(RefreshStatus.UNKNOWN, str(error))
    except (OSError, ValueError, TypeError, AttributeError):
        return RefreshResult(RefreshStatus.UNKNOWN, "read_provider_error")
    return RefreshResult(RefreshStatus.OBSERVED, "saved_state_only", observations)

