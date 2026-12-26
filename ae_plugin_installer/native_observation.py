"""W0a: share physical evidence, not deletion authority.

observe_fixture() only accepts capabilities already minted by PI07's disposable
non-elevated allocator. No production discovery, arbitrary path/handle entry
point, receipt ownership, saved AE state or executable grant. PI04's old fs:
display keys and historical win: text are deliberately not inputs.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
import hashlib
from uuid import uuid4

from . import ae_effect_state
from .receipts import FileProof, Scope
from .vendor import Mark
from .win_targets import FixtureFile, FixtureVolume, TargetConflict, _Id


@dataclass(frozen=True, slots=True)
class PhysicalId:
    """Raw FILE_ID_INFO. serial is uint64; the 16 file bytes retain ABI order."""
    volume: int
    file: bytes

    def __post_init__(self):
        if (type(self.volume) is not int or not 0 < self.volume < 2**64
                or type(self.file) is not bytes or len(self.file) != 16 or not any(self.file)):
            raise ValueError("expected nonzero raw NTFS FILE_ID_INFO")

    @property
    def key(self):
        # Compatible with PI06 FileProof and PI08 Mark; never decoded as authority.
        return f"w1-{self.volume:016x}-{self.file.hex()}"


@dataclass(frozen=True, slots=True)
class NativeObservation:
    """Read model only. The fixture host label is not an assertion about Adobe.

    generation is an observation-instance token for this pinned source, not a
    persistent namespace version. A new capture cannot resume an old choice.
    The SD digest covers the PI07 reader's owner/group/DACL, not every possible
    security attribute and not a verified file-ownership or backup claim.
    """
    subject: str
    revision: str
    generation: str
    scope: Scope
    host: str
    root: PhysicalId
    parents: tuple[PhysicalId, ...]
    relative: str
    physical: PhysicalId
    digest: str
    size: int
    security_digest: str
    created: int
    written: int
    attributes: int
    schema: int = field(default=1, init=False)


@dataclass(frozen=True, slots=True)
class PhysicalProjection:
    """File bytes/identity and file mark; not a product Leaf or remainder claim."""
    proof: FileProof
    mark: Mark


def _check(ok, code):
    if not ok:
        raise TargetConflict(code)


def _identity(reader, handle):
    # Reuse the sole PI07 GetFileInformationByHandleEx binding and FILE_ID_INFO ABI.
    raw = reader.get(handle, 18, _Id())  # FileIdInfo
    return PhysicalId(raw.volume, bytes(raw.file))


def _read(volume, cap, handle, subject, revision, generation):
    name = volume._name(cap)  # checks current principal and pinned directories
    w = volume._w
    base = _identity(w, volume._dirs["base"])
    root = _identity(w, volume._dirs["live"])
    fid = _identity(w, handle)
    state, _ = w.file_state(handle)  # W2a streams and hashes, without retaining file bytes
    _check(state.proof.identity == volume._known.get(("live", name))
           and fid == _identity(w, handle), "fixture source is no longer the minted member")
    _check(len({base,root,fid}) == 3 and base.volume == root.volume == fid.volume,
           "fixture parent/volume mismatch")
    row = NativeObservation(subject, revision, generation, Scope("user", volume.sid),
                            "fixture-" + base.key, root, (root,), name, fid,
                            state.proof.sha256, state.proof.size, state.security,
                            state.created, state.written, state.attrs)
    return row, state


class _FixtureSnapshot:
    """In-process read-only session; releases all source handles on context exit."""
    def __init__(self, volume, entries):
        self._volume = volume
        self._entries = entries

    @property
    def rows(self):
        return tuple(row for row, _, _ in self._entries.values())

    def _checked(self, wanted, scope, host, revision):
        _check(self._volume is not None, "observation session closed")
        _check(type(wanted) is NativeObservation and type(wanted.subject) is str,
               "expected a local observation, not an external identity")
        entry = self._entries.get(wanted.subject)
        _check(entry is not None and wanted is entry[0], "not an issued snapshot member")
        row, cap, handle = entry
        _check(type(scope) is Scope and scope == row.scope and type(host) is str
               and host == row.host and type(revision) is str and revision == row.revision,
               "different scope, host or snapshot revision")
        now, state = _read(self._volume, cap, handle, row.subject, row.revision, row.generation)
        _check(row == now, "physical evidence drifted")
        return now, state, handle

    def project(self, member, *, scope, host, revision):
        row, _, _ = self._checked(member, scope, host, revision)
        return PhysicalProjection(FileProof(row.digest,row.size,row.physical.key),
                                  Mark(row.subject,row.physical.key,row.generation))

    def inspect_static(self, member, *, scope, host, revision):
        row, state, handle = self._checked(member, scope, host, revision)
        maximum = ae_effect_state.Limits().pe_bytes
        if row.size > maximum:
            return ae_effect_state.AexInspection(ae_effect_state.ScanStatus.UNKNOWN, "static_pe_limit")
        data = self._volume._w.read_verified_bytes(handle, state, maximum)
        _check(type(data) is bytes and len(data) == row.size and
               hashlib.sha256(data).hexdigest() == row.digest, "static content evidence mismatch")
        # PI12 gets just the bytes whose digest was observed plus the canonical
        # physical identity. No prefs, effect-map completeness, toggle or host load.
        return ae_effect_state.inspect_aex(data,file_identity=row.physical.key)

    def __reduce__(self):
        raise TypeError("in-process observation session")

    def _close(self):
        self._entries.clear()
        self._volume = None


@contextmanager
def observe_fixture(volume, members):
    """Pin 1..64 exact allocator-issued members/sources; never accepts a path.

    Intended for Windows contract tests. Context nesting under FixtureVolume is
    required; W0b must supply a different real root provider before any live use.
    """
    _check(type(volume) is FixtureVolume, "a PI07 fixture allocator is required")
    _check(type(members) is tuple and 0 < len(members) <= 64
           and all(type(cap) is FixtureFile for cap in members)
           and len(set(members)) == len(members), "invalid or duplicate fixture members")
    revision = uuid4().hex
    entries = {}
    with ExitStack() as held:
        for cap in members:
            name = volume._name(cap)
            # share READ only: do not reopen by path or accept a handle from a caller.
            h = held.enter_context(volume._open("live",name,pin=True))
            subject, generation = uuid4().hex, uuid4().hex
            row, _ = _read(volume,cap,h,subject,revision,generation)
            entries[subject] = row,cap,h
        view = _FixtureSnapshot(volume,entries)
        try:
            yield view
        finally:
            view._close()
