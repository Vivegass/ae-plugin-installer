"""PI-12/E2.1: scoped, progressively displayed saved-key observations.

This is a read-only display adapter, not an installed-effect census or a
different entry to E1. No default provider, paths, native API, imports of
installed code, preference writes, EffectBinding or authority to mutate.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field, replace
from enum import Enum
import re
import struct
from time import time_ns
from typing import Callable, ContextManager, Protocol
from uuid import uuid4

from . import ae_effect_state as aes


_LIMITS = aes.Limits()
_OPAQUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_W1 = re.compile(r"w1-([0-9a-f]{16})-([0-9a-f]{32})")
_SID = re.compile(r"S-1-5-21-(?:[1-9][0-9]{0,9}-){3}[1-9][0-9]{0,9}")
_BUILD = re.compile(r"26[.]3(?:[.][0-9]{1,6}){0,2}")
_MAX_SUBJECTS = 4096
_MAX_BATCH = 32
_MAX_REQUESTED_BYTES = 128 * 1024 * 1024
_MAX_CANDIDATE_BYTES = 256 * 1024
_MAX_READ = 64 * 1024
_MAX_KEY_SLOTS = 8192


class SavedFlag(str, Enum):
    OFF = "saved_key_00"
    ON = "saved_key_01"
    ABSENT = "no_matching_saved_key"
    UNKNOWN = "unknown"


class Association(str, Enum):
    CANDIDATE = "static_candidate_partial"
    AMBIGUOUS = "ambiguous"


class RuntimeStatus(str, Enum):
    NOT_OBSERVED = "not_observed"


class RunStatus(str, Enum):
    COMPLETE = "selection_processed"
    CANCELLED = "cancelled"
    STALE = "stale"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True)
class DisplayBudgets:
    batch_size: int = _MAX_BATCH
    candidate_bytes: int = _MAX_CANDIDATE_BYTES
    request_bytes: int = _MAX_REQUESTED_BYTES
    key_slots: int = _MAX_KEY_SLOTS

    def __post_init__(self):
        for value, maximum in (
            (self.batch_size, _MAX_BATCH), (self.candidate_bytes, _MAX_CANDIDATE_BYTES),
            (self.request_bytes, _MAX_REQUESTED_BYTES), (self.key_slots, _MAX_KEY_SLOTS),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("invalid display budget")


@dataclass(frozen=True)
class DisplayRequest:
    """Immutable ordered subject IDs of an explicit scoped refresh, no raw paths."""
    host_id: str
    inventory_revision: str
    selection_revision: str
    subject_ids: tuple[str, ...]
    visible_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class DisplayScope:
    """Internal port proof only; SID and native identities are not UI fields."""
    host_id: str
    inventory_revision: str
    selection_revision: str
    build: str
    host_physical_id: str
    sid: str = field(repr=False)
    logon_id: str = field(repr=False)
    profile_physical_id: str = field(repr=False)
    roaming_physical_id: str = field(repr=False)
    generation: str


@dataclass(frozen=True)
class SourceStamp:
    scope: DisplayScope
    subject_id: str | None           # None only for exact scope-derived prefs.
    purpose: str                      # aex | prefs-effects
    physical_id: str = field(repr=False)
    generation: str
    size: int


class RangeLease(Protocol):
    """Pinned exact local read handle. No paths or native handles can escape."""
    stamp: SourceStamp

    def read_at(self, offset: int, length: int) -> bytes: ...
    def unchanged(self) -> bool: ...


class DisplaySession(Protocol):
    """Trusted W0b boundary, not a way to turn GUI IDs into arbitrary reads.

    Mint the scope from the real current principal, approved build and retained
    root objects. Per-open authorization rechecks trusted subject/revisions and
    canonical handle chains. Opening a lease for identity must not read its PE
    bytes; after the display content budget runs out, remaining authorized
    subjects are checked only for duplicate physical identity. The lease verifies
    identity/content generation before and after bounded ranges and is closed on
    every exit. The prefs
    locator is derived internally from verified scope; no parent traversal,
    title-to-path mapping or fallback to another user's profile is permitted.
    is_current compares the current scoped namespace and prefs stamp by metadata;
    it is not allowed to just echo the input. None prefs yields no saved claim.
    """
    scope: DisplayScope

    def open_prefs(self) -> ContextManager[RangeLease | None]: ...
    def open_candidate(self, subject_id: str) -> ContextManager[RangeLease | None]: ...
    def is_current(self, scope: DisplayScope, prefs_stamp: SourceStamp | None) -> bool: ...


class DisplayReadPort(Protocol):
    def begin(self, request: DisplayRequest) -> ContextManager[DisplaySession | None]: ...


@dataclass(frozen=True)
class KeyObservation:
    """Exact key in static PiPL with independent prefs observation.

    An ambiguous key's value, when present, belongs in key details only. Do
    not use it as the binary's state. No association here means authoritative.
    """
    match_name: str
    effect_version: int
    resource_id: int
    language: int
    saved_flag: SavedFlag
    association: Association


@dataclass(frozen=True)
class DisplayRow:
    subject_id: str
    reason: str
    observed_ns: int                 # Time of the shared preferences capture, not AE runtime.
    keys: tuple[KeyObservation, ...] = ()
    runtime: RuntimeStatus = RuntimeStatus.NOT_OBSERVED


@dataclass(frozen=True)
class DisplayBatch:
    epoch: str
    host_id: str
    inventory_revision: str
    selection_revision: str
    processed: int
    total: int
    rows: tuple[DisplayRow, ...]    # Upserts; a later-discovered collision can patch earlier rows.


@dataclass(frozen=True)
class DisplayRun:
    status: RunStatus
    reason: str
    processed: int = 0
    epoch: str | None = None

    @property
    def discard_epoch(self) -> bool:
        """A changed/unverified scope invalidates all earlier batches in this run."""
        return self.status in (RunStatus.STALE, RunStatus.UNAVAILABLE)


class _Stopped(Exception):
    pass


class _Stale(Exception):
    pass


def _check(ok, reason):
    if not ok:
        raise aes._Unsupported(reason)


def _looks(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _physical(value):
    match = _W1.fullmatch(value) if type(value) is str else None
    return match is not None and int(match[1], 16) != 0 and int(match[2], 16) != 0


def _valid_request(r):
    return (type(r) is DisplayRequest
            and all(_looks(_OPAQUE, token) for token in (r.host_id, r.inventory_revision, r.selection_revision))
            and type(r.subject_ids) is tuple and 0 < len(r.subject_ids) <= _MAX_SUBJECTS
            and type(r.visible_ids) is tuple and len(r.visible_ids) <= len(r.subject_ids)
            and all(_looks(_OPAQUE, token) for token in r.subject_ids + r.visible_ids)
            and len(set(r.subject_ids)) == len(r.subject_ids)
            and len(set(r.visible_ids)) == len(r.visible_ids)
            and set(r.visible_ids).issubset(r.subject_ids))


def _valid_scope(scope, r):
    return (type(scope) is DisplayScope and
            (scope.host_id, scope.inventory_revision, scope.selection_revision) ==
            (r.host_id, r.inventory_revision, r.selection_revision)
            and _looks(_BUILD, scope.build) and _looks(_SID, scope.sid)
            and all(_physical(value) for value in (scope.host_physical_id, scope.profile_physical_id,
                                                   scope.roaming_physical_id))
            and len({scope.host_physical_id, scope.profile_physical_id, scope.roaming_physical_id}) == 3
            and _looks(_OPAQUE, scope.logon_id) and _looks(_OPAQUE, scope.generation))


def _checked_stamp(lease, scope, subject, purpose, max_size, reason, *, min_size=1):
    stamp = lease.stamp
    _check(type(stamp) is SourceStamp and type(stamp.scope) is DisplayScope and stamp.scope == scope
           and stamp.subject_id == subject and stamp.purpose == purpose
           and _physical(stamp.physical_id) and _looks(_OPAQUE, stamp.generation)
           and stamp.physical_id not in (scope.host_physical_id, scope.profile_physical_id,
                                        scope.roaming_physical_id)
           and type(stamp.size) is int and min_size <= stamp.size <= max_size
           and lease.unchanged() is True, reason)
    return stamp


class _RangeReader:
    def __init__(self, lease, stamp, per_file, balance, stopped):
        self.lease, self.stamp, self.remaining = lease, stamp, per_file
        self.balance, self.stopped = balance, stopped

    def take(self, offset, length, reason):
        self.stopped()
        _check(0 <= offset <= self.stamp.size and 0 <= length <= self.stamp.size - offset
               and length <= _MAX_READ, reason)
        if length == 0:
            return b""
        _check(length <= self.remaining and length <= self.balance[0], "candidate_range_limit")
        self.remaining -= length
        self.balance[0] -= length
        raw = self.lease.read_at(offset, length)
        _check(type(raw) is bytes and len(raw) == length, "short_or_unverified_range")
        return raw


def _static_keys(source):
    """Bounded PE resource traversal; shares E1's exact PiPL field decoder."""
    disk = source.take
    ph = "invalid_pe_header"
    dos = disk(0, 64, ph)
    pe_at = int.from_bytes(dos[60:64], "little")
    _check(dos[:2] == b"MZ" and pe_at >= 64, ph)
    pe = disk(pe_at, 24, ph)
    machine, n_sections, opt_size = struct.unpack_from("<HH12xH", pe, 4)
    _check(pe[:4] == b"PE\0\0" and 1 <= n_sections <= 96 and 136 <= opt_size <= 4096, ph)
    opt = disk(pe_at+24, opt_size, ph)
    _check(machine == 0x8664 and struct.unpack_from("<H", opt)[0] == 0x20B, "unsupported_pe_architecture")
    _check(struct.unpack_from("<I",opt,108)[0] >= 3, ph)
    root_rva, root_size = struct.unpack_from("<II",opt,128)
    rr = "invalid_resource_directory"
    _check(0 < root_rva and 16 <= root_size <= _LIMITS.resource_bytes, rr)
    sections = disk(pe_at+24+opt_size, 40*n_sections, ph)
    mapped = [struct.unpack_from("<III", sections, n+12) for n in range(0,len(sections),40)]

    def physical(rva, size):
        spans = [base+(rva-va) for va, extent, base in mapped
                 if 0 <= rva-va and 0 < size <= extent-(rva-va)]
        _check(len(spans) == 1 and 0 <= spans[0] <= source.stamp.size-size, "invalid_resource_rva")
        return spans[0]

    root = physical(root_rva, root_size)
    def resource(at, n):
        _check(0 <= at <= root_size and 0 <= n <= root_size-at, rr)
        return disk(root+at, n, rr)

    def entries(at):
        named, numeric = struct.unpack_from("<HH",resource(at,16),12)
        _check(named+numeric <= _LIMITS.resource_entries, "resource_entry_limit")
        rows = resource(at+16,8*(named+numeric))
        for i,(name, child) in enumerate(struct.iter_unpack("<II", rows)):
            _check(bool(name & 0x80000000) == (i < named), rr)
            if i < named:
                pos = name & 0x7fffffff
                count = int.from_bytes(resource(pos,2),"little")
                _check(0 < count <= 128, rr)
                try:
                    name = resource(pos+2,count*2).decode("utf-16-le")
                except UnicodeError as error:
                    raise aes._Unsupported(rr) from error
            else:
                _check(name <= 65535, rr)
            yield name, bool(child & 0x80000000), child & 0x7fffffff

    pipl = [(is_dir, pos) for name,is_dir,pos in entries(0)
            if type(name) is str and name.casefold() == "pipl"]
    _check(len(pipl) == 1 and pipl[0][0], "missing_or_ambiguous_pipl")
    pipl_dir = pipl[0][1]
    _check(pipl_dir != 0, rr)
    ids, seen, effects = set(), set(), []
    for rid,is_dir,pos in entries(pipl_dir):
        _check(type(rid) is int and is_dir and pos not in (0,pipl_dir) and rid not in ids,
               "invalid_pipl_resource_id")
        ids.add(rid)
        languages = tuple(entries(pos))
        _check(bool(languages), "missing_pipl_language")
        local = []
        for lang, is_child, entry in languages:
            _check(type(lang) is int and not is_child and (rid,lang) not in seen,
                   "invalid_pipl_language")
            _check(len(seen) < _LIMITS.pipl_leaves, "pipl_resource_limit")
            seen.add((rid,lang))
            rva, size, _, reserved = struct.unpack("<IIII",resource(entry,16))
            reason = "invalid_pipl_resource_data"
            _check(reserved == 0 and 10 <= size <= _LIMITS.pipl_bytes and
                   root_rva <= rva and size <= root_size-(rva-root_rva), reason)
            identity = aes._effect_pipl(disk(physical(rva,size),size,reason), _LIMITS)
            local.append((lang,identity))
        positive = [(lang,identity) for lang,identity in local if identity is not None]
        _check(not positive or len(positive) == len(languages), "inconsistent_localized_pipl_kind")
        effects.extend((rid,lang,identity[0],identity[1],len(languages) > 1)
                       for lang,identity in positive)
    _check(bool(effects), "no_static_effect_identity")
    return effects


def _index_prefs(data, stopped):
    """Index the Foundation's exact grammar once. Never expose source bytes."""
    try:
        data.decode("utf-8-sig", "strict")
    except UnicodeError as error:
        raise aes._Unsupported("unsupported_prefs_encoding") from error
    _check(b"\0" not in data, "unsupported_prefs_encoding")
    pos = len(aes._UTF8_BOM) if data.startswith(aes._UTF8_BOM) else 0
    count, current = 0, None
    index = {}
    while pos < len(data):
        count += 1
        if not count % 128:
            stopped()
        _check(count <= _LIMITS.prefs_lines, "prefs_line_limit")
        eol = data.find(b"\n",pos,pos+_LIMITS.prefs_line_bytes+2)
        end = len(data) if eol < 0 else eol
        _check(end-pos <= _LIMITS.prefs_line_bytes, "prefs_line_limit")
        line = data[pos:end]
        if eol >= 0 and line.endswith(b"\r"):
            line = line[:-1]
        _check(b"\r" not in line, "unsupported_prefs_line_endings")
        if line.lstrip(b" \t").startswith(b"["):
            header = aes._HEADER.fullmatch(line)
            _check(header is not None, "unsupported_prefs_header")
            raw = header[1]
            current = raw.lower()
            if current in index:
                index[current] = (None, SavedFlag.UNKNOWN)
            else:
                index[current] = (raw, None)
        elif current is not None and aes._KEY.match(line):
            original, old = index[current]
            match = aes._FIELD.fullmatch(line)
            value = SavedFlag.UNKNOWN if old is not None or not match else (
                SavedFlag.OFF if match[1] == b"00" else SavedFlag.ON)
            index[current] = (original, value)
        pos = end+1
    return index


def _flag(index, name, version):
    if index is None:
        return SavedFlag.UNKNOWN
    key = f"{name} {version}".encode("ascii")
    record = index.get(key.lower())
    if record is None:
        return SavedFlag.ABSENT
    raw, value = record
    if raw != key:
        return SavedFlag.UNKNOWN
    return SavedFlag.ABSENT if value is None else value


def _prefs(session, scope, stopped):
    with session.open_prefs() as lease:
        stopped()
        if lease is None:
            return None, None, time_ns()
        stamp = _checked_stamp(lease,scope,None,"prefs-effects",_LIMITS.prefs_bytes,"unverified_prefs_source")
        source = _RangeReader(lease, stamp, _LIMITS.prefs_bytes, [_LIMITS.prefs_bytes], stopped)
        data = b"".join(source.take(pos,min(_MAX_READ,stamp.size-pos),"invalid_prefs_range")
                        for pos in range(0,stamp.size,_MAX_READ))
        _check(lease.stamp == stamp and lease.unchanged() is True, "prefs_source_changed")
    try:
        index = _index_prefs(data, stopped)
    except aes._Unsupported:
        index = None
    return stamp, index, time_ns()


def _candidate(session, scope, subject, captured, index, prefs, budgets, balance, stopped, read_contents):
    """Keep the attested identity even when no content/format claim can be made.

    A conflicting subject is material to the association, not just to its PE
    resource parsing. No acquired native or binary data leaves the view layer.
    """
    verified_id = None
    try:
        with session.open_candidate(subject) as lease:
            stopped()
            _check(lease is not None, "candidate_unavailable_or_unsupported")
            stamp = _checked_stamp(lease,scope,subject,"aex",2**63-1,"unverified_candidate_source",min_size=0)
            _check(prefs is None or stamp.physical_id != prefs.physical_id, "aliased_candidate_source")
            verified_id = stamp.physical_id
            if not read_contents:
                return DisplayRow(subject,"selection_resource_limit",captured), verified_id
            _check(stamp.size <= _LIMITS.pe_bytes, "candidate_size_limit")
            source = _RangeReader(lease,stamp,budgets.candidate_bytes,balance,stopped)
            leafs = _static_keys(source)
            _check(lease.stamp == stamp and lease.unchanged() is True, "candidate_source_changed")
        keys = tuple(KeyObservation(
            name, number, rid, lang, SavedFlag.UNKNOWN if localized else _flag(index,name,number),
            Association.AMBIGUOUS if localized else Association.CANDIDATE,
        ) for rid,lang,name,number,localized in leafs)
        return DisplayRow(subject,"static_candidate_only",captured,keys), verified_id
    except aes._Unsupported as error:
        return DisplayRow(subject,str(error),captured), verified_id
    except (OSError, ValueError, AttributeError, TypeError):
        return DisplayRow(subject,"candidate_provider_error",captured), verified_id


def _ambiguous(row, name=None):
    return replace(row, keys=tuple(
        replace(key, association=Association.AMBIGUOUS)
        if name is None or key.match_name.casefold() == name else key
        for key in row.keys
    ))


def _physical_ambiguity(row):
    return replace(row, reason="ambiguous_physical_source", keys=tuple(
        replace(key, association=Association.AMBIGUOUS, saved_flag=SavedFlag.UNKNOWN)
        for key in row.keys
    ))


def _batches(request, amount):
    visible = frozenset(request.visible_ids)
    other = tuple(row for row in request.subject_ids if row not in visible)
    for group in (request.visible_ids, other):
        for begin in range(0,len(group),amount):
            yield group[begin:begin+amount]


def inspect_selected(request: DisplayRequest, port: DisplayReadPort | None,
                     *, emit: Callable[[DisplayBatch], None], cancel: Callable[[], bool] | None = None,
                     budgets: DisplayBudgets = DisplayBudgets(), epoch: str | None = None) -> DisplayRun:
    """Process selected rows progressively. COMPLETE is job status, not coverage.

    The caller must discard previous upserts on STALE/UNAVAILABLE and revision
    mismatch. A cancelled run retains already emitted rows as past observations.
    Prefs and each candidate are read under short independent leases; no global
    state or cache survives the refresh, and runtime is always not observed.
    A UI may pre-mint its opaque epoch and discard batches from superseded jobs;
    the epoch is only correlation, never read authority.
    """
    if (not _valid_request(request) or type(budgets) is not DisplayBudgets
            or (epoch is not None and not _looks(_OPAQUE,epoch))):
        return DisplayRun(RunStatus.UNAVAILABLE,"invalid_display_request")
    epoch = uuid4().hex if epoch is None else epoch
    if port is None:
        return DisplayRun(RunStatus.UNAVAILABLE,"display_read_port_unavailable",epoch=epoch)

    def stopped():
        if cancel is not None and cancel():
            raise _Stopped()

    processed, emitted_keys = 0, 0
    try:
        stopped()
        with port.begin(request) as session:
            _check(session is not None and _valid_scope(session.scope,request), "unverified_display_scope")
            scope = session.scope

            def current(prefs):
                stopped()
                if session.scope != scope or session.is_current(scope,prefs) is not True:
                    raise _Stale()

            current(None)
            prefs,index,captured = _prefs(session,scope,stopped)
            current(prefs)
            balance, seen_rows, first_name, first_physical = [budgets.request_bytes], {}, {}, {}
            multi_names, multi_physical = set(), set()
            for group in _batches(request,budgets.batch_size):
                current(prefs)
                pending = {}

                def patch(old_subject, *, name=None, physical_conflict=False):
                    previous = seen_rows[old_subject]
                    revised = _physical_ambiguity(previous) if physical_conflict else _ambiguous(previous,name)
                    if revised != seen_rows[old_subject]:
                        seen_rows[old_subject] = pending[old_subject] = revised

                for subject in group:
                    stopped()
                    read_contents = emitted_keys < budgets.key_slots and balance[0] > 0
                    row, physical_id = _candidate(session,scope,subject,captured,index,prefs,budgets,balance,
                                                  stopped,read_contents)
                    if emitted_keys+len(row.keys) > budgets.key_slots:
                        row = DisplayRow(subject,"selection_resource_limit",captured)
                    emitted_keys += len(row.keys)
                    if physical_id is not None:
                        if physical_id in first_physical:
                            if physical_id not in multi_physical:
                                patch(first_physical[physical_id],physical_conflict=True)
                                multi_physical.add(physical_id)
                            row = _physical_ambiguity(row)
                        else:
                            first_physical[physical_id] = subject
                    names = Counter(key.match_name.casefold() for key in row.keys)
                    for name in sorted(names):
                        if name in first_name:
                            if name not in multi_names:
                                patch(first_name[name],name=name)
                                multi_names.add(name)
                            row = _ambiguous(row,name)
                        else:
                            first_name[name] = subject
                        if names[name] > 1:
                            row = _ambiguous(row,name)
                    seen_rows[subject] = pending[subject] = row
                current(prefs)
                processed += len(group)
                updates = tuple(pending.values())
                for start in range(0,len(updates),budgets.batch_size):
                    current(prefs)
                    emit(DisplayBatch(epoch,request.host_id,request.inventory_revision,request.selection_revision,
                                      processed,len(request.subject_ids),updates[start:start+budgets.batch_size]))
            current(prefs)
    except _Stopped:
        return DisplayRun(RunStatus.CANCELLED,"cancelled",processed,epoch)
    except _Stale:
        return DisplayRun(RunStatus.STALE,"scope_or_prefs_changed",processed,epoch)
    except aes._Unsupported as error:
        return DisplayRun(RunStatus.UNAVAILABLE,str(error),processed,epoch)
    except (AttributeError, OSError, TypeError, ValueError):
        return DisplayRun(RunStatus.UNAVAILABLE,"display_read_provider_error",processed,epoch)
    return DisplayRun(RunStatus.COMPLETE,"saved_key_observations_only",processed,epoch)

