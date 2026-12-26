"""Read-only PI-12 primitives for the observed Windows AE 26.3 preference layout.

These functions accept data, never paths. They cannot read a profile, execute an
AEX, write preferences, or establish which effect a running host has loaded.
An inventory must assemble one complete scan with canonical physical file and
profile identities outside this module; static descriptors do not establish
host registration or the active resource language.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from hashlib import sha256
import re
import struct


_MAX_PE = 64 * 1024 * 1024
_MAX_RSRC = 8 * 1024 * 1024
_MAX_PIPL = 64 * 1024
_MAX_PREFS = 2 * 1024 * 1024
_SUPPORTED_BUILD = "26.3"
_UTF8_BOM = b"\xef\xbb\xbf"


@dataclass(frozen=True)
class Limits:
    pe_bytes: int = _MAX_PE
    resource_bytes: int = _MAX_RSRC
    resource_entries: int = 128
    pipl_leaves: int = 256
    pipl_bytes: int = _MAX_PIPL
    properties: int = 128
    prefs_bytes: int = _MAX_PREFS
    prefs_line_bytes: int = 64 * 1024
    prefs_lines: int = 16384

    def __post_init__(self):
        # Tests may tighten a limit; callers may not disable the hard ceilings.
        for value, maximum in (
            (self.pe_bytes, _MAX_PE), (self.resource_bytes, _MAX_RSRC),
            (self.resource_entries, 128), (self.pipl_leaves, 256),
            (self.pipl_bytes, _MAX_PIPL), (self.properties, 128),
            (self.prefs_bytes, _MAX_PREFS), (self.prefs_line_bytes, 64 * 1024),
            (self.prefs_lines, 16384),
        ):
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("invalid bounded parser limit")


_DEFAULT_LIMITS = Limits()


class ScanStatus(str, Enum):
    VERIFIED = "verified_static"
    UNKNOWN = "unknown"


class SavedState(str, Enum):
    SAVED_ENABLED = "saved_enabled"
    SAVED_DISABLED = "saved_disabled"
    UNKNOWN = "unknown"


class RuntimeState(str, Enum):
    NOT_OBSERVED = "not_observed"
    RESTART_REQUIRED_IF_WRITTEN = "restart_required_if_written"


class PlanKind(str, Enum):
    PROPOSED = "proposed"
    NO_CHANGE = "no_change"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class EffectDescriptor:
    file_identity: str
    binary_sha256: str
    machine: int
    resource_id: int
    language: int
    match_name: str
    effect_version: int
    resource_language_count: int = 1


@dataclass(frozen=True)
class AexInspection:
    status: ScanStatus
    reason: str
    effects: tuple[EffectDescriptor, ...] = ()


@dataclass(frozen=True)
class HostScope:
    host_build: str
    profile_id: str
    prefs_identity: str


@dataclass(frozen=True)
class EffectMap:
    """One complete scoped inventory snapshot, including all static language leaves."""

    scope: HostScope
    revision: str
    complete: bool
    effects: tuple[EffectDescriptor, ...]


@dataclass(frozen=True)
class PrefsSnapshot:
    scope: HostScope
    revision: str
    data: bytes


@dataclass(frozen=True)
class SavedEvidence:
    scope: HostScope
    revision: str
    sha256: str
    map_revision: str
    effect: EffectDescriptor
    span: tuple[int, int]
    value: bytes


@dataclass(frozen=True)
class SavedReading:
    state: SavedState
    reason: str
    evidence: SavedEvidence | None = None
    runtime_state: RuntimeState = RuntimeState.NOT_OBSERVED


@dataclass(frozen=True)
class TogglePlan:
    kind: PlanKind
    reason: str
    precondition: SavedEvidence | None = None
    proposed_bytes: bytes | None = None
    runtime_state: RuntimeState = RuntimeState.NOT_OBSERVED

    @property
    def precondition_span(self) -> tuple[int, int] | None:
        return self.precondition.span if self.precondition is not None else None


class _Unsupported(Exception):
    """Fixed diagnostic codes only; never includes untrusted binary/settings data."""


def _check(condition: bool, reason: str):
    if not condition:
        raise _Unsupported(reason)


def _token(value: str) -> bool:
    return type(value) is str and 0 < len(value) <= 256 and bool(value.strip())


def _bytes(data: bytes, pos: int, size: int, reason: str) -> bytes:
    _check(0 <= pos <= len(data) and 0 <= size <= len(data) - pos, reason)
    return data[pos:pos + size]


def _u16(data: bytes, pos: int, reason: str) -> int:
    return int.from_bytes(_bytes(data, pos, 2, reason), "little")


def _u32(data: bytes, pos: int, reason: str) -> int:
    return int.from_bytes(_bytes(data, pos, 4, reason), "little")


def _pe_resources(data: bytes, limits: Limits):
    """Yield the bounded Windows x64 PiPL resource leaves (id, language, bytes)."""
    ph = "invalid_pe_header"
    _check(_bytes(data, 0, 2, ph) == b"MZ", ph)
    pe = _u32(data, 60, ph)
    _check(pe >= 64 and _bytes(data, pe, 4, ph) == b"PE\0\0", ph)
    machine = _u16(data, pe + 4, ph)
    opt = pe + 24
    opt_size = _u16(data, pe + 20, ph)
    _bytes(data, opt, opt_size, ph)
    _check(machine == 0x8664 and _u16(data, opt, ph) == 0x20B, "unsupported_pe_architecture")
    _check(opt_size >= 136 and _u32(data, opt + 108, ph) >= 3, ph)
    root_rva, root_size = (_u32(data, opt + i, ph) for i in (128, 132))
    _check(0 < root_rva and 16 <= root_size <= limits.resource_bytes, "invalid_resource_directory")
    section_count = _u16(data, pe + 6, ph)
    _check(1 <= section_count <= 96, ph)
    start = opt + opt_size
    _bytes(data, start, 40 * section_count, ph)
    raw_sections = [tuple(_u32(data, pos+i, ph) for i in (12, 16, 20))
                    for pos in range(start, start + 40 * section_count, 40)]

    def map_rva(rva, size):
        candidates = [raw + (rva - va) for va, extent, raw in raw_sections
                      if 0 <= rva - va and 0 < size <= extent - (rva - va)]
        _check(len(candidates) == 1, "invalid_resource_rva")
        return _bytes(data, candidates[0], size, "invalid_resource_rva")

    directory = map_rva(root_rva, root_size)

    def entries(offset):
        reason = "invalid_resource_directory"
        _bytes(directory, offset, 16, reason)
        named = _u16(directory, offset + 12, reason)
        numeric = _u16(directory, offset + 14, reason)
        count = named + numeric
        _check(count <= limits.resource_entries, "resource_entry_limit")
        table = _bytes(directory, offset + 16, 8 * count, reason)
        for i, (name, value) in enumerate(struct.iter_unpack("<II", table)):
            is_name = bool(name & 0x80000000)
            _check(is_name == (i < named), reason)
            if is_name:
                at = name & 0x7fffffff
                length = _u16(directory, at, reason)
                _check(0 < length <= 128, reason)
                try:
                    name = _bytes(directory, at+2, length*2, reason).decode("utf-16-le")
                except UnicodeError as err:
                    raise _Unsupported(reason) from err
            else:
                _check(name <= 65535, reason)
            yield name, bool(value & 0x80000000), value & 0x7fffffff

    pipl = [(name, branch, at) for name, branch, at in entries(0)
            if type(name) is str and name.casefold() == "pipl"]
    _check(len(pipl) == 1 and pipl[0][1], "missing_or_ambiguous_pipl")
    pipl_dir = pipl[0][2]
    _check(pipl_dir != 0, "invalid_resource_directory")
    seen_ids, seen_leaves = set(), set()
    for resource_id, branch, subdir in entries(pipl_dir):
        _check(type(resource_id) is int and branch and subdir not in (0, pipl_dir)
               and resource_id not in seen_ids, "invalid_pipl_resource_id")
        seen_ids.add(resource_id)
        languages = tuple(entries(subdir))
        _check(bool(languages), "missing_pipl_language")
        for language, child, leaf in languages:
            key = (resource_id, language)
            _check(type(language) is int and not child and key not in seen_leaves,
                   "invalid_pipl_language")
            _check(len(seen_leaves) < limits.pipl_leaves, "pipl_resource_limit")
            seen_leaves.add(key)
            reason = "invalid_pipl_resource_data"
            entry = _bytes(directory, leaf, 16, reason)
            rva, size, _, reserved = struct.unpack("<IIII", entry)
            _check(reserved == 0 and 10 <= size <= limits.pipl_bytes, reason)
            _check(root_rva <= rva and size <= root_size - (rva-root_rva), reason)
            yield resource_id, language, machine, map_rva(rva, size)


_EFFECT_FIELDS = {b"dnik", b"ANMe", b"REVe"}
_BINARY_SHA256 = re.compile(r"[a-f0-9]{64}")
_MATCH_NAME = re.compile(rb"[A-Za-z0-9!#$%&'()*+,\-./:;<=>?@\\^_ ]{1,255}")


def _effect_pipl(blob: bytes, limits: Limits) -> tuple[str, int] | None:
    reason = "invalid_pipl_properties"
    _check(blob[:6] == b"\x01\x00\x00\x00\x00\x00", reason)
    count = _u32(blob, 6, reason)
    _check(0 < count <= limits.properties, "pipl_property_limit")
    pos = 10
    fields = {}
    for _ in range(count):
        vendor, key, _, length = struct.unpack("<4s4sII", _bytes(blob, pos, 16, reason))
        pos += 16
        end = pos + length
        padded_end = pos + ((length + 3) & ~3)
        _check(padded_end <= len(blob), reason)
        if vendor == b"MIB8" and key in _EFFECT_FIELDS:
            _check(key not in fields, "duplicate_pipl_property")
            fields[key] = blob[pos:end]
        pos = padded_end
    _check(pos == len(blob), reason)
    kind = fields.get(b"dnik", b"")
    _check(len(kind) == 4, "missing_pipl_kind")
    if kind != b"TKFe":  # Little-endian representation of Adobe four-character code eFKT.
        return None
    name = fields.get(b"ANMe", b"")
    version = fields.get(b"REVe", b"")
    _check(len(name) > 1 and 0 < name[0] < len(name) and len(name)-name[0]-1 <= 3,
           "invalid_effect_match_name")
    raw_name, pad = name[1:1+name[0]], name[1+name[0]:]
    _check(not any(pad) and _MATCH_NAME.fullmatch(raw_name) is not None
           and raw_name == raw_name.strip(b" "), "invalid_effect_match_name")
    _check(len(version) == 4, "missing_effect_version")
    return raw_name.decode("ascii"), int.from_bytes(version, "little")


def inspect_aex(data: bytes, *, file_identity: str, limits: Limits = _DEFAULT_LIMITS) -> AexInspection:
    """Inspect resource data, not executable code. Unknown means this map is incomplete."""
    try:
        _check(_token(file_identity), "missing_file_identity")
        _check(type(data) is bytes and 0 < len(data) <= limits.pe_bytes, "pe_size_or_type")
        binary_hash = sha256(data).hexdigest()
        leaves, language_counts, kinds = [], {}, {}
        for rid, lang, machine, pipl in _pe_resources(data, limits):
            identity = _effect_pipl(pipl, limits)
            is_effect = identity is not None
            _check(kinds.setdefault(rid, is_effect) == is_effect, "inconsistent_localized_pipl_kind")
            language_counts[rid] = language_counts.get(rid, 0) + 1
            if is_effect:
                leaves.append((machine, rid, lang, identity))
        _check(bool(leaves), "no_static_effect_identity")
        descriptors = tuple(
            EffectDescriptor(file_identity, binary_hash, machine, rid, lang, *identity,
                             resource_language_count=language_counts[rid])
            for machine, rid, lang, identity in leaves
        )
    except _Unsupported as err:
        return AexInspection(ScanStatus.UNKNOWN, str(err))
    return AexInspection(ScanStatus.VERIFIED, "pipl_metadata", descriptors)


_HEADER = re.compile(rb'[ \t]*\[[ \t]*"([^"\r\n]+)"[ \t]*\][ \t]*\Z')
_KEY = re.compile(rb'[ \t]*"isEnabled"', re.IGNORECASE)
_FIELD = re.compile(rb'[ \t]*"isEnabled"[ \t]*=[ \t]*(00|01)[ \t]*\Z')


def _target_pref(data: bytes, effect: EffectDescriptor, limits: Limits) -> tuple[int, int]:
    _check(type(data) is bytes and 0 < len(data) <= limits.prefs_bytes, "prefs_size_or_type")
    try:
        data.decode("utf-8-sig", "strict")  # Validation only; all positions remain byte positions.
    except UnicodeError as err:
        raise _Unsupported("unsupported_prefs_encoding") from err
    _check(b"\x00" not in data, "unsupported_prefs_encoding")
    key = f"{effect.match_name} {effect.effect_version}".encode("ascii")
    pos = len(_UTF8_BOM) if data.startswith(_UTF8_BOM) else 0
    active, sections, count = False, 0, 0
    span = None
    while pos < len(data):
        count += 1
        _check(count <= limits.prefs_lines, "prefs_line_limit")
        eol = data.find(b"\n", pos, pos + limits.prefs_line_bytes + 2)
        end = len(data) if eol < 0 else eol
        _check(end - pos <= limits.prefs_line_bytes, "prefs_line_limit")
        line = data[pos:end]
        if eol >= 0 and line.endswith(b"\r"):
            line = line[:-1]
        _check(b"\r" not in line, "unsupported_prefs_line_endings")
        if line.lstrip(b" \t").startswith(b"["):
            header = _HEADER.fullmatch(line)
            _check(header is not None, "unsupported_prefs_header")
            raw_name = header[1]
            active = raw_name == key
            _check(active or raw_name.lower() != key.lower(), "ambiguous_prefs_section")
            if active:
                sections += 1
                _check(sections == 1, "ambiguous_prefs_section")
        elif active and _KEY.match(line):
            value = _FIELD.fullmatch(line)
            _check(value is not None and span is None, "invalid_or_duplicate_enabled_token")
            begin, finish = value.span(1)
            span = (pos+begin, pos+finish)
        pos = end + 1
    _check(sections == 1 and span is not None, "missing_effect_preference")
    return span


def _require_static_descriptor(effect: EffectDescriptor):
    reason = "invalid_static_evidence"
    _check(type(effect) is EffectDescriptor, reason)
    _check(_token(effect.file_identity)
           and type(effect.binary_sha256) is str
           and _BINARY_SHA256.fullmatch(effect.binary_sha256) is not None
           and type(effect.machine) is int and effect.machine == 0x8664
           and type(effect.resource_id) is int and 0 <= effect.resource_id <= 0xffff
           and type(effect.language) is int and 0 <= effect.language <= 0xffff
           and type(effect.resource_language_count) is int and 1 <= effect.resource_language_count <= 128
           and type(effect.effect_version) is int and 0 <= effect.effect_version <= 0xffffffff
           and type(effect.match_name) is str and 0 < len(effect.match_name) <= 255, reason)
    try:
        name = effect.match_name.encode("ascii")
    except UnicodeError as err:
        raise _Unsupported(reason) from err
    _check(_MATCH_NAME.fullmatch(name) is not None and name == name.strip(b" "), reason)


def _require_unique_effect(effect_map: EffectMap, effect: EffectDescriptor):
    """Reject mixed snapshots and never choose a language from static PE leaves."""
    _require_static_descriptor(effect)
    _check(effect in effect_map.effects, "unmapped_effect")
    file_digests, slots, groups = {}, set(), {}
    target_name = effect.match_name.casefold()
    name_matches = 0
    for item in effect_map.effects:
        _require_static_descriptor(item)
        file_id = item.file_identity
        _check(file_digests.setdefault(file_id, item.binary_sha256) == item.binary_sha256,
               "inconsistent_file_digest")
        slot = (file_id, item.resource_id, item.language)
        _check(slot not in slots, "duplicate_physical_pipl_slot")
        slots.add(slot)
        group = (file_id, item.resource_id)
        count, expected = groups.get(group, (0, item.resource_language_count))
        _check(expected == item.resource_language_count, "inconsistent_pipl_language_inventory")
        groups[group] = (count + 1, expected)
        name_matches += item.match_name.casefold() == target_name
    _check(all(count == expected for count, expected in groups.values()), "incomplete_pipl_language_inventory")
    _check(effect.resource_language_count == 1, "unresolved_pipl_language")
    _check(name_matches == 1, "ambiguous_effect_map")


def read_saved(snapshot: PrefsSnapshot, effect_map: EffectMap, effect: EffectDescriptor,
               *, limits: Limits = _DEFAULT_LIMITS) -> SavedReading:
    """Read an explicit preference, not the current runtime state of AE."""
    try:
        scope = snapshot.scope
        _check(scope.host_build == _SUPPORTED_BUILD and _token(scope.profile_id)
               and _token(scope.prefs_identity), "unverified_host_or_profile")
        _check(effect_map.scope == scope and effect_map.complete is True
               and type(effect_map.effects) is tuple and len(effect_map.effects) <= 32768
               and _token(effect_map.revision) and _token(snapshot.revision), "unverified_effect_map")
        _require_unique_effect(effect_map, effect)
        begin, end = _target_pref(snapshot.data, effect, limits)
    except _Unsupported as err:
        return SavedReading(SavedState.UNKNOWN, str(err))
    value = snapshot.data[begin:end]
    evidence = SavedEvidence(scope, snapshot.revision, sha256(snapshot.data).hexdigest(),
                             effect_map.revision, effect, (begin, end), value)
    state = SavedState.SAVED_ENABLED if value == b"01" else SavedState.SAVED_DISABLED
    return SavedReading(state, "explicit_preference", evidence)


def plan_toggle(snapshot: PrefsSnapshot, effect_map: EffectMap, effect: EffectDescriptor,
                expected: SavedEvidence | None, *, enabled: bool,
                limits: Limits = _DEFAULT_LIMITS) -> TogglePlan:
    """Return a synthetic byte proposal guarded by immutable preview evidence.

    No operation is performed, even if a real preference file provided these
    bytes. A future executor must re-observe and enforce the precondition
    within an exclusive, authorized Windows mutation transaction.
    """
    if type(enabled) is not bool:
        return TogglePlan(PlanKind.BLOCKED, "invalid_desired_state")
    if expected is None:
        return TogglePlan(PlanKind.BLOCKED, "missing_preview_evidence")
    reading = read_saved(snapshot, effect_map, effect, limits=limits)
    evidence = reading.evidence
    if evidence is None:
        return TogglePlan(PlanKind.BLOCKED, reading.reason)
    if expected != evidence:
        return TogglePlan(PlanKind.BLOCKED, "stale_preview")
    desired = b"01" if enabled else b"00"
    if evidence.value == desired:
        return TogglePlan(PlanKind.NO_CHANGE, "already_saved", evidence, snapshot.data)
    begin, end = evidence.span
    proposal = snapshot.data[:begin] + desired + snapshot.data[end:]
    return TogglePlan(PlanKind.PROPOSED, "replace_saved_token", evidence, proposal,
                      RuntimeState.RESTART_REQUIRED_IF_WRITTEN)
