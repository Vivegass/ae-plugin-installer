"""Synthetic PE and settings bytes only; no AE profile, kernel loader, or filesystem mutation."""

import hashlib
import struct
from dataclasses import replace

import pytest

from ae_plugin_installer import ae_effect_state as aes


BUILD = aes.HostScope("26.3", "profile-a", "prefs-object-a")
FIXTURE_VERSION = 525824
TEST_MATCH = "EXAMPLE Filter With Spaces"
HEADER = f'["{TEST_MATCH} {FIXTURE_VERSION}"]'.encode("ascii")
BOM = b"\xef\xbb\xbf"


def _pipl(name=TEST_MATCH, version=FIXTURE_VERSION, *, extra=(), kind=b"eFKT"):
    name = name.encode("ascii") if isinstance(name, str) else name
    props = [(b"kind", kind[::-1]), (b"eMNA", bytes((len(name),)) + name),
             (b"eVER", struct.pack("<I", version)), *extra]
    result = bytearray(b"\x01\x00" + struct.pack("<II", 0, len(props)))
    for key, value in props:
        result += struct.pack("<4s4sII", b"MIB8", key[::-1], 0, len(value))
        result += value + b"\0" * ((-len(value)) % 4)
    return bytes(result)


def _pe(*resources, resource_type="PiPL"):
    """Build only a PE header and its resource tree, with no executable section."""
    by_id = {}
    for resource_id, language, payload in resources:
        by_id.setdefault(resource_id, []).append((language, payload))
    type_dir = 24
    lang_base = type_dir + 16 + 8 * len(by_id)
    leaf_base = lang_base + sum(16 + 8 * len(group) for group in by_id.values())
    type_name = leaf_base + 16 * len(resources)
    type_bytes = struct.pack("<H", len(resource_type)) + resource_type.encode("utf-16-le")
    payload_base = type_name + len(type_bytes)
    tree = bytearray(payload_base)
    struct.pack_into("<HH", tree, 12, 1, 0)
    struct.pack_into("<II", tree, 16, 0x80000000 | type_name, 0x80000000 | type_dir)
    struct.pack_into("<HH", tree, type_dir + 12, 0, len(by_id))
    tree[type_name:type_name + len(type_bytes)] = type_bytes
    lang_dir, leaf = lang_base, leaf_base
    for idx, (resource_id, group) in enumerate(by_id.items()):
        struct.pack_into("<II", tree, type_dir + 16 + 8 * idx, resource_id, 0x80000000 | lang_dir)
        struct.pack_into("<HH", tree, lang_dir + 12, 0, len(group))
        for ordinal, (language, payload) in enumerate(group):
            struct.pack_into("<II", tree, lang_dir + 16 + 8 * ordinal, language, leaf)
            struct.pack_into("<IIII", tree, leaf, 0x1000 + len(tree), len(payload), 0, 0)
            tree += payload
            leaf += 16
        lang_dir += 16 + 8 * len(group)

    hdr = bytearray(0x400)
    hdr[:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 1, 0, 0, 0, 240, 0)
    opt = 0x98
    struct.pack_into("<H", hdr, opt, 0x20B)
    struct.pack_into("<I", hdr, opt + 108, 16)
    struct.pack_into("<II", hdr, opt + 112 + 16, 0x1000, len(tree))
    section = opt + 240
    struct.pack_into("<8sIIII", hdr, section, b".rsrc", len(tree), 0x1000, len(tree), len(hdr))
    return bytes(hdr + tree)

def _index(*resources, file_id="fixture-binary-a", complete=True, scope=BUILD, revision="index:1"):
    blob = _pe(*(resources or ((16000, 1033, _pipl()),)))
    scan = aes.inspect_aex(blob, file_identity=file_id)
    return aes.EffectMap(scope, revision, complete, scan.effects)


def _prefs(*, value=b"00", eol=b"\r\n", with_bom=False, header=HEADER):
    prefix = BOM if with_bom else b""
    return prefix + eol.join((b"; synthetic preamble", b'["Unrelated 123"]',
                             b'  "future_key" = value', b"", header,
                             b'\t"isEnabled" = ' + value, b'\t"isMultithreadEnabled" = 01',
                             b'; unicode: ' + "пример".encode(), b"",
                             b'["Another Effect 42"]', b'"isEnabled" = 00', b""))


def _snapshot(data=None, *, revision="prefs:1", scope=BUILD):
    return aes.PrefsSnapshot(scope, revision, _prefs() if data is None else data)


def test_pipl_resources_are_effect_descriptors_not_file_titles_or_product_versions():
    second = 0x123456
    blob = _pe((16000, 1033, _pipl()), (16001, 1033, _pipl("EXAMPLE Aux", second)),
               (16002, 1033, _pipl("EXAMPLE General", kind=b"AEgp")))
    scan = aes.inspect_aex(blob, file_identity="logical-binary-id")
    assert scan.status == aes.ScanStatus.VERIFIED
    assert [(e.resource_id, e.language, e.match_name, e.effect_version) for e in scan.effects] == [
        (16000, 1033, TEST_MATCH, FIXTURE_VERSION), (16001, 1033, "EXAMPLE Aux", second),
    ]
    assert all(e.file_identity == "logical-binary-id" for e in scan.effects)
    assert all(e.binary_sha256 == hashlib.sha256(blob).hexdigest() for e in scan.effects)


@pytest.mark.parametrize("blob", [
    b"not PE",
    _pe((1, 1033, _pipl()))[:-1],
    _pe((1, 1033, b"wrong PiPL")),
    _pe((1, 1033, _pipl(extra=((b"eMNA", b"\x04ABCD"),)))),
    _pe((1, 1033, _pipl(b"T\xff"))),
    _pe((1, 1033, _pipl(b"bad\r\nid"))),
    _pe((1, 1033, _pipl()), (1, 1033, _pipl("Duplicate resource"))),
])
def test_bad_pe_or_pipl_fails_closed_without_trusting_partial_map(blob):
    result = aes.inspect_aex(blob, file_identity="fixture")
    assert result.status == aes.ScanStatus.UNKNOWN and not result.effects


def test_bounded_input_resources_and_declared_policy():
    blob = _pe((1, 1033, _pipl()), (2, 1033, _pipl("Second")))
    assert aes.inspect_aex(blob, file_identity="f", limits=replace(aes.Limits(), pe_bytes=len(blob)-1)).status == aes.ScanStatus.UNKNOWN
    assert aes.inspect_aex(blob, file_identity="f", limits=replace(aes.Limits(), resource_entries=1)).status == aes.ScanStatus.UNKNOWN
    assert aes.inspect_aex(blob, file_identity="f", limits=replace(aes.Limits(), properties=2)).status == aes.ScanStatus.UNKNOWN
    snap = _snapshot()
    seen = aes.read_saved(snap, _index(), _index().effects[0],
                         limits=replace(aes.Limits(), prefs_bytes=len(snap.data)-1))
    assert seen.state == aes.SavedState.UNKNOWN and seen.evidence is None


def test_unsupported_host_architecture_and_no_pipl_do_not_claim_state():
    blob = bytearray(_pe((1, 1033, _pipl())))
    struct.pack_into("<H", blob, 0x84, 0xAA64)
    assert aes.inspect_aex(bytes(blob), file_identity="f").status == aes.ScanStatus.UNKNOWN
    assert aes.inspect_aex(_pe((1, 1033, _pipl(kind=b"AEgp")),), file_identity="f").status == aes.ScanStatus.UNKNOWN


@pytest.mark.parametrize("eol,bom", [(b"\r\n", False), (b"\n", True), (b"\r\n", True), (b"\n", False)])
def test_exact_read_and_pure_write_plan_are_byte_preserving(eol, bom):
    data = _prefs(eol=eol, with_bom=bom)
    snap = _snapshot(data)
    index = _index()
    descriptor = index.effects[0]
    prev = aes.read_saved(snap, index, descriptor)
    assert prev.state == aes.SavedState.SAVED_DISABLED
    assert prev.runtime_state == aes.RuntimeState.NOT_OBSERVED
    assert prev.evidence.sha256 == hashlib.sha256(data).hexdigest()
    assert prev.evidence.scope == BUILD and prev.evidence.revision == "prefs:1"
    plan = aes.plan_toggle(snap, index, descriptor, prev.evidence, enabled=True)
    old = b'\t"isEnabled" = 00'
    pos = data.index(old) + len(old) - 1
    assert plan.kind == aes.PlanKind.PROPOSED
    assert plan.runtime_state == aes.RuntimeState.RESTART_REQUIRED_IF_WRITTEN
    assert plan.precondition == prev.evidence and plan.precondition_span == (pos-1, pos+1)
    assert plan.proposed_bytes == data[:pos] + b"1" + data[pos+1:]
    assert snap.data == data and b'"isMultithreadEnabled" = 01' in plan.proposed_bytes
    post = aes.read_saved(_snapshot(plan.proposed_bytes, revision="prefs:2"), index, descriptor)
    assert post.state == aes.SavedState.SAVED_ENABLED
    assert post.runtime_state == aes.RuntimeState.NOT_OBSERVED
    nochange = aes.plan_toggle(snap, index, descriptor, prev.evidence, enabled=False)
    assert nochange.kind == aes.PlanKind.NO_CHANGE and nochange.proposed_bytes == data
    assert nochange.runtime_state == aes.RuntimeState.NOT_OBSERVED


@pytest.mark.parametrize("make_data", [
    lambda a: a.replace(HEADER, b'["Other 525824"]'),
    lambda a: a.replace(HEADER, f'["{TEST_MATCH} 525825"]'.encode()),
    lambda a: a.replace(HEADER, f'["{TEST_MATCH} 0525824"]'.encode()),
    lambda a: a + HEADER + b'\r\n"isEnabled" = 01\r\n',
    lambda a: a.replace(b'"isEnabled" = 00', b'"isEnabled" = 00\r\n"isEnabled" = 01', 1),
    lambda a: a.replace(b'"isEnabled" = 00', b'"IsEnabled" = 00', 1),
    lambda a: a.replace(b'"isEnabled" = 00', b'"isEnabled" = 02', 1),
    lambda a: a.replace(b'"isEnabled" = 00', b'"isEnabled" = "00"', 1),
    lambda a: a.replace(b'"isEnabled" = 00', b'"future" = 00', 1),
    lambda a: a.replace(b'["Unrelated 123"]', b'[unrecognized section]'),
    lambda a: b"\xff\xfe"+a,
    lambda a: a + b"\x00",
    lambda a: a.replace(b"\r\n",b"\r"),
])
def test_unknown_section_encoding_or_value_cannot_create_or_guess(make_data):
    snap = _snapshot(make_data(_prefs()))
    index = _index()
    effect = index.effects[0]
    seen = aes.read_saved(snap,index,effect)
    assert seen.state == aes.SavedState.UNKNOWN and seen.evidence is None
    blocked = aes.plan_toggle(snap,index,effect,seen.evidence,enabled=True)
    assert blocked.kind == aes.PlanKind.BLOCKED and blocked.proposed_bytes is None


def test_noop_preserves_mixed_line_endings_and_unterminated_last_line():
    data = _prefs(with_bom=True).replace(b"\r\n", b"\n", 1)[:-2]
    snap = _snapshot(data)
    index = _index()
    e = index.effects[0]
    before = aes.read_saved(snap,index,e)
    plan = aes.plan_toggle(snap,index,e,before.evidence,enabled=False)
    assert plan.kind == aes.PlanKind.NO_CHANGE and plan.proposed_bytes == data


def test_ambiguous_names_across_files_resources_languages_or_versions_remain_unknown():
    index = _index()
    e = index.effects[0]
    b = _index(file_id="different-physical-file").effects[0]
    changed = _index((16000,1033,_pipl(version=FIXTURE_VERSION+1)), file_id="different").effects[0]
    same_file = _index((16000,1033,_pipl()),(16000,1049,_pipl()))
    for bad in (replace(index,effects=(e,b)),replace(index,effects=(e,changed)),
                replace(index,effects=(e,e)),same_file):
        result = aes.read_saved(_snapshot(),bad,bad.effects[0])
        assert result.state == aes.SavedState.UNKNOWN and result.evidence is None
    versioned = _snapshot(_prefs()+f'["{TEST_MATCH} {FIXTURE_VERSION+1}"]\n"isEnabled" = 01\n'.encode())
    assert aes.read_saved(versioned,index,e).state == aes.SavedState.SAVED_DISABLED


def test_scoped_profile_and_map_are_prerequisites_unknown_means_unknown():
    good = _index()
    e = good.effects[0]
    snap = _snapshot()
    for bad_scope in (replace(BUILD, host_build="26.0"),replace(BUILD, profile_id="different"),
                      replace(BUILD, prefs_identity="different")):
        result = aes.read_saved(replace(snap,scope=bad_scope),good,e)
        assert result.state == aes.SavedState.UNKNOWN
    for bad_index in (replace(good,complete=False),replace(good,effects=()),replace(good,revision="")):
        assert aes.read_saved(snap,bad_index,e).state == aes.SavedState.UNKNOWN
    bad_target = replace(e,resource_id=16001)
    assert aes.read_saved(snap,good,bad_target).state == aes.SavedState.UNKNOWN


def test_stale_preview_rejected_for_unrelated_edit_new_revision_or_changed_source_evidence():
    snap = _snapshot()
    index = _index()
    e = index.effects[0]
    original = aes.read_saved(snap,index,e).evidence
    for newer,source,selected in (
        (replace(snap,data=snap.data.replace(b"preamble",b"new text")),index,e),
        (replace(snap,revision="prefs:2"),index,e),
        (snap,replace(index,revision="index:2"),e),
        (replace(snap,scope=replace(BUILD,prefs_identity="new object")),index,e),
        (snap,_index(file_id="new physical binary"),_index(file_id="new physical binary").effects[0]),
    ):
        result = aes.plan_toggle(newer,source,selected,original,enabled=True)
        assert result.kind == aes.PlanKind.BLOCKED and result.proposed_bytes is None
    with pytest.raises(AttributeError):
        original.sha256 = "mutable"


def test_case_variant_of_windows_resource_type_and_numeric_version_are_exact():
    blob = _pe((12, 1033, _pipl("Example V2", 0x12345678)), resource_type="PIPL")
    found = aes.inspect_aex(blob, file_identity="one").effects
    assert len(found) == 1 and found[0].effect_version == 0x12345678
    good = aes.EffectMap(BUILD, "i1", True, found)
    header = b'["Example V2 ' + str(0x12345678).encode() + b'"]'
    snap = _snapshot(_prefs(header=header))
    assert aes.read_saved(snap, good, found[0]).state == aes.SavedState.SAVED_DISABLED
    bad_rva = bytearray(blob)
    struct.pack_into("<I", bad_rva, 0x98 + 128, 0x99999999)
    assert aes.inspect_aex(bytes(bad_rva), file_identity="one").status == aes.ScanStatus.UNKNOWN


def test_caller_cannot_relax_budgets_or_mutate_a_map_collection_in_place():
    with pytest.raises(ValueError):
        aes.Limits(prefs_bytes=128*1024*1024)
    good = _index()
    mutable_map = replace(good,effects=list(good.effects))
    assert aes.read_saved(_snapshot(),mutable_map,good.effects[0]).state == aes.SavedState.UNKNOWN



@pytest.mark.parametrize("second_name,second_version", [
    ("EXAMPLE Alternate Locale", FIXTURE_VERSION),
    (TEST_MATCH, FIXTURE_VERSION + 1),
    (TEST_MATCH, FIXTURE_VERSION),
])
def test_localized_resource_id_cannot_infer_active_host_language(second_name, second_version):
    index = _index((16000, 1033, _pipl()), (16000, 1049, _pipl(second_name, second_version)))
    assert len(index.effects) == 2  # Static inspection reports both leaves, not a loaded effect.
    for effect in index.effects:
        header = f'["{effect.match_name} {effect.effect_version}"]'.encode("ascii")
        snap = _snapshot(_prefs(header=header))
        alternate_map = _index((16000, effect.language, _pipl(effect.match_name, effect.effect_version)))
        clean = aes.read_saved(snap, alternate_map, alternate_map.effects[0])
        assert clean.evidence is not None
        seen = aes.read_saved(snap, index, effect)
        plan = aes.plan_toggle(snap, index, effect, clean.evidence, enabled=True)
        assert seen.state == aes.SavedState.UNKNOWN and seen.evidence is None
        assert seen.reason == plan.reason == "unresolved_pipl_language"
        assert plan.kind == aes.PlanKind.BLOCKED and plan.proposed_bytes is None

    # A caller cannot turn a locale into positive evidence by filtering out its sibling.
    trimmed = replace(index, effects=index.effects[:1])
    seen = aes.read_saved(_snapshot(), trimmed, trimmed.effects[0])
    assert seen.state == aes.SavedState.UNKNOWN and seen.evidence is None


@pytest.mark.parametrize("other_resource_id", [16000, 16001])
def test_effect_map_rejects_mixed_hashes_for_one_physical_file(other_resource_id):
    first = _index()
    selected = first.effects[0]
    later = _index((other_resource_id, 1033, _pipl("EXAMPLE Replaced Plugin")))
    assert selected.file_identity == later.effects[0].file_identity
    assert selected.binary_sha256 != later.effects[0].binary_sha256
    polluted = replace(first, effects=first.effects + later.effects)
    snap = _snapshot()
    clean = aes.read_saved(snap, first, selected)
    assert clean.evidence is not None
    result = aes.read_saved(snap, polluted, selected)
    plan = aes.plan_toggle(snap, polluted, selected, clean.evidence, enabled=True)
    assert result.state == aes.SavedState.UNKNOWN and result.evidence is None
    assert result.reason == plan.reason == "inconsistent_file_digest"
    assert plan.kind == aes.PlanKind.BLOCKED and plan.proposed_bytes is None


def test_physical_resource_slot_cannot_supply_two_descriptors_even_with_same_hash():
    index = _index()
    selected = index.effects[0]
    collision = replace(selected, match_name="EXAMPLE Contradictory PiPL")
    polluted = replace(index, effects=(selected, collision))
    snap = _snapshot()
    clean = aes.read_saved(snap, index, selected)
    read = aes.read_saved(snap, polluted, selected)
    plan = aes.plan_toggle(snap, polluted, selected, clean.evidence, enabled=True)
    assert read.state == aes.SavedState.UNKNOWN and read.evidence is None
    assert read.reason == plan.reason == "duplicate_physical_pipl_slot"
    assert plan.kind == aes.PlanKind.BLOCKED and plan.proposed_bytes is None


def test_distinct_resource_ids_are_usable_even_next_to_a_localized_resource():
    index = _index((16000, 1033, _pipl()), (16001, 1033, _pipl("EXAMPLE Aux", 0x123456)),
                   (16002, 1033, _pipl("EXAMPLE Local")), (16002, 1049, _pipl("EXAMPLE Other")))
    assert len({e.binary_sha256 for e in index.effects}) == 1
    for effect in index.effects[:2]:
        header = f'["{effect.match_name} {effect.effect_version}"]'.encode("ascii")
        data = _prefs(header=header, with_bom=True)
        snap = _snapshot(data)
        read = aes.read_saved(snap, index, effect)
        assert read.state == aes.SavedState.SAVED_DISABLED
        plan = aes.plan_toggle(snap, index, effect, read.evidence, enabled=True)
        assert plan.kind == aes.PlanKind.PROPOSED
        assert plan.proposed_bytes == data.replace(b'"isEnabled" = 00', b'"isEnabled" = 01', 1)


def test_same_resource_with_mixed_effect_kind_cannot_hide_a_localization():
    blob = _pe((16000, 1033, _pipl()), (16000, 1049, _pipl("EXAMPLE General", kind=b"AEgp")))
    scan = aes.inspect_aex(blob, file_identity="localized-mixed-resource")
    assert scan.status == aes.ScanStatus.UNKNOWN and not scan.effects
    assert scan.reason == "inconsistent_localized_pipl_kind"

