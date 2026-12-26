"""E2.1 test adapters are memory-only; no user Windows/Adobe IO."""
from collections import Counter
from contextlib import contextmanager
from dataclasses import replace
import struct

import pytest

from ae_plugin_installer import ae_effect_display as d
from ae_plugin_installer import ae_effect_state as aes
from test_ae_effect_state import _pe, _pipl, _prefs, TEST_MATCH, FIXTURE_VERSION


SID = "S-1-5-21-666-777-888-1001"
OTHER_SID = "S-1-5-21-666-777-888-1002"
BASE = _pe((16000, 1033, _pipl()))
HUGE_SIZE = 48 * 1024 * 1024


def _id(number):
    return f"w1-{'a' * 16}-{number:032x}"


class MemoryLease:
    def __init__(self, source, stamp, blob):
        self.manager, self.stamp, self.blob = source, stamp, blob

    def read_at(self, offset, length):
        m = self.manager
        m.bytes += length
        m.ranges.append((self.stamp.subject_id, offset, length))
        if m.alter is not None:
            m.alter(self)
        available = self.blob[offset:offset+length]
        return available + b"\0" * (length - len(available))

    def unchanged(self):
        return self.stamp.subject_id not in self.manager.changed_sources


class MemoryPort:
    def __init__(self, selection, files, prefs=_prefs()):
        self.selection, self.files, self.prefs = selection, files, prefs
        self.bytes, self.ranges, self.opens, self.prefs_opened = 0, [], [], 0
        self.active, self.max_active = 0, 0
        self.stale = False
        self.changed_sources = set()
        self.alter = None
        self.alter_candidate = None
        self.alter_prefs = None
        self.scope = d.DisplayScope(selection.host_id, selection.inventory_revision, selection.selection_revision,
                                    "26.3.0.17", _id(1), SID, "logon-1", _id(2), _id(3), "scope-1")

    @contextmanager
    def begin(self, request):
        assert request == self.selection
        yield self

    def is_current(self, scope, prefs_stamp):
        return not self.stale and scope == self.scope and (
            prefs_stamp is None or prefs_stamp.generation == "prefs-1"
        )

    @contextmanager
    def _open(self, lease):
        if lease is not None:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        try:
            yield lease
        finally:
            if lease is not None:
                self.active -= 1

    def open_prefs(self):
        self.prefs_opened += 1
        if self.prefs is None:
            return self._open(None)
        stamp = d.SourceStamp(self.scope, None, "prefs-effects", _id(4), "prefs-1", len(self.prefs))
        if self.alter_prefs:
            stamp = self.alter_prefs(stamp)
        return self._open(MemoryLease(self, stamp, self.prefs))

    def open_candidate(self, subject):
        assert subject in self.selection.subject_ids
        self.opens.append(subject)
        row = self.files.get(subject)
        if row is None:
            return self._open(None)
        blob, size, number = row
        stamp = d.SourceStamp(self.scope, subject, "aex", _id(number), "aex-1", size)
        if self.alter_candidate:
            stamp = self.alter_candidate(stamp)
        return self._open(MemoryLease(self, stamp, blob))


def _request(*subjects, visible=()):
    return d.DisplayRequest("ae-host", "inventory-1", "selection-1", tuple(subjects), tuple(visible))


def _execute(port, **kw):
    batches = []
    notify = kw.pop("emit", None)
    def emit(batch):
        batches.append(batch)
        if notify:
            notify(batch)
    result = d.inspect_selected(port.selection, port, emit=emit, **kw)
    return result, batches


def _last(batches):
    return {row.subject_id: row for batch in batches for row in batch.rows}


def _row(port, **kw):
    result, batches = _execute(port, **kw)
    assert result.status == d.RunStatus.COMPLETE
    return next(iter(_last(batches).values()))


def test_one_batch_observes_saved_key_without_runtime_or_mapping_authority():
    req = _request("row-1")
    port = MemoryPort(req, {"row-1": (BASE, HUGE_SIZE, 100)})
    row = _row(port)
    assert row.runtime == d.RuntimeStatus.NOT_OBSERVED
    assert row.reason == "static_candidate_only"
    flag = row.keys[0]
    assert (flag.match_name, flag.effect_version) == (TEST_MATCH, FIXTURE_VERSION)
    assert flag.saved_flag == d.SavedFlag.OFF and flag.association == d.Association.CANDIDATE
    assert port.prefs_opened == 1 and port.max_active == 1 and port.active == 0
    assert all(not hasattr(x, attr) for x in (row, flag) for attr in (
        "effect_binding", "evidence", "binary_sha256", "complete", "can_toggle", "proposed_bytes",
    ))


def test_1600_large_logical_sources_viewport_first_exact_subjects_no_bulk_binary_reads():
    subjects = tuple(f"row-{i}" for i in range(1600))
    visible = tuple(reversed(subjects[-20:]))
    files = {}
    for i, subject in enumerate(subjects):
        name = f"EXAMPLE F{i}"
        files[subject] = (_pe((1, 1033, _pipl(name))), HUGE_SIZE, i + 100)
    prefs = b'["EXAMPLE F1599 525824"]\n"isEnabled" = 00\n'
    port = MemoryPort(_request(*subjects, visible=visible), files, prefs)
    reads_on_first_batch = []
    result, batches = _execute(port, emit=lambda b: reads_on_first_batch.append(tuple(port.opens)) if not reads_on_first_batch else None)
    assert result.status == d.RunStatus.COMPLETE and result.processed == 1600
    assert len(_last(batches)) == 1600 and reads_on_first_batch == [visible]
    assert tuple(row.subject_id for row in batches[0].rows) == visible
    assert all(b.processed <= b.total == 1600 and b.inventory_revision == "inventory-1" for b in batches)
    assert all(len(b.rows) <= 32 for b in batches)
    assert port.prefs_opened == 1 and port.max_active == 1 and not port.active
    assert port.bytes < 2 * 1024 * 1024  # 1600 logical 48 MiB files, only bounded resource ranges.
    assert max(n for _, _, n in port.ranges) <= 65536
    row = _last(batches)["row-1599"]
    assert row.keys[0].saved_flag == d.SavedFlag.OFF
    assert _last(batches)["row-0"].keys[0].saved_flag == d.SavedFlag.ABSENT


@pytest.mark.parametrize("data,expected", [
    (_prefs(value=b"01", eol=b"\n", with_bom=True), d.SavedFlag.ON),
    (b'["Others 42"]\n"isEnabled" = 01\n', d.SavedFlag.ABSENT),
    (_prefs(value=b"02"), d.SavedFlag.UNKNOWN),
    (_prefs().replace(b'"isEnabled" = 00', b'"isEnabled" = 00\n"IsEnabled" = 00', 1), d.SavedFlag.UNKNOWN),
    (_prefs() + f'["{TEST_MATCH.lower()} {FIXTURE_VERSION}"]\n"isEnabled" = 01\n'.encode(), d.SavedFlag.UNKNOWN),
    (_prefs(header=f'["{TEST_MATCH.lower()} {FIXTURE_VERSION}"]'.encode()), d.SavedFlag.UNKNOWN),
    (_prefs().replace(b"\r\n", b"\r"), d.SavedFlag.UNKNOWN),
    (None, d.SavedFlag.UNKNOWN),
])
def test_preferences_projection_uses_exact_valid_observed_value(data, expected):
    port = MemoryPort(_request("r1"), {"r1": (BASE, len(BASE), 100)}, data)
    assert _row(port).keys[0].saved_flag == expected


@pytest.mark.parametrize("blob", [
    _pe((4, 1033, _pipl()), (5, 1033, _pipl("Other", 718))),
    _pe((4, 1033, _pipl()), (4, 1049, _pipl("Local")), (5, 1033, _pipl("Other", 718))),
    _pe((4, 1033, _pipl()), (4, 1049, _pipl(kind=b"AEgp"))),
    _pe((4, 1033, _pipl(extra=((b"eMNA", b"\4TEST"),)))),
    _pe((4, 1033, _pipl()), (4, 1033, _pipl("Duplicate"))),
    b"MZinvalid",
])
def test_selected_range_PiPL_parser_parity_with_foundation(blob):
    foundation = aes.inspect_aex(blob, file_identity="fixture")
    port = MemoryPort(_request("r1"), {"r1": (blob, len(blob), 100)})
    row = _row(port)
    assert {(f.resource_id, f.language, f.match_name, f.effect_version) for f in row.keys} == {
        (f.resource_id, f.language, f.match_name, f.effect_version) for f in foundation.effects
    }
    for hit in row.keys:
        if hit.match_name == TEST_MATCH and len(row.keys) != 3:
            assert hit.saved_flag == d.SavedFlag.OFF
        if len(row.keys) == 3 and hit.resource_id == 4:
            assert hit.association == d.Association.AMBIGUOUS


def test_late_collision_revises_previously_emitted_candidate_without_negative_authority():
    second = _pe((1, 1033, _pipl(TEST_MATCH, FIXTURE_VERSION + 1)))
    req = _request("first", "later", visible=("first",))
    port = MemoryPort(req, {"first": (BASE, len(BASE), 100), "later": (second, len(second), 101)})
    _, batches = _execute(port)
    assert batches[0].rows[0].keys[0].association == d.Association.CANDIDATE
    final = _last(batches)
    assert final["first"].keys[0].association == final["later"].keys[0].association == d.Association.AMBIGUOUS
    # The exact saved key's independent value remains displayable only as key details.
    assert final["first"].keys[0].saved_flag == d.SavedFlag.OFF


def test_scope_and_wrong_candidate_subject_are_rejected_before_matching_bytes():
    req = _request("r1")
    port = MemoryPort(req, {"r1": (BASE, len(BASE), 100)})
    port.scope = replace(port.scope, build="26.4.0.1")
    result, batches = _execute(port)
    assert result.status == d.RunStatus.UNAVAILABLE and not batches and not port.ranges
    port.scope = replace(port.scope, build="26.3")
    port.alter_prefs = lambda stamp: replace(stamp, scope=replace(stamp.scope, sid=OTHER_SID))
    result, batches = _execute(port)
    assert result.status == d.RunStatus.UNAVAILABLE and not batches and not port.ranges
    port.alter_prefs = None
    port.alter_candidate = lambda stamp: replace(stamp, subject_id="foreign-subject")
    row = _row(port)
    assert row.reason == "unverified_candidate_source" and not row.keys
    assert all(subject is None for subject, _, _ in port.ranges)


def test_absent_dynamic_host_candidate_or_malformed_PiPL_does_not_hide_unrelated_saved_key():
    req = _request("unsupported", "dynamic", "good")
    no_effect = _pe((1, 1033, _pipl(kind=b"AEgp")))
    port = MemoryPort(req, {"dynamic": (no_effect, len(no_effect), 50), "good": (BASE, len(BASE), 51)})
    rows = _last(_execute(port)[1])
    assert not rows["unsupported"].keys and not rows["dynamic"].keys
    assert rows["good"].keys[0].saved_flag == d.SavedFlag.OFF


def test_cancellation_and_staleness_release_leases_and_do_not_publish_more():
    req = _request("first", "later", visible=("first",))
    port = MemoryPort(req, {s: (BASE, len(BASE), i+100) for i,s in enumerate(req.subject_ids)})
    def cancel():
        return bool(port.opens and port.opens[-1] == "later")
    result, batches = _execute(port, cancel=cancel)
    assert result.status == d.RunStatus.CANCELLED and port.active == 0
    assert len(batches) == 1 and batches[0].rows[0].subject_id == "first"
    port = MemoryPort(req, {s: (BASE, len(BASE), i+100) for i,s in enumerate(req.subject_ids)})
    result, batches = _execute(port, emit=lambda _: setattr(port, "stale", True))
    assert result.status == d.RunStatus.STALE and port.active == 0
    assert len(batches) == 1 and port.opens == ["first"]


def test_range_budget_and_source_change_cannot_claim_saved_observation():
    req = _request("r1")
    port = MemoryPort(req, {"r1": (BASE, HUGE_SIZE, 100)})
    row = _row(port, budgets=d.DisplayBudgets(candidate_bytes=32))
    assert not row.keys and row.reason == "candidate_range_limit"
    assert not any(subject == "r1" for subject, _, _ in port.ranges)
    port = MemoryPort(req, {"r1": (BASE, HUGE_SIZE, 100)})
    port.alter = lambda lease: port.changed_sources.add(lease.stamp.subject_id) if lease.stamp.subject_id else None
    row = _row(port)
    assert not row.keys and row.reason == "candidate_source_changed"


def test_invalid_opaque_ids_and_viewport_are_rejected_without_using_port():
    for request in (_request("D:/private/file.aex"), _request("r1", "r1"), _request("r1", visible=("other",))):
        result = d.inspect_selected(request, None, emit=lambda _: pytest.fail("unexpected update"))
        assert result.status == d.RunStatus.UNAVAILABLE and result.reason == "invalid_display_request"




def test_reused_physical_id_with_diverged_subjects_is_not_positive_per_key_evidence():
    other = _pe((1, 1033, _pipl("Other", 718)))
    req = _request("first", "alias", visible=("first",))
    port = MemoryPort(req, {"first": (BASE, len(BASE), 100), "alias": (other, len(other), 100)})
    _, batches = _execute(port)
    assert batches[0].rows[0].keys[0].saved_flag == d.SavedFlag.OFF
    final = _last(batches)
    assert all(r.reason == "ambiguous_physical_source" and
               all(k.association == d.Association.AMBIGUOUS and k.saved_flag == d.SavedFlag.UNKNOWN
                   for k in r.keys) for r in final.values())


def test_independent_refreshes_carry_distinct_epoch_even_at_same_selection_revision():
    req = _request("r1")
    files = {"r1": (BASE, len(BASE), 100)}
    run_a, batches_a = _execute(MemoryPort(req, files))
    run_b, batches_b = _execute(MemoryPort(req, files))
    assert batches_a[0].host_id == batches_b[0].host_id == req.host_id
    assert batches_a[0].epoch == run_a.epoch and batches_b[0].epoch == run_b.epoch
    assert run_a.epoch != run_b.epoch


def test_too_large_PE_and_wrong_resource_rva_never_read_declared_body():
    invalid = bytearray(BASE)
    struct.pack_into("<I", invalid, 0x98 + 128, 0x99999999)
    req = _request("invalid", "oversize")
    port = MemoryPort(req, {"invalid": (bytes(invalid), HUGE_SIZE, 100),
                            "oversize": (BASE, 128 * 1024 * 1024, 101)})
    rows = _last(_execute(port)[1])
    assert not rows["invalid"].keys and not rows["oversize"].keys
    assert rows["invalid"].reason == "invalid_resource_rva"
    assert all(subject != "oversize" and start < 0x1000 for subject, start, _ in port.ranges)


@pytest.mark.parametrize("data", [
    _prefs(with_bom=True),
    _prefs(value=b"01", eol=b"\n"),
    _prefs(value=b"xx"),
    _prefs(header=f'["{TEST_MATCH.lower()} {FIXTURE_VERSION}"]'.encode()),
    _prefs() + f'["{TEST_MATCH} {FIXTURE_VERSION}"]\n"isEnabled" = 00\n'.encode(),
    b'["Unrelated 11"]\n"isEnabled" = 00\n',
])
def test_explicit_saved_results_agree_with_foundation_without_fabricating_map_authority(data):
    scope = aes.HostScope("26.3", "profile-a", "prefs-a")
    effect = aes.inspect_aex(BASE, file_identity="fixture").effects[0]
    complete_map = aes.EffectMap(scope, "effect-map-a", True, (effect,))
    real = aes.read_saved(aes.PrefsSnapshot(scope, "prefs-rev-a", data), complete_map, effect)
    port = MemoryPort(_request("r1"), {"r1": (BASE, len(BASE), 100)}, data)
    seen = _row(port).keys[0].saved_flag
    assert (seen == d.SavedFlag.ON) == (real.state == aes.SavedState.SAVED_ENABLED)
    assert (seen == d.SavedFlag.OFF) == (real.state == aes.SavedState.SAVED_DISABLED)




@pytest.mark.parametrize("first,second", [("good","bad"), ("bad","good")])
@pytest.mark.parametrize("malformed", [b"MZ not a PE", b"", b"MZ" + b"\0" * 62])
def test_malformed_same_physical_alias_revokes_partial_association_in_both_orders(first, second, malformed):
    req = _request(first, second, visible=(first,))
    port = MemoryPort(req, {"good": (BASE, len(BASE), 100), "bad": (malformed, len(malformed), 100)})
    run, batches = _execute(port)
    assert run.status == d.RunStatus.COMPLETE
    final = _last(batches)
    assert not final["bad"].keys
    assert {row.reason for row in final.values()} == {"ambiguous_physical_source"}
    assert final["good"].keys[0].association == d.Association.AMBIGUOUS
    assert final["good"].keys[0].saved_flag == d.SavedFlag.UNKNOWN
    if first == "good":
        assert batches[0].rows[0].keys[0].saved_flag == d.SavedFlag.OFF
        assert any(row.subject_id == "good" for batch in batches[1:] for row in batch.rows)


@pytest.mark.parametrize("key_slots,expected_candidate_content", [(1,False), (2,True)])
def test_verified_alias_survives_slot_exhaustion_before_or_after_PiPL_parse(key_slots, expected_candidate_content):
    two = _pe((1, 1033, _pipl("Other", 718)),(2, 1033,_pipl("Third", 719)))
    req = _request("good", "alias", visible=("good",))
    port = MemoryPort(req, {"good": (BASE, len(BASE), 100), "alias": (two, len(two), 100)})
    run, batches = _execute(port,budgets=d.DisplayBudgets(key_slots=key_slots))
    assert run.status == d.RunStatus.COMPLETE and port.opens == ["good","alias"]
    assert any(subject == "alias" for subject,_,_ in port.ranges) == expected_candidate_content
    final = _last(batches)
    assert not final["alias"].keys and final["alias"].reason == "ambiguous_physical_source"
    assert final["good"].keys[0].saved_flag == d.SavedFlag.UNKNOWN


def test_verified_alias_survives_request_byte_cap_without_attempting_more_read_at():
    req = _request("good", "alias", visible=("good",))
    files = {s: (BASE,len(BASE),100) for s in req.subject_ids}
    only = MemoryPort(_request("good"), {"good": files["good"]})
    _execute(only)
    size = sum(length for subject,_,length in only.ranges if subject == "good")
    port = MemoryPort(req,files)
    run,batches = _execute(port,budgets=d.DisplayBudgets(request_bytes=size))
    assert run.status == d.RunStatus.COMPLETE
    assert port.opens == ["good","alias"] and not any(subject == "alias" for subject,_,_ in port.ranges)
    assert _last(batches)["good"].keys[0].saved_flag == d.SavedFlag.UNKNOWN


def test_malformed_distinct_physical_object_does_not_revoke_observed_saved_key():
    req = _request("good", "bad", visible=("good",))
    port = MemoryPort(req, {"good": (BASE,len(BASE),100), "bad": (b"MZ",2,101)})
    _, batches = _execute(port)
    final = _last(batches)
    assert not final["bad"].keys and final["bad"].reason == "invalid_pe_header"
    assert final["good"].keys[0].association == d.Association.CANDIDATE
    assert final["good"].keys[0].saved_flag == d.SavedFlag.OFF


def test_stale_epoch_does_not_publish_alias_retro_update_and_requires_full_discard():
    req = _request("good", "bad", visible=("good",))
    port = MemoryPort(req, {"good": (BASE,len(BASE),100), "bad": (b"MZ",2,100)})
    def stale_on_open(stamp):
        if stamp.subject_id == "bad":
            port.stale = True
        return stamp
    port.alter_candidate = stale_on_open
    run,batches = _execute(port)
    assert run.status == d.RunStatus.STALE and run.discard_epoch
    assert len(batches) == 1 and batches[0].epoch == run.epoch
    assert [row.subject_id for row in batches[0].rows] == ["good"]
    assert port.active == 0

