"""E1 fixture-only bridge: these files contain PE resources, never actual binaries."""
from collections import Counter
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import stat

import pytest

from ae_plugin_installer import ae_effect_reader as reader
from ae_plugin_installer import ae_effect_state as aes
from ae_plugin_installer import inventory as inv
from test_ae_effect_state import _pe, _pipl, _prefs, TEST_MATCH, FIXTURE_VERSION


SID = "S-1-5-21-111-222-333-1001"
OTHER_SID = "S-1-5-21-111-222-333-1002"
BASE = _pe((16000, 1033, _pipl()))
OTHER = _pe((1, 1033, _pipl("EXAMPLE Aux", 701)))
AUX_SECTION = b'["EXAMPLE Aux 701"]\n"isEnabled" = 01\n'


class FixturePort:
    """Only plaintext fixture paths below pytest's private root. No OS discovery."""
    def __init__(self, base, context, revision):
        self.base, self.context, self.revision = base, context, revision
        self.reads, self.inspections, self.counts = [], [], Counter()
        self.alter_read = self.alter_stamp = self.alter_membership = None
        self.change_context = self.change_revision = None
        self.membership_checks = 0

    def current_context(self, host):
        assert str(host) == str(self.context.host)
        return self.context if self.change_context is None else self.change_context()

    def current_inventory_revision(self):
        return self.revision if self.change_revision is None else self.change_revision()

    def observe_aex_membership(self, context, max_files):
        assert context == self.context
        self.membership_checks += 1
        roots = (inv.ScanRoot("ae_plugins", context.host / "Support Files" / "Plug-ins", context.host),
                 inv.ScanRoot("mediacore", context.media_core_root))
        for root in roots:
            assert root.path.is_relative_to(self.base)
        actual = inv.scan(inv.Roots(roots, (context.host,)))
        if not actual.complete or len(actual.entries) > max_files or any(r.kind != "aex" for r in actual.entries):
            return None
        root_proofs = tuple(reader.RootWitness(
            root.path, f"fs:{st.st_dev:x}:{st.st_ino:x}", True, True, True)
            for root in roots for st in (root.path.lstat(),))
        files = tuple(self.stat_file(context, entry.location) for entry in actual.entries)
        if any(f is None for f in files):
            return None
        proof = reader.AexMembership(context, True, root_proofs, files)
        return proof if self.alter_membership is None else self.alter_membership(proof, self.membership_checks)

    def stat_file(self, context, path):
        assert context == self.context
        self.inspections.append(path)
        # This test port may only touch its own fixture tree.
        assert path.is_relative_to(self.base)
        try:
            for d in reversed((path, *path.parents)):
                if d == self.base or d.is_relative_to(self.base):
                    st = d.lstat()
                    if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                        return None
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        ident = f"fs:{st.st_dev:x}:{st.st_ino:x}"
        generation = f"{st.st_mtime_ns:x}:{st.st_ctime_ns:x}"
        proof = reader.FileWitness(path, ident, generation, st.st_size, st.st_nlink, True, True, True)
        return proof if self.alter_stamp is None else self.alter_stamp(proof)

    def read_file(self, context, expected, limit):
        assert context == self.context
        current = self.stat_file(context, expected.path)
        if current != expected or current.size > limit:
            return None
        self.reads.append(expected.path)
        self.counts[expected.path] += 1
        with expected.path.open("rb") as handle:
            data = handle.read(limit + 1)
        if self.stat_file(context, expected.path) != expected or len(data) > limit:
            return None
        result = reader.ReadBlob(expected, data)
        return result if self.alter_read is None else self.alter_read(result, self.counts[expected.path])


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(inv, "_windows_local_drive", lambda drive: drive.casefold() == tmp_path.drive.casefold())
    host = tmp_path / "synthetic After Effects"
    plug = host / "Support Files" / "Plug-ins"
    common = tmp_path / "Adobe Common" / "MediaCore"
    profile = tmp_path / "fixture-user"
    roaming = profile / "AppData" / "Roaming"
    prefs = roaming / "Adobe" / "After Effects" / "26.3" / "Adobe After Effects 26.3 Prefs-effects.txt"
    prefs.parent.mkdir(parents=True)
    plug.mkdir(parents=True)
    common.mkdir(parents=True)
    aex, aux = plug / "Fixture.aex", common / "Shared fixture.aex"
    aex.write_bytes(BASE)
    aux.write_bytes(OTHER)
    prefs.write_bytes(_prefs() + AUX_SECTION)
    context = reader.LocalContext(host, "26.3", "host-file-1", "host-1", SID, SID, profile, roaming,
                                  "profile-file-1", "profile-1", common)
    return (tmp_path, context, (inv.ScanRoot("ae_plugins", plug, host), inv.ScanRoot("mediacore", common)),
            aex, aux, prefs)


def _request(env):
    base, context, roots, aex, aux, _ = env
    snap = inv.scan(inv.Roots(roots, (context.host,)))
    assert snap.complete and len(snap.entries) == 2
    expected = {aex: sha256(aex.read_bytes()).hexdigest(), aux: sha256(aux.read_bytes()).hexdigest()}
    grants = tuple(reader.AuthorizedAex(row.physical_id, expected[row.location]) for row in snap.entries)
    return snap, context.host, grants, FixturePort(base, context, snap.revision)


def _refresh(req, **kw):
    snap, host, grants, port = req
    return reader.refresh_effects(snap, host, grants, port=port, **kw)


def _unknown(result, reason=None):
    assert result.status == reader.RefreshStatus.UNKNOWN and not result.binaries
    if reason:
        assert result.reason == reason


def test_explicit_refresh_binds_exact_profile_and_all_approved_AEX_without_runtime_claim(env):
    req = _request(env)
    snap, _, _, port = req
    _, context, _, aex, aux, prefs = env
    assert port.reads == []
    result = _refresh(req)
    assert result.status == reader.RefreshStatus.OBSERVED
    assert Counter(port.reads) == {aex: 2, aux: 2, prefs: 2}
    assert port.membership_checks == 3
    assert port.reads.index(prefs) > max(port.reads.index(aex), port.reads.index(aux))
    by_path = {b.path: b for b in result.binaries}
    one, two = by_path[aex], by_path[aux]
    assert one.inventory_revision == snap.revision
    assert one.context == context and one.binary.sha256 == sha256(BASE).hexdigest()
    assert one.prefs.sha256 == sha256(_prefs()+AUX_SECTION).hexdigest()
    assert len(one.membership_generation) == 64 and one.membership_generation == two.membership_generation
    assert one.prefs.identity == one.effects[0].saved.evidence.scope.prefs_identity
    assert one.effects[0].descriptor.match_name == TEST_MATCH
    assert one.effects[0].saved.state == aes.SavedState.SAVED_DISABLED
    assert two.effects[0].saved.state == aes.SavedState.SAVED_ENABLED
    assert all(f.saved.runtime_state == aes.RuntimeState.NOT_OBSERVED for b in result.binaries for f in b.effects)
    catalog = one.to_inventory_catalog()
    assert catalog.complete and catalog.profile == SID and catalog.sha256 == one.binary.sha256
    assert catalog.effects == (inv.EffectFact(TEST_MATCH, "unknown"),)
    assert not hasattr(result, "proposed_bytes") and not hasattr(one, "effect_binding")
    assert prefs.read_bytes() == _prefs() + AUX_SECTION


def test_no_native_provider_and_incomplete_selection_do_not_touch_files(env):
    snap, host, grants, port = _request(env)
    _unknown(reader.refresh_effects(snap, host, grants), "read_provider_unavailable")
    _unknown(reader.refresh_effects(snap, host, grants[:1], port=port), "authorization_set_incomplete")
    _unknown(reader.refresh_effects(snap, host, grants[:-1] + grants[:1], port=port), "invalid_authorization_set")
    assert not port.reads and not port.inspections


@pytest.mark.parametrize("change", [
    {"build": "26.0"}, {"profile_sid": OTHER_SID}, {"current_sid": "S-1-5-18"},
    {"host_identity": ""}, {"profile_identity": ""},
])
def test_unverified_context_is_not_a_path_authority(env, change):
    req = _request(env)
    port = req[3]
    port.context = replace(port.context, **change)
    _unknown(_refresh(req), "unverified_host_or_profile")
    assert not port.reads and not port.inspections


def test_remote_and_redirected_current_profile_roaming_are_rejected_before_io(env):
    req = _request(env)
    port = req[3]
    context = port.context
    for roaming in (env[0] / "other-user" / "AppData" / "Roaming", Path("//invalid-server/share/roaming")):
        port.context = replace(context, roaming_root=roaming)
        _unknown(_refresh(req), "unverified_roaming_root")
    assert not port.reads and not port.inspections


def test_inventory_must_be_current_scanned_and_cover_both_expected_roots(env):
    snap, host, grants, port = _request(env)
    for wrong, reason in (
        (replace(snap, cancelled=True), "incomplete_inventory"),
        (replace(snap, root_reports=snap.root_reports[:1]), "unverified_inventory_roots"),
        (replace(snap, ae_hosts=()), "unverified_inventory_host"),
        (replace(snap, revision="not-current"), "inventory_revision_changed"),
    ):
        _unknown(reader.refresh_effects(wrong, host, grants, port=port), reason)
    assert not port.reads and not port.inspections


def test_inventory_path_only_hardlink_and_duplicate_location_are_not_bindable(env):
    snap, host, grants, port = _request(env)
    row = snap.entries[0]
    resource = next(r for r in snap.resources if r.id == row.physical_id)
    for wrong, reason in (
        (replace(snap, entries=(replace(row, identity_kind="path_only"), *snap.entries[1:])), "unsafe_inventory_entry"),
        (replace(snap, resources=tuple(replace(r, locations=(row.location, row.location.with_name("Alias.aex")))
                                       if r == resource else r for r in snap.resources)), "unverified_physical_resource"),
        (replace(snap, entries=snap.entries + (row,)), "unverified_physical_resource"),
    ):
        _unknown(reader.refresh_effects(wrong, host, grants, port=port), reason)
    assert not port.reads and not port.inspections


@pytest.mark.parametrize("change", [
    {"local": False}, {"reparse_free": False}, {"canonical": False}, {"links": 2},
    {"physical_id": "unexpected-file"},
])
def test_file_witness_cannot_be_remote_aliased_or_different_object(env, change):
    req = _request(env)
    aex = env[3]
    port = req[3]
    port.alter_stamp = lambda stamp: replace(stamp, **change) if stamp.path == aex else stamp
    _unknown(_refresh(req), "unverified_source_file")
    assert not port.reads


def test_inplace_new_bytes_are_not_a_match_even_when_inventory_identity_survives(env):
    req = _request(env)
    aex, prefs = env[3], env[5]
    aex.write_bytes(_pe((16000, 1033, _pipl("Changed resource"))))
    _unknown(_refresh(req), "aex_digest_changed")
    assert prefs not in req[3].reads


@pytest.mark.parametrize("where", ["aex", "prefs"])
def test_digest_rechecked_when_bytes_change_with_same_reported_identity_and_revision(env, where):
    req = _request(env)
    port = req[3]
    which = env[3] if where == "aex" else env[5]
    def mutate(blob, count):
        return replace(blob, data=blob.data[:-1] + bytes((blob.data[-1] ^ 1,))) if count == 2 and blob.witness.path == which else blob
    port.alter_read = mutate
    _unknown(_refresh(req), "source_changed_during_refresh")


def test_context_change_between_AEX_and_prefs_prevents_cross_profile_read(env):
    req = _request(env)
    port = req[3]
    port.change_context = lambda: replace(port.context, current_sid=OTHER_SID) if port.reads else port.context
    _unknown(_refresh(req), "context_changed_during_refresh")
    assert env[5] not in port.inspections


def test_revision_change_after_profile_read_discards_entire_observation(env):
    req = _request(env)
    port = req[3]
    port.change_revision = lambda: "new-inventory" if env[5] in port.reads else port.revision
    _unknown(_refresh(req), "inventory_revision_changed")
    assert env[5] in port.reads


def test_no_prefs_file_and_missing_section_never_mean_enabled(env):
    req = _request(env)
    env[5].unlink()
    _unknown(_refresh(req), "unverified_source_file")
    assert env[5] not in req[3].reads
    env[5].write_bytes(AUX_SECTION)
    observed = _refresh(req)
    selected = next(b for b in observed.binaries if b.path == env[3])
    assert selected.effects[0].saved.state == aes.SavedState.UNKNOWN
    assert not selected.to_inventory_catalog().complete


def test_localized_PiPL_cannot_supply_native_state_or_complete_catalog(env):
    env[3].write_bytes(_pe((16000, 1033, _pipl()), (16000, 1049, _pipl("EXAMPLE Other"))))
    observed = _refresh(_request(env))
    selected = next(b for b in observed.binaries if b.path == env[3])
    assert len(selected.effects) == 2
    assert all(f.saved.reason == "unresolved_pipl_language" and f.saved.evidence is None for f in selected.effects)
    assert not selected.to_inventory_catalog().complete


def test_budget_blocks_selective_partial_scan_without_reading_content(env):
    req = _request(env)
    _unknown(_refresh(req, budgets=reader.Budgets(aex_files=1)), "aex_file_limit")
    _unknown(_refresh(req, budgets=reader.Budgets(total_aex_bytes=8)), "aex_byte_limit")
    assert not req[3].reads
    with pytest.raises(ValueError):
        reader.Budgets(total_aex_bytes=2**31)




def test_aex_revision_rechecked_after_second_prefs_read(env):
    req = _request(env)
    port = req[3]
    target, prefs = env[3], env[5]
    def late_change(witness):
        if witness.path == target and port.counts[prefs] >= 2:
            return replace(witness, generation=witness.generation + ":new")
        return witness
    port.alter_stamp = late_change
    result = _refresh(req)
    _unknown(result, "source_changed_during_refresh")


def test_effect_and_repeated_prefs_work_limits_prevent_unbounded_projection(env):
    req = _request(env)
    _unknown(_refresh(req, budgets=reader.Budgets(effects=1)), "static_effect_limit")
    assert env[5] not in req[3].inspections
    _unknown(_refresh(req, budgets=reader.Budgets(prefs_work_bytes=2)), "prefs_projection_limit")
    assert env[5] not in req[3].reads




@pytest.mark.parametrize("operation", ["add", "remove", "rename"])
def test_aex_membership_change_after_first_read_invalidates_snapshot_without_reading_new_path(env, operation):
    req = _request(env)
    port = req[3]
    aux, prefs = env[4], env[5]
    new = aux.with_name("New ungranted duplicate.aex")
    fired = False

    def change(blob, _count):
        nonlocal fired
        if not fired and blob.witness.path != prefs:
            fired = True
            if operation == "add":
                new.write_bytes(BASE)
            elif operation == "remove":
                aux.unlink()
            else:
                aux.rename(new)
        return blob

    port.alter_read = change
    result = _refresh(req)
    assert fired
    _unknown(result)
    assert new not in port.reads


def test_new_aex_since_snapshot_is_not_authorized_by_unchanged_inventory_UUID(env):
    req = _request(env)
    env[4].with_name("New ungranted duplicate.aex").write_bytes(BASE)
    _unknown(_refresh(req), "aex_membership_changed")
    assert not req[3].reads


def test_regular_unrelated_sidecar_does_not_change_aex_membership(env):
    req = _request(env)
    port = req[3]
    other = env[4].with_name("irrelevant-note.txt")
    old_note = b"synthetic note"

    def change(blob, count):
        if count == 1 and blob.witness.path == env[3]:
            other.write_bytes(old_note)
        return blob

    port.alter_read = change
    result = _refresh(req)
    assert result.status == reader.RefreshStatus.OBSERVED
    assert other not in port.reads
    assert next(b for b in result.binaries if b.path == env[3]).to_inventory_catalog().complete




@pytest.mark.parametrize("stage", [1, 2, 3])
def test_unavailable_or_partial_fresh_membership_never_returns_coverage(env, stage):
    req = _request(env)
    port = req[3]
    port.alter_membership = lambda proof, count: replace(proof, complete=False) if count == stage else proof
    _unknown(_refresh(req), "unverified_aex_membership")
    if stage <= 2:
        assert env[5] not in port.reads


def test_replaced_same_path_same_bytes_with_new_inode_is_unapproved(env):
    req = _request(env)
    aex = env[3]
    aex.rename(aex.with_suffix(".plain-fixture-sidecar"))
    aex.write_bytes(BASE)
    _unknown(_refresh(req), "aex_membership_changed")
    assert not req[3].reads


def test_new_candidate_after_second_prefs_read_never_yields_saved_coverage(env):
    req = _request(env)
    port = req[3]
    new = env[4].with_name("Late duplicate.aex")

    def late_add(blob, count):
        if count == 2 and blob.witness.path == env[5]:
            new.write_bytes(BASE)
        return blob

    port.alter_read = late_add
    _unknown(_refresh(req), "aex_membership_changed")
    assert new not in port.reads


def test_possible_other_native_module_is_not_an_irrelevant_sidecar(env):
    req = _request(env)
    env[4].with_name("Unsupported potential module.prm").write_bytes(b"synthetic module")
    _unknown(_refresh(req), "unverified_aex_membership")
    assert not req[3].reads

