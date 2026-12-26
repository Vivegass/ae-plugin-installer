"""W3: real handle operations only on synthetic NTFS/W0b fixture files."""
from dataclasses import replace
from hashlib import sha256
import os
import pickle

import pytest

from ae_plugin_installer import ae_effect_native_write as w3
from ae_plugin_installer import ae_effect_state as aes
from ae_plugin_installer import win_targets as nt
from test_native_ae_read import tree


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows handle tests")


def test_toolhelp_snapshot_sees_test_process_without_opening_process_body():
    snapshot = w3._toolhelp_snapshot()
    assert snapshot.complete and any(pid == os.getpid() for pid,_ in snapshot.rows)


@pytest.mark.parametrize("names,complete,state", [
    (((1,"fixture-app.exe"),),True,w3.ProcessState.NOT_SEEN),
    (((1,"AFTERFX.EXE"),),True,w3.ProcessState.SEEN),
    (((1,"aerender.exe"),),False,w3.ProcessState.SEEN),
    (((1,"ordinary.exe"),),False,w3.ProcessState.UNKNOWN),
    (((1,""),),True,w3.ProcessState.UNKNOWN),
    ((),True,w3.ProcessState.UNKNOWN),
])
def test_conservative_process_snapshot_policy(names,complete,state):
    assert w3.observe_ae_processes(lambda: w3.ProcessTable(names,complete)).state is state


class States:
    def __init__(self):
        self.result = w3.ProcessState.NOT_SEEN
        self.calls = []
        self.after = None

    def __call__(self):
        self.calls.append(self.result)
        result = self.result if self.after is None else self.after()
        return w3.ProcessObservation(result)


def _plan(session, enabled=True):
    return session.preview(w3.EffectKey("Demo",525824), enabled=enabled)


def _grant(session):
    planned = _plan(session)
    return planned,session.confirm(planned, confirmed_preview_id=planned.id)


def _initial(path, marker=b"isMultithreadEnabled"):
    old = path.read_bytes()
    new = b"\xef\xbb\xbf" + old.replace(b'"isEnabled" = 00\r\n', b'"isEnabled" = 00\r\n"'+marker+b'" = 01\r\n',1)
    path.write_bytes(new)
    return new


def test_native_exact_W0b_E1_fixture_toggle_on_real_handles_preserves_other_bytes(tree):
    volume,_,_,_,prefs,_,a,b,_ = tree
    before = _initial(prefs)
    a_before,b_before = a.read_bytes(),b.read_bytes()
    states = States()
    with w3.open_fixture_toggle(volume,process=states) as session:
        planned, grant = _grant(session)
        assert planned.before_sha256 == sha256(before).hexdigest()
        assert planned.old_token == b"00" and planned.new_token == b"01"
        assert not session.production_enabled
        result = session.apply(grant)
        assert result.status is w3.ToggleStatus.SAVED_PENDING_RESTART, result.reason
        assert result.runtime is aes.RuntimeState.NOT_OBSERVED
        after = prefs.read_bytes()
        assert len(after) == len(before)
        assert [i for i,(x,y) in enumerate(zip(before,after)) if x!=y] == [planned.offset]
        assert b'"isMultithreadEnabled" = 01' in after
        assert after.startswith(b"\xef\xbb\xbf") and b'["Other 525824"]\r\n"isEnabled" = 01' in after
        receipt = session.inspect_recovery()
        assert receipt.phase == "verified_saved" and receipt.backup_sha256 == sha256(before).hexdigest()
        assert receipt.prefs_identity != receipt.backup_identity
        assert receipt.after_sha256 == sha256(after).hexdigest()
        assert receipt.target_generation and session.apply(grant).reason == "grant_already_used"
        assert a.read_bytes() == a_before and b.read_bytes() == b_before


def test_complete_E1_membership_never_upgrades_unknown_extra_module_or_late_collision(tree):
    volume,_,_,shared,prefs,_,a,_,put = tree
    before = prefs.read_bytes()
    with w3.open_fixture_toggle(volume,process=States()) as session:
        _,grant = _grant(session)
        put(shared/"Unknown.prm",b"synthetic module that could participate")
        stopped = session.apply(grant)
        assert stopped.status is w3.ToggleStatus.REFUSED
        assert prefs.read_bytes() == before
        assert session.apply(grant).reason == "grant_already_used"


def test_current_exact_process_policy_running_unknown_and_post_race(tree):
    volume,_,_,_,prefs,*_ = tree
    before = prefs.read_bytes()
    states = States()
    with w3.open_fixture_toggle(volume,process=states) as session:
        for state in (w3.ProcessState.SEEN,w3.ProcessState.UNKNOWN):
            states.result = state
            with pytest.raises(w3.Refused, match="ae_process_not_clear"):
                _plan(session)
        states.result = w3.ProcessState.NOT_SEEN
        _,grant = _grant(session)
        target_after = before.replace(b'"isEnabled" = 00',b'"isEnabled" = 01',1)
        def after_check():
            return w3.ProcessState.SEEN if prefs.read_bytes() == target_after else w3.ProcessState.NOT_SEEN
        states.after = after_check
        result = session.apply(grant)
        assert result.status is w3.ToggleStatus.NEEDS_REVIEW
        assert result.runtime is aes.RuntimeState.NOT_OBSERVED
        assert session.inspect_recovery().phase == "uncertain"
        assert prefs.read_bytes() == target_after


def test_late_process_appearance_after_durable_backup_blocks_first_write(tree):
    volume,_,_,_,prefs,*_ = tree
    before = prefs.read_bytes()
    states = States()
    with w3.open_fixture_toggle(volume,process=states) as session:
        _,grant = _grant(session)
        def after_check():
            receipt = session.inspect_recovery()
            return w3.ProcessState.SEEN if receipt.phase == "prepared" else w3.ProcessState.NOT_SEEN
        states.after = after_check
        result = session.apply(grant)
        assert result.status is w3.ToggleStatus.REFUSED
        assert result.reason == "ae_process_not_clear"
        assert prefs.read_bytes() == before
        assert session.apply(grant).reason == "grant_already_used"


def test_conflicting_native_target_identity_and_forged_grants_do_not_write(tree):
    volume,_,_,_,prefs,*_ = tree
    initial = prefs.read_bytes()
    with w3.open_fixture_toggle(volume,process=States()) as session:
        planned = _plan(session)
        with pytest.raises(w3.Refused,match="explicit_confirmation_required"):
            session.confirm(planned,confirmed_preview_id="wrong")
        with pytest.raises(w3.Refused,match="unissued_preview"):
            session.confirm(replace(planned),confirmed_preview_id=planned.id)
        grant = session.confirm(planned,confirmed_preview_id=planned.id)
        assert session.apply(replace(grant)).reason == "unissued_grant"
        with pytest.raises(TypeError):
            pickle.dumps(grant)
        changed = initial + b'; changed independently\r\n'
        prefs.write_bytes(changed)
        assert session.apply(grant).status is w3.ToggleStatus.REFUSED
        assert prefs.read_bytes() == changed


def test_source_and_vault_deny_other_writers_until_final_readback(tree):
    volume,_,_,_,prefs,*_ = tree
    states = States()
    attempts = []
    with w3.open_fixture_toggle(volume,process=states) as session:
        _,grant = _grant(session)
        def verify_shares():
            if session.inspect_recovery().phase == "prepared":
                for parent,name in ((session._parent,w3._PREF_LEAF),
                                    (session._storage,w3._BACKUP)):
                    try:
                        handle=volume._w.relative(parent,name,access=nt._READ | 2,share=7)
                    except nt.TargetConflict:
                        attempts.append("denied")
                    else:
                        volume._w.close(handle)
                        attempts.append("unexpected")
            return w3.ProcessState.NOT_SEEN
        states.after = verify_shares
        assert session.apply(grant).status is w3.ToggleStatus.SAVED_PENDING_RESTART
        assert attempts and set(attempts)=={"denied"}


def test_expiry_after_durable_preparation_checked_immediately_before_write(tree,monkeypatch):
    volume,_,_,_,prefs,*_ = tree
    before = prefs.read_bytes()
    states = States()
    clock = [1000]
    monkeypatch.setattr(w3,"monotonic_ns",lambda: clock[0])
    with w3.open_fixture_toggle(volume,process=states) as session:
        _,grant = _grant(session)
        def late():
            if session.inspect_recovery().phase == "prepared":
                clock[0] = session._grants[grant.id].expires
            return w3.ProcessState.NOT_SEEN
        states.after = late
        result=session.apply(grant)
        assert result.status is w3.ToggleStatus.REFUSED and result.reason == "expired_grant"
        assert prefs.read_bytes() == before
        assert session.apply(grant).reason == "grant_already_used"


def test_no_arbitrary_path_or_production_default_factory(tree):
    _,host,*_ = tree
    with pytest.raises(w3.Refused):
        with w3.open_fixture_toggle(host,process=States()):
            pytest.fail("issued arbitrary path")




def test_oversized_prefs_is_rejected_by_metadata_before_first_body_read(tree,monkeypatch):
    volume,_,_,_,prefs,*_ = tree
    prefs.write_bytes(b"x"*(w3._MAX_PREFS+1))
    original=volume._w.file_state
    def bounded(handle):
        assert volume._w.get(handle,1,nt._Standard()).size<=w3._MAX_PREFS, "read oversized source before bound"
        return original(handle)
    with w3.open_fixture_toggle(volume,process=States()) as session:
        monkeypatch.setattr(volume._w,"file_state",bounded)
        with pytest.raises(w3.Refused,match="prefs_size_unverified"):
            _plan(session)


def test_oversized_backup_never_streamed_by_recovery_diagnostic(tree,monkeypatch):
    volume,*_ = tree
    with w3.open_fixture_toggle(volume,process=States()) as session:
        _,grant=_grant(session)
        assert session.apply(grant).status is w3.ToggleStatus.SAVED_PENDING_RESTART
        with volume._open("copies",w3._BACKUP,edit=True) as backup:
            volume._w.put(backup,b"x"*(w3._MAX_PREFS+1))
        original=volume._w.file_state
        def bounded(handle):
            assert volume._w.get(handle,1,nt._Standard()).size<=w3._MAX_PREFS, "read oversized backup before bound"
            return original(handle)
        monkeypatch.setattr(volume._w,"file_state",bounded)
        assert session.inspect_recovery().phase=="unknown"


def test_process_observation_after_flush_precedes_the_next_expensive_E1_scan(tree,monkeypatch):
    volume,_,_,_,prefs,*_=tree
    states=States()
    old=prefs.read_bytes()
    with w3.open_fixture_toggle(volume,process=states) as session:
        _,grant=_grant(session)
        exact=session._observe_full
        seen=[]
        def stop_after_write():
            if prefs.read_bytes()!=old:
                seen.append("seen")
                return w3.ProcessState.SEEN
            return w3.ProcessState.NOT_SEEN
        def full(handle):
            assert prefs.read_bytes()==old or seen,"after-write process check must precede E1 rescan"
            return exact(handle)
        states.after=stop_after_write
        monkeypatch.setattr(session,"_observe_full",full)
        result=session.apply(grant)
        assert result.status is w3.ToggleStatus.NEEDS_REVIEW and seen
        assert session.inspect_recovery().phase=="uncertain"




def test_foreign_thread_cannot_burn_the_issuing_threads_grant(tree):
    from concurrent.futures import ThreadPoolExecutor
    volume,*_=tree
    with w3.open_fixture_toggle(volume,process=States()) as session:
        _,grant=_grant(session)
        with ThreadPoolExecutor(max_workers=1) as pool:
            other=pool.submit(session.apply,grant).result()
        assert other.status is w3.ToggleStatus.REFUSED and other.reason=="write_scope_changed"
        assert session.apply(grant).status is w3.ToggleStatus.SAVED_PENDING_RESTART

