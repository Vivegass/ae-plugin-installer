"""PI-07: explicit synthetic workspace only; no AE, registry, UAC, or vendor program."""
import os
import pickle
import pytest

from ae_plugin_installer import quarantine as q
from ae_plugin_installer.win_targets import FixtureVolume, NativeUnavailable, TargetConflict

pytestmark = pytest.mark.skipif(os.name != "nt",reason="native Windows fixture")


@pytest.fixture
def lab():
    with FixtureVolume() as v:
        yield v


def test_volume_capabilities_are_local_and_receipt_uses_real_identity(lab):
    a=lab.seed(b"synthetic AEX"); other=lab.seed(b"untouched")
    with pytest.raises(TypeError): pickle.dumps(a)
    with pytest.raises(TypeError): pickle.dumps(lab)
    e=q.FixtureEngine(lab)
    grant=e.plan_remove(a)
    assert grant.proof == lab.observe(a) and grant.proof.identity.startswith("win:")
    result=e.apply(grant,actor_sid=lab.sid)
    assert result=="applied"
    assert lab.observe(a) is None and lab.observe(other) is not None
    assert e.receipt_proof(grant)==grant.proof
    assert not e.production_enabled
    restore=e.plan_restore(grant)
    assert e.apply(restore,actor_sid=lab.sid)=="applied" and lab.observe(a)==grant.proof
    with pytest.raises(TargetConflict): e.apply(restore,actor_sid=lab.sid)


def test_wrong_actor_foreign_volume_uac_and_stale_known_file(lab):
    e=q.FixtureEngine(lab); a=lab.seed(b"one"); g=e.plan_remove(a)
    with pytest.raises(TargetConflict): e.apply(g,actor_sid='S-1-0-0')
    with pytest.raises(TargetConflict): e.apply(g,actor_sid=lab.sid,request_elevation=True)
    with FixtureVolume() as other, pytest.raises(TargetConflict):
        q.FixtureEngine(other).apply(g,actor_sid=other.sid)
    lab.write_fixture(a,b"two")
    with pytest.raises(TargetConflict): e.apply(g,actor_sid=lab.sid)
    assert lab.observe(a) != g.proof


def test_restore_no_overwrite_repair_target(lab):
    e=q.FixtureEngine(lab); a=lab.seed(b"original"); g=e.plan_remove(a)
    assert e.apply(g,actor_sid=lab.sid)=="applied"
    restore=e.plan_restore(g); replacement=lab.repair_fixture(a,b"replacement")
    with pytest.raises(TargetConflict): e.apply(restore,actor_sid=lab.sid)
    assert lab.observe(a)==replacement


@pytest.mark.parametrize('point,expected',[('prepared','cancelled'),('renamed','applied'),('moved','applied'),('finished','applied')])
def test_recovery_reconciles_evidence_and_never_reexecutes(lab,point,expected):
    a=lab.seed(b"synthetic"); e=q.FixtureEngine(lab); g=e.plan_remove(a)
    with pytest.raises(q.FixtureInterruption): e.apply(g,actor_sid=lab.sid,interrupt=point)
    restarted=q.FixtureEngine(lab)
    assert restarted.recover(g,actor_sid=lab.sid)==expected
    assert (lab.observe(a) is None)==(expected=='applied')
    assert restarted.recover(g,actor_sid=lab.sid)==expected

def test_native_kernel_refuses_occupied_destination_and_preserves_both(lab):
    a=lab.seed(b"left"); n=lab._name(a)
    with lab._open('vault',n,create=True,edit=True) as other:
        lab._w.put(other,b'right'); rhs=lab._w.file_state(other)[0]
        lab._known['vault',n]=rhs.proof.identity
    before=lab.observe(a)
    with lab._open('live',n,move=True) as src:
        with pytest.raises(TargetConflict): lab._w.rename_no_replace(src,lab._dirs['vault'],n)
    assert lab.observe(a)==before
    with lab._open('vault',n) as dst: assert lab._w.file_state(dst)[0]==rhs


def test_native_backup_metadata_streams_and_clashing_handles(lab):
    from ae_plugin_installer.win_targets import _DIR,_READ
    e=q.FixtureEngine(lab); a=lab.seed(b'ordinary'); n=lab._name(a); g=e.plan_remove(a)
    with pytest.raises(TargetConflict): # retained parent does not share DELETE
        lab._w.relative(lab._dirs['base'],'live',kind='dir',access=_DIR|0x10000)
    held=lab._w.relative(lab._dirs['live'],n,access=_READ,share=1)
    try:
        with pytest.raises(TargetConflict): e.apply(g,actor_sid=lab.sid)
    finally: lab._w.close(held)
    assert lab.observe(a)==g.proof
    assert e.apply(g,actor_sid=lab.sid)=='applied'
    with lab._open('copies',g.slot) as h:
        saved=lab._w.file_state(h)[0]
    assert saved.proof.identity!=g.proof.identity
    assert (saved.proof.sha256,saved.proof.size,saved.created,saved.written,saved.security,saved.attrs)==(
        g.proof.sha256,g.proof.size,g.state.created,g.state.written,g.state.security,g.state.attrs)
    with lab._open('copies',g.slot,edit=True) as h: lab._w.put(h,b'tampered')
    with pytest.raises(TargetConflict): e.plan_restore(g)
    assert lab.observe(a) is None


def test_tamper_after_move_results_in_needs_review_not_restore(lab):
    e=q.FixtureEngine(lab); a=lab.seed(b'clean'); g=e.plan_remove(a)
    with pytest.raises(q.FixtureInterruption): e.apply(g,actor_sid=lab.sid,interrupt='renamed')
    replacement=lab.repair_fixture(a,b'new')
    assert e.recover(g,actor_sid=lab.sid)=='needs_review'
    assert lab.observe(a)==replacement
    with e._ledger() as db:
        step,=db.pending()
        assert step['status']=='needs_review' and step['revision']==1


def test_fixture_lease_and_storage_proof_not_forgeable(lab):
    from dataclasses import replace
    from ae_plugin_installer.receipts import Busy
    e=q.FixtureEngine(lab); g=e.plan_remove(lab.seed(b'fixture'))
    with pytest.raises(TypeError): pickle.dumps(g)
    with pytest.raises(TargetConflict): e.apply(replace(g,sid='S-1-0-0'),actor_sid=lab.sid)
    with e._fence(),pytest.raises(Busy): q.FixtureEngine(lab).apply(g,actor_sid=lab.sid)
    assert e.apply(g,actor_sid=lab.sid)=='applied'


def test_hardlink_and_ads_stand_ins_fail_before_plan(lab):
    e=q.FixtureEngine(lab); a=lab.seed(b'private'); n=lab._name(a)
    path=lab._path/'live'/n; twin=lab._path/'live'/('link-'+n)
    os.link(path,twin)
    try:
        with pytest.raises(TargetConflict): e.plan_remove(a)
    finally: twin.unlink()
    assert lab.observe(a) is not None
    with open(str(path)+':fixture_ads','xb') as f: f.write(b'fixture')
    with pytest.raises(TargetConflict): e.plan_remove(a)
    # No generic ADS deletion in production; this test removes only its own stream.
    os.remove(str(path)+':fixture_ads')


def test_pending_step_binds_actual_identity_not_pi03_virtual_id(lab):
    import json
    e=q.FixtureEngine(lab); a=lab.seed(b'x'); g=e.plan_remove(a)
    with pytest.raises(q.FixtureInterruption): e.apply(g,actor_sid=lab.sid,interrupt='prepared')
    with e._ledger() as db:
        step,=db.pending(); spec=json.loads(step['specification'])
        assert spec['before']==dict(sha256=g.proof.sha256,size=g.proof.size,identity=lab.observe(a).identity)
        assert spec['root_id']=='pi07-ntfs-fixture' and spec['operation']=='remove' and spec['expected'] is None
    assert e.recover(g,actor_sid=lab.sid)=='cancelled'


@pytest.mark.parametrize('do_move,expected',[(False,'cancelled'),(True,'applied')])
def test_supervised_process_dies_before_or_after_native_move(lab,do_move,expected):
    """Parent owns the capability root; child gets exactly two private inherited handles."""
    import subprocess
    import sys
    from pathlib import Path
    e=q.FixtureEngine(lab); a=lab.seed(b'process death'); g=e.plan_remove(a); n=lab._name(a)
    with pytest.raises(q.FixtureInterruption): e.apply(g,actor_sid=lab.sid,interrupt='prepared')
    child = ("import sys,os;from ae_plugin_installer.win_targets import _Windows;"
             "w=_Windows();w.principal();"
             "w.rename_no_replace(int(sys.argv[1]),int(sys.argv[2]),sys.argv[3]) if sys.argv[4]=='yes' else None;"
             "os._exit(79)")
    with lab._open('live',n,move=True) as source:
        handles=[source.value,lab._dirs['vault'].value]
        si=subprocess.STARTUPINFO(); si.lpAttributeList={'handle_list':handles}
        for h in handles: os.set_handle_inheritable(h,True)
        try:
            p=subprocess.Popen([sys.executable,'-B','-c',child,str(handles[0]),str(handles[1]),n,
                    'yes' if do_move else 'no'],cwd=Path(__file__).resolve().parents[1],
                    startupinfo=si,close_fds=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        finally:
            for h in handles: os.set_handle_inheritable(h,False)
        out,err=p.communicate(timeout=20)
    assert p.returncode==79,(out,err)
    restored=q.FixtureEngine(lab)
    assert restored.recover(g,actor_sid=lab.sid)==expected
    assert (lab.observe(a) is None)==do_move
    assert restored.recover(g,actor_sid=lab.sid)==expected

def test_synthetic_junction_is_not_followed(lab):
    # CPython Windows test helper, used only to create a benign static fixture.
    import _winapi
    import stat
    from ae_plugin_installer.win_targets import _DIR
    target=lab._path/'vault'; link=lab._path/'live'/'junction-probe'
    _winapi.CreateJunction(str(target),str(link))
    try:
        assert link.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        with pytest.raises(TargetConflict):
            lab._w.relative(lab._dirs['live'],'junction-probe',kind='dir',access=_DIR)
    finally:
        if link.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            os.rmdir(link)
    assert target.is_dir()


def test_cleanup_known_fixtures_without_recursive_path_delete():
    with FixtureVolume() as v:
        path=v._path; e=q.FixtureEngine(v); a=v.seed(b'cleanup')
        g=e.plan_remove(a); assert e.apply(g,actor_sid=v.sid)=='applied'
    assert not path.exists()

def test_registered_before_prepare_can_cancel_without_stranding_the_scope(lab,monkeypatch):
    e=q.FixtureEngine(lab); a=lab.seed(b'registration interruption'); g=e.plan_remove(a)
    old=q.ReceiptStore.register_backup
    def interrupted(*args,**kwargs):
        old(*args,**kwargs)
        raise q.FixtureInterruption()
    with monkeypatch.context() as patch:
        patch.setattr(q.ReceiptStore,'register_backup',interrupted)
        with pytest.raises(q.FixtureInterruption): e.apply(g,actor_sid=lab.sid)
    assert lab.observe(a)==g.proof
    with e._ledger() as db:
        assert not db.pending() and g.step in db.orphan_backups()
    assert q.FixtureEngine(lab).recover(g,actor_sid=lab.sid)=='cancelled'
    with e._ledger() as db:
        assert db.report_steps(g.job)[0]['reason']=='backup_retained_verified'
        assert db.finish_run(g.run)=='cancelled'
    assert e.apply(e.plan_remove(a),actor_sid=lab.sid)=='applied'


def test_durable_busy_rejects_before_claiming_or_creating_any_backup(lab):
    e=q.FixtureEngine(lab); first=e.plan_remove(lab.seed(b'first')); second=e.plan_remove(lab.seed(b'second'))
    with pytest.raises(q.FixtureInterruption): e.apply(first,actor_sid=lab.sid,interrupt='prepared')
    with pytest.raises(q.Busy): e.apply(second,actor_sid=lab.sid)
    assert e._at('copies',second.slot) is None
    with e._conn() as c: assert e._row(c,second,lab._name(second.cap))=='planned'
    assert e.recover(first,actor_sid=lab.sid)=='cancelled'
    assert e.apply(second,actor_sid=lab.sid)=='applied'


@pytest.mark.parametrize('restore',[False,True])
def test_final_native_readback_failure_never_commits_success(lab,monkeypatch,restore):
    from contextlib import contextmanager
    e=q.FixtureEngine(lab); a=lab.seed(b'end read'); g=e.plan_remove(a)
    if restore:
        assert e.apply(g,actor_sid=lab.sid)=='applied'
        g=e.plan_restore(g)
    old=lab._checked_copy
    @contextmanager
    def final_read_fails(*args,**kwargs):
        with old(*args,**kwargs) as result:
            yield result
            raise OSError('fixture: final independent read failed')
    with monkeypatch.context() as patch:
        patch.setattr(lab,'_checked_copy',final_read_fails)
        with pytest.raises(OSError): e.apply(g,actor_sid=lab.sid)
    with e._ledger() as db:
        assert not any(x['event_type']=='finalize' and x['subject']==g.step and
                  x['data']['status']=='applied' for x in db.history())
    assert q.FixtureEngine(lab).recover(g,actor_sid=lab.sid)=='needs_review'
    with pytest.raises(TargetConflict): e.receipt_proof(g)


@pytest.mark.parametrize('point,expected,disposition',[
    ('reserved','cancelled','backup_not_created'), ('claimed','cancelled','backup_not_created'),
    ('minted','needs_review','namespace_or_backup_unverified'), ('copied','cancelled','backup_retained_verified'),
    ('registered','cancelled','backup_retained_verified'), ('ledger_prepared','cancelled',None)])
def test_preparation_boundaries_distinguish_missing_unverified_and_durable_copies(lab,point,expected,disposition):
    e=q.FixtureEngine(lab); a=lab.seed(b'nonempty original'); g=e.plan_remove(a)
    with pytest.raises(q.FixtureInterruption): e.apply(g,actor_sid=lab.sid,interrupt=point)
    other=e.plan_remove(lab.seed(b'next'))
    with pytest.raises(q.Busy): e.apply(other,actor_sid=lab.sid)
    assert e._at('copies',other.slot) is None
    initial=e._at('copies',g.slot)
    assert (initial is None)==(point in ('reserved','claimed'))
    assert e.recover(g,actor_sid=lab.sid)==expected
    assert e.recover(g,actor_sid=lab.sid)==expected
    assert lab.observe(a)==g.proof and e._at('copies',g.slot)==initial
    with e._ledger() as db:
        assert not db.pending() and db.finish_run(g.run)==expected
        if disposition:
            report,=db.report_steps(g.job)
            assert report['reason']==disposition and report['status']==expected
    with pytest.raises(TargetConflict): e.receipt_proof(g)
    assert e.apply(other,actor_sid=lab.sid)=='applied'


def test_registered_copy_tamper_retained_unverified_and_never_used(lab):
    e=q.FixtureEngine(lab); a=lab.seed(b'generation 1'); g=e.plan_remove(a)
    with pytest.raises(q.FixtureInterruption): e.apply(g,actor_sid=lab.sid,interrupt='registered')
    with lab._open('copies',g.slot,edit=True) as f: lab._w.put(f,b'changed data')
    changed=e._at('copies',g.slot)
    assert e.recover(g,actor_sid=lab.sid)=='needs_review'
    assert e._at('copies',g.slot)==changed and lab.observe(a)==g.proof
    with e._ledger() as db:
        assert db.report_steps(g.job)[0]['reason']=='namespace_or_backup_unverified'
        assert db.finish_run(g.run)=='needs_review'
    with pytest.raises(TargetConflict): e.plan_restore(g)


def test_restore_interrupted_before_prepare_keeps_historical_copy_when_releasing_scope(lab):
    e=q.FixtureEngine(lab); a=lab.seed(b'original'); g=e.plan_remove(a)
    assert e.apply(g,actor_sid=lab.sid)=='applied'
    restore=e.plan_restore(g); saved=e._at('copies',g.slot)
    with pytest.raises(q.FixtureInterruption): e.apply(restore,actor_sid=lab.sid,interrupt='claimed')
    assert e.recover(restore,actor_sid=lab.sid)=='cancelled'
    with e._ledger() as db: assert db.report_steps(restore.job)[0]['reason']=='historical_copy_unchanged'
    assert e._at('copies',g.slot)==saved and lab.observe(a) is None
    assert e.apply(e.plan_restore(g),actor_sid=lab.sid)=='applied'


@pytest.mark.parametrize('after_finish',[False,True])
def test_preparation_disposition_replays_across_recovery_process_interrupt(lab,monkeypatch,after_finish):
    e=q.FixtureEngine(lab); a=lab.seed(b'initial'); g=e.plan_remove(a)
    with pytest.raises(q.FixtureInterruption): e.apply(g,actor_sid=lab.sid,interrupt='registered')
    old=q.ReceiptStore.finish_run
    def interrupt(db,run):
        if after_finish: old(db,run)
        raise q.FixtureInterruption()
    with monkeypatch.context() as patch:
        patch.setattr(q.ReceiptStore,'finish_run',interrupt)
        with pytest.raises(q.FixtureInterruption): e.recover(g,actor_sid=lab.sid)
    # This modification is later than the confirmed pre-mutation cancellation.
    lab.write_fixture(a,b'later')
    assert e.recover(g,actor_sid=lab.sid)=='cancelled'
    with e._ledger() as db:
        assert db.finish_run(g.run)=='cancelled'
        assert db.report_steps(g.job)[0]['reason']=='backup_retained_verified'
    assert e.apply(e.plan_remove(a),actor_sid=lab.sid)=='applied'


def test_w2a_streamed_large_unicode_aex_round_trip_with_different_protected_acl(lab):
    import hashlib
    name="BCC+ Волна 𐐀 (1).aex"
    data=(b'abcdefgh01234567'*(9*1024*1024//16))+b'z'
    cap=lab.seed(data,name=name,source_policy='owner-system-read')
    e=q.FixtureEngine(lab); g=e.plan_remove(cap)
    assert g.proof.sha256==hashlib.sha256(data).hexdigest() and g.proof.size==len(data)
    assert e.apply(g,actor_sid=lab.sid)=='applied'
    saved=e._at('copies',g.slot)
    assert saved.security!=g.state.security
    assert e.apply(e.plan_restore(g),actor_sid=lab.sid)=='applied'
    assert e._at('live',name)==g.state


def test_w2a_free_space_preflight_never_creates_copy(lab,monkeypatch):
    e=q.FixtureEngine(lab); a=lab.seed(b'x'); g=e.plan_remove(a)
    monkeypatch.setattr(lab._w,'available',lambda h: 1)
    with pytest.raises(TargetConflict): e.apply(g,actor_sid=lab.sid)
    assert e._at('copies',g.slot) is None and lab.observe(a)==g.proof
    with e._ledger() as db: assert not db.history()


def test_w2a_real_names_are_not_physical_authority(lab):
    from ae_plugin_installer.win_targets import _basename
    for bad in ('..','a/b.aex',r'a\b.aex','a:*','Name.','Name ','NUL.aex','com¹.aex','LPT2 .aex',
                'a?.aex','ü~1.aex','a\x00b.aex','a\u202eb.aex','e\u0301.aex','x'*256):
        with pytest.raises(TargetConflict): _basename(bad)
    lab.seed(b'one',name='BCC Blur.aex')
    with pytest.raises(TargetConflict): lab.seed(b'two',name='bcc BLUR.AEX')


def test_w2a_no_unknown_source_policy(lab):
    for policy in ('require-sacl','foreign-writer','unknown'):
        with pytest.raises(TargetConflict): lab.seed(b'private',source_policy=policy)


def test_w2a_quota_loss_midstream_retains_partial_copy_and_original(lab,monkeypatch):
    from ae_plugin_installer.win_targets import _CHUNK
    a=lab.seed(b'A'*(2*_CHUNK+1)); e=q.FixtureEngine(lab); g=e.plan_remove(a)
    old=lab._w.available; checks=[]
    def measured(h):
        checks.append(True)
        return old(h) if len(checks)<=3 else 0
    with monkeypatch.context() as override:
        override.setattr(lab._w,'available',measured)
        with pytest.raises(TargetConflict): e.apply(g,actor_sid=lab.sid)
    assert e._at('copies',g.slot).proof.size==_CHUNK
    assert lab.observe(a)==g.proof and e.recover(g,actor_sid=lab.sid)=='needs_review'
    with e._ledger() as db:
        assert not db.pending() and db.report_steps(g.job)[0]['reason']=='namespace_or_backup_unverified'


def test_w2a_size_cap_rejects_before_file_create(lab,monkeypatch):
    from ae_plugin_installer import win_targets as w
    monkeypatch.setattr(w,'_LIMIT',3)
    with pytest.raises(TargetConflict): lab.seed(b'1234',name='oversize.aex')
    with lab._open('live','oversize.aex',missing=True) as absent: assert absent is None


def test_w2a_redirected_temp_or_unknown_existing_leaf_not_adopted(lab,monkeypatch):
    import tempfile
    from pathlib import Path
    monkeypatch.setenv('TEMP',str(lab._path/'vault'))
    monkeypatch.setenv('TMP',str(lab._path/'vault'))
    with pytest.raises(TargetConflict): FixtureVolume()
    assert not list((lab._path/'vault').iterdir())


def test_w2a_exact_case_for_existing_fixture(lab):
    a=lab.seed(b'Case',name='Blur Лампа.aex')
    with pytest.raises(TargetConflict):
        with lab._open('live','blur лампа.aex'): pass
    assert lab.observe(a) is not None


def test_w2a_all_native_hash_and_copy_requests_are_chunk_bounded(lab,monkeypatch):
    from ae_plugin_installer import win_targets as w
    e=q.FixtureEngine(lab); a=lab.seed(b'D'*(3*w._CHUNK+37)); g=e.plan_remove(a)
    reads=[]; writes=[]; old_read=lab._w.read; old_write=lab._w.write
    def read(h,buf,n,*rest):
        assert 0<n<=w._CHUNK
        reads.append(n); return old_read(h,buf,n,*rest)
    def write(h,buf,n,*rest):
        assert 0<n<=w._CHUNK
        writes.append(n); return old_write(h,buf,n,*rest)
    monkeypatch.setattr(lab._w,'read',read); monkeypatch.setattr(lab._w,'write',write)
    assert e.apply(g,actor_sid=lab.sid)=='applied'
    assert max(reads)==w._CHUNK and sum(writes)==g.proof.size
    assert writes==[w._CHUNK,w._CHUNK,w._CHUNK,37]


def test_w2a_descriptor_is_read_from_handle_and_copy_alone_cannot_restore(lab):
    a=lab.seed(b'protected original',source_policy='owner-system-read')
    e=q.FixtureEngine(lab)
    # The differences are real preexisting ACLs on our fixture objects. Change
    # only the expected policy, never a user's or system directory's ACL.
    lab._policies[a]='owner'
    with pytest.raises(TargetConflict): e.plan_remove(a)
    lab._policies[a]='owner-system-read'
    g=e.plan_remove(a)
    with e._conn() as conn:
        assert g.state.descriptor in conn.execute('SELECT signature FROM jobs WHERE id=?',(g.job,)).fetchone()[0]
    assert e.apply(g,actor_sid=lab.sid)=='applied'
    n=lab._name(a); other='separate synthetic.aex'
    with lab._open('vault',n,move=True) as src:
        lab._w.rename_no_replace(src,lab._dirs['vault'],other)
    lab._known['vault',other]=lab._known.pop(('vault',n))
    assert e._at('copies',g.slot).proof.sha256==g.proof.sha256
    with pytest.raises((NativeUnavailable,TargetConflict)): e.plan_restore(g)
    assert e._at('live',n) is None and e._at('vault',other)==g.state


def test_w2a_parser_bytes_are_full_verified_and_bounded_on_the_same_handle(lab,monkeypatch):
    from ae_plugin_installer import win_targets as w
    from dataclasses import replace
    data=b'Q'*(2*w._CHUNK)+b'tail'; cap=lab.seed(data)
    other=lab.seed(data)
    with lab._open('live',lab._name(cap),pin=True) as h, lab._open('live',lab._name(other),pin=True) as wrong:
        state,no_data=lab._w.file_state(h)
        assert no_data is None
        def not_allowed(*args,**kwargs): pytest.fail('parser tried to reopen or read an ineligible input')
        # Bounded-parser retrieval neither reopens by name nor trusts another same-content file.
        monkeypatch.setattr(lab._w,'relative',not_allowed)
        with monkeypatch.context() as m:
            m.setattr(lab._w,'read',not_allowed)
            for limit in (len(data)-1, -1, True, 64*1024*1024+1):
                with pytest.raises(TargetConflict): lab._w.read_verified_bytes(h,state,limit)
            with pytest.raises(TargetConflict): lab._w.read_verified_bytes(wrong,state,len(data))
        actual_read=lab._w.read; sizes=[]
        def bounded(h,buf,n,*rest):
            assert 0<n<=w._CHUNK
            sizes.append(n)
            return actual_read(h,buf,n,*rest)
        monkeypatch.setattr(lab._w,'read',bounded)
        assert lab._w.read_verified_bytes(h,state,len(data))==data
        assert sizes==[w._CHUNK,w._CHUNK,4,1]  # terminal exact EOF probe
        bogus=replace(state,proof=replace(state.proof,sha256='0'*64))
        with pytest.raises(TargetConflict): lab._w.read_verified_bytes(h,bogus,len(data))


def test_w2a_parser_refuses_changed_final_metadata(lab,monkeypatch):
    cap=lab.seed(b'verify before returning')
    with lab._open('live',lab._name(cap),pin=True) as h:
        state,_=lab._w.file_state(h); facts=lab._w._facts; observed=[]
        def changed(handle):
            row=facts(handle); observed.append(row)
            return row if len(observed)==1 else (*row[:4],row[4]+1,*row[5:])
        monkeypatch.setattr(lab._w,'_facts',changed)
        with pytest.raises(TargetConflict): lab._w.read_verified_bytes(h,state,state.proof.size)
        assert len(observed)==2

