"""Only minted NTFS synthetic AE files, mocked shell/registration/OS process table."""
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
import os
import re
import pytest

from ae_plugin_installer import ae_effect_native_write as w3
from ae_plugin_installer import native_user_history as h3, native_ae_read as r
from test_native_ae_scope import tree
from test_saved_effect_key_preview import specimen, profile

pytestmark=pytest.mark.skipif(os.name!="nt",reason="native NTFS")

@contextmanager
def sandbox(tree,monkeypatch):
    v,host,plug,shared,path,roam,prefs,*_=tree
    local=path/"AppData"/"Local";local.mkdir()
    @contextmanager
    def actor(w):
        sid,logon=r._token(w)
        session,luid=logon.removeprefix("session-").split("-logon-")
        yield h3._Scope(sid,session+":"+luid,local)
    monkeypatch.setattr(h3,"_authority",actor)
    try:
        with specimen(tree,monkeypatch) as tup: yield *tup,local
    finally:
        # only test-minted Local under temp/pi07-UUID and known test subtree, no user path
        assert local==v._path/"copies"/"AppData"/"Local"
        assert local.resolve(strict=True)==v._path.resolve(strict=True)/"copies"/"AppData"/"Local"
        # Fixture teardown, never recursively delete an unfamiliar path or a real user's folder.
        root=local/"AE Plugin Installer"/"ae-saved-keys-v1"
        allowed={"backup.bin","prepared.json","verified.ok","settled.ok","pending.check","finished.ok","needs-review"}
        if root.exists():
            assert not root.is_junction() and not root.is_symlink()
            for item in root.iterdir():
                assert not item.is_junction() and not item.is_symlink()
                if item.name=="operation.lock": item.unlink();continue
                assert re.fullmatch("op-[0-9a-f]{32}",item.name) and item.is_dir()
                for leaf in item.iterdir():
                    assert leaf.is_file() and not leaf.is_symlink() and leaf.name in allowed
                    leaf.unlink()
                item.rmdir()
            root.rmdir()
        if root.parent.exists(): root.parent.rmdir()
        local.rmdir()


def apply(service,ticket):
    return service.apply(ticket,confirmed_id=ticket.id,confirmed_scope=ticket.scope)


def test_one_byte_and_persistent_independent_reader(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_write as w
    with sandbox(tree,monkeypatch) as (idx,q,original,p,local):
        s=w.current_user_saved_keys(); t=s.preview(idx,q,enabled=True)
        assert not list(local.iterdir()) and t.key=="BCC_BORDERS 525824" and "Все" in t.message
        out=apply(s,t)
        assert out.status=="saved_pending_restart"
        altered=p.read_bytes()
        assert len(altered)==len(original) and sum(x!=y for x,y in zip(altered,original))==1
        assert s.apply(t,confirmed_id=t.id,confirmed_scope=t.scope).status=="refused"
        other=w.current_user_saved_keys()
        obs=other.inspect_recovery()
        assert [(a.operation,a.phase) for a in obs]==[(out.operation,"verified_saved_recorded")]
        assert not obs[0].can_execute
        t2=other.preview(idx,q,enabled=False)
        out2=apply(other,t2)
        assert out2.status=="saved_pending_restart" and out.operation!=out2.operation and p.read_bytes()==original


@pytest.mark.parametrize("mod",["pref_content","pref_identity","case","actor","expired","running","unknown","confirmation"])
def test_unapproved_or_stale_never_changes_target(tree,monkeypatch,mod):
    from ae_plugin_installer import saved_effect_key_write as w
    with sandbox(tree,monkeypatch) as (idx,q,data,p,local):
        s=w.current_user_saved_keys(); t=s.preview(idx,q,enabled=True)
        if mod=="pref_content": p.write_bytes(data+b"; updated\n")
        if mod=="pref_identity":
            replacement=p.with_name("temp.txt");replacement.write_bytes(data);os.replace(replacement,p)
        if mod=="case":t=replace(t)
        if mod=="actor":
            original=h3._authority
            @contextmanager
            def wrong(ww):
                with original(ww) as a: yield replace(a,logon="0:dead")
            monkeypatch.setattr(h3,"_authority",wrong)
        if mod=="expired": monkeypatch.setattr(w,"monotonic_ns",lambda:10**24)
        if mod in ("running","unknown"):
            monkeypatch.setattr(w3,"_toolhelp_snapshot",lambda:
                w3.ProcessTable(((5,"AfterFX.exe"),),True) if mod=="running" else w3.ProcessTable((),False))
        before=p.read_bytes()
        ans=s.apply(t,confirmed_id=t.id,confirmed_scope=t.scope if mod!="confirmation" else "one_file_only")
        assert ans.status=="refused" and p.read_bytes()==before


def test_aborted_after_preparation_is_recoverable_without_replay(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_write as w
    with sandbox(tree,monkeypatch) as (idx,q,data,p,local):
        s=w.current_user_saved_keys(); t=s.preview(idx,q,enabled=True)
        original=w._put
        def fail(ww,scope,parent,name,body):
            if name=="verified.ok":raise OSError("test after mutation")
            return original(ww,scope,parent,name,body)
        monkeypatch.setattr(w,"_put",fail)
        result=apply(s,t)
        assert result.status=="needs_review" and len(result.operation)>3
        changed=p.read_bytes()
        assert changed!=data
        obs=w.current_user_saved_keys().inspect_recovery()
        assert len(obs)==1 and obs[0].phase=="needs_review" and p.read_bytes()==changed
        s2=w.current_user_saved_keys(); before=s2.preview(idx,q,enabled=False)
        assert apply(s2,before).status in ("refused","needs_review") and p.read_bytes()==changed


def test_process_gate_after_backup_blocks_mutation(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_write as w
    with sandbox(tree,monkeypatch) as (idx,q,data,p,local):
        s=w.current_user_saved_keys(); t=s.preview(idx,q,enabled=True)
        actual=w._put
        def write_and_start(ww,scope,parent,name,body):
            actual(ww,scope,parent,name,body)
            if name=="prepared.json":monkeypatch.setattr(w3,"_toolhelp_snapshot",lambda:w3.ProcessTable(((12,"aerender.exe"),),True))
        monkeypatch.setattr(w,"_put",write_and_start)
        result=apply(s,t)
        assert result.status=="needs_review" and p.read_bytes()==data
        assert w.current_user_saved_keys().inspect_recovery()[0].phase=="needs_review"

def test_tampered_copy_never_reports_verified_or_allows_replay(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_write as w
    with sandbox(tree,monkeypatch) as (idx,q,data,p,local):
        s=w.current_user_saved_keys();ans=apply(s,s.preview(idx,q,enabled=True))
        assert ans.status=="saved_pending_restart"
        target=local/"AE Plugin Installer"/"ae-saved-keys-v1"/ans.operation/"backup.bin"
        target.write_bytes(b"fixture damage")
        obs=w.current_user_saved_keys().inspect_recovery()
        assert len(obs)==1 and obs[0].phase=="needs_review" and not obs[0].backup_verified
        change=s.preview(idx,q,enabled=False);before=p.read_bytes()
        assert apply(s,change).status=="refused" and p.read_bytes()==before


def test_process_observed_after_actual_write_stays_uncertain(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_write as w
    with sandbox(tree,monkeypatch) as (idx,q,data,p,local):
        s=w.current_user_saved_keys(); t=s.preview(idx,q,enabled=True)
        old=w._clear
        def start_after_write():
            # Contents read separately on test path cannot request deny-write sharing.
            # Only inspect via a read handle explicitly sharing existing writer.
            if (local/"AE Plugin Installer"/"ae-saved-keys-v1").is_dir():
                # Count via exact mutation stage, not by opening test prefs by DOS path.
                if seen[0]:raise w3.Refused("test_ae_started")
            old()
        seen=[False]
        actual=w.nt._Windows
        class Track(actual):
            def __init__(self):
                super().__init__()
                native=self.write
                def write(h,bytes_,n,written,ov):
                    rc=native(h,bytes_,n,written,ov)
                    if n==1 and bytes_==b"1": seen[0]=True
                    return rc
                self.write=write
        monkeypatch.setattr(w.nt,"_Windows",Track)
        monkeypatch.setattr(w,"_clear",start_after_write)
        result=apply(s,t)
        assert result.status=="needs_review" and p.read_bytes()!=data
        note=w.current_user_saved_keys().inspect_recovery()[0]
        assert note.phase=="needs_review" and note.backup_verified

def test_ttl_expires_inside_last_prewrite_os_sample(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_write as w
    with sandbox(tree,monkeypatch) as (idx,q,data,p,local):
        clock=[1_000_000_000]; positioned=[False]; expired_in_probe=[False]
        offset=data.index(b'\t"isEnabled" = 00')+len(b'\t"isEnabled" = 0')
        actual=w.nt._Windows
        class Track(actual):
            def __init__(self):
                super().__init__()
                native=self.seek
                def seek(hnd,where,off,method):
                    result=native(hnd,where,off,method)
                    if where==offset and method==0: positioned[0]=True
                    return result
                self.seek=seek
        monkeypatch.setattr(w.nt,"_Windows",Track)
        monkeypatch.setattr(w,"monotonic_ns",lambda:clock[0])
        def slow_sample():
            if positioned[0] and not expired_in_probe[0]:
                expired_in_probe[0]=True
                clock[0]+=w._TTL+1
            return w3.ProcessTable(((98,"test.exe"),),True)
        monkeypatch.setattr(w3,"_toolhelp_snapshot",slow_sample)
        s=w.current_user_saved_keys();ticket=s.preview(idx,q,enabled=True)
        result=apply(s,ticket)
        assert expired_in_probe==[True]
        assert p.read_bytes()==data and result.status=="needs_review"
        assert apply(s,ticket).status=="refused" and s.inspect_recovery()[0].phase=="needs_review"


@pytest.mark.parametrize("phase,table,mark_fails",[
    ("verified.ok",w3.ProcessTable(((7,"AfterFX.exe"),),True),False),
    ("verified.ok",w3.ProcessTable((),False),True),
    ("settled.ok",w3.ProcessTable(((7,"aerender.exe"),),True),False),
    ("settled.ok",w3.ProcessTable((),False),True),
])
def test_host_changes_while_final_record_is_written(tree,monkeypatch,phase,table,mark_fails):
    from ae_plugin_installer import saved_effect_key_write as w
    with sandbox(tree,monkeypatch) as (idx,q,data,p,local):
        s=w.current_user_saved_keys();ticket=s.preview(idx,q,enabled=True)
        put=w._put; flagged=[False]
        def race(ww,scope,parent,name,body):
            put(ww,scope,parent,name,body)
            if name==phase:
                flagged[0]=True
                monkeypatch.setattr(w3,"_toolhelp_snapshot",lambda:table)
        monkeypatch.setattr(w,"_put",race)
        if mark_fails: monkeypatch.setattr(w.stores,"_mark_review",lambda *a:None)
        result=apply(s,ticket)
        assert flagged[0] and p.read_bytes()!=data
        assert result.status=="needs_review" and apply(s,ticket).status=="refused"
        obs=w.current_user_saved_keys().inspect_recovery()
        assert len(obs)==1 and obs[0].phase=="needs_review" and obs[0].backup_verified

def test_crash_after_all_readbacks_before_final_publication_is_not_verified(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_write as w
    class PowerLoss(BaseException): pass
    with sandbox(tree,monkeypatch) as (idx,q,data,p,local):
        s=w.current_user_saved_keys();ticket=s.preview(idx,q,enabled=True)
        def interrupted(*args): raise PowerLoss()
        monkeypatch.setattr(w.handles,"_rename",interrupted)
        with pytest.raises(PowerLoss): apply(s,ticket)
        assert p.read_bytes()!=data
        obs=w.current_user_saved_keys().inspect_recovery()
        assert len(obs)==1 and obs[0].phase=="needs_review" and obs[0].backup_verified
