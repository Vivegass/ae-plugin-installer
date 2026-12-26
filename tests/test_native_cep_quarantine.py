"""Use the H3/W2d synthetic profile; no call resolves user data/host state."""
from contextlib import contextmanager, ExitStack
from dataclasses import replace
from pathlib import Path
import os
import pytest
from test_native_cep_admission import tree,Ctl,XML,make_dir
from ae_plugin_installer import native_cep_quarantine as Q, native_cep_snapshots as B
from ae_plugin_installer import native_cep_admission as A,native_user_history as N,user_history_store as H,win_targets as nt

pytestmark=pytest.mark.skipif(os.name!="nt",reason="native NTFS")

@pytest.fixture
def package(tree,monkeypatch):
    _,p,local=tree
    name="com.example.panel";q=p.with_name(name);p.rename(q)
    monkeypatch.setattr(A.AE,"_toolhelp_snapshot",lambda:A.AE.ProcessTable(((17,"notepad.exe"),),True))
    # M's W2d test fixture replaces the AE-only reader. Keep the table-bearing
    # native helper path strict as well for tests that change process facts.
    def observed(snapshot=None):
        t=snapshot() if snapshot else A.AE._toolhelp_snapshot()
        return A.AE.ProcessObservation(A.AE.ProcessState.NOT_SEEN if t.complete else A.AE.ProcessState.UNKNOWN)
    monkeypatch.setattr(A.AE,"observe_ae_processes",observed)
    key=A.current_user_cep().discover(Ctl()).panels[0].key
    return q,local,key

def move(pkg):
    path,home,key=pkg;svc=Q.current_user_cep_quarantine()
    t=svc.preview_quarantine(key,Ctl());assert t.folder==path.name and t.observed_files
    r=svc.apply(t,Ctl(),approved_whole_current_folder=True)
    return r,home/H.APP_DIR/Q._STORE/r.operation

def test_full_ntfs_move_and_confirmed_restore_new_instance(package):
    p,h,key=package;original=p.stat().st_ino;f=(p/"index.html").stat().st_ino
    (p/"my preset.txt").write_bytes(b"belongs to viewer") # explicitly included
    r,slot=move(package)
    assert r.status=="quarantined" and not p.exists() and (slot/"panel").stat().st_ino==original
    assert (slot/"panel"/"my preset.txt").read_bytes()==b"belongs to viewer"
    other=Q.current_user_cep_quarantine()
    assert other.list_operations(Ctl())==(Q.Result(r.operation,"quarantined_recorded"),)
    t=other.preview_restore(r.operation,Ctl());assert "my preset.txt" in t.observed_files
    out=other.apply(t,Ctl(),approved_whole_current_folder=True)
    assert out==Q.Result(r.operation,"restored") and p.stat().st_ino==original
    assert (p/"index.html").stat().st_ino==f and not (slot/"panel").exists()
    assert (p/"my preset.txt").read_bytes()==b"belongs to viewer"
    assert (slot/"backup.bin").is_file() and other.list_operations(Ctl())[0].status=="restored_recorded"

def test_restore_no_overwrite_real_occupied_original(package):
    p,h,key=package;r,slot=move(package)
    service=Q.current_user_cep_quarantine();t=service.preview_restore(r.operation,Ctl())
    make_dir(nt._Windows(),p.parent,p.name);(p/"new.txt").write_bytes(b"new")
    with pytest.raises(H.Unavailable):service.apply(t,Ctl(),approved_whole_current_folder=True)
    assert (p/"new.txt").read_bytes()==b"new" and (slot/"panel"/"index.html").exists()

def test_late_user_file_is_preserved_and_flagged(package,monkeypatch):
    p,h,key=package;svc=Q.current_user_cep_quarantine();t=svc.preview_quarantine(key,Ctl())
    rename=Q.D._rename
    def write_then_rename(w,d,b,bn):
        (p/"late.txt").write_bytes(b"added after last check")
        return rename(w,d,b,bn)
    monkeypatch.setattr(Q.D,"_rename",write_then_rename)
    with pytest.raises(H.Unavailable):svc.apply(t,Ctl(),approved_whole_current_folder=True)
    r,=svc.list_operations(Ctl());assert r.status=="needs_review"
    slot=h/H.APP_DIR/Q._STORE/r.operation
    assert (slot/"panel"/"late.txt").read_bytes()==b"added after last check" and not p.exists()
    with pytest.raises(H.Unavailable):svc.preview_restore(r.operation,Ctl())
    assert (slot/"backup.bin").exists()

def test_prepared_crash_no_auto_replay(package,monkeypatch):
    p,h,key=package;svc=Q.current_user_cep_quarantine();t=svc.preview_quarantine(key,Ctl())
    def abrupt(*args):raise KeyboardInterrupt()
    monkeypatch.setattr(Q.D,"_rename",abrupt)
    with pytest.raises(KeyboardInterrupt):svc.apply(t,Ctl(),approved_whole_current_folder=True)
    other=Q.current_user_cep_quarantine();r,=other.list_operations(Ctl())
    assert r.status=="prepared_needs_review" and (p/"index.html").is_file()
    with pytest.raises(H.Unavailable):other.preview_restore(r.operation,Ctl())
    assert not (h/H.APP_DIR/Q._STORE/r.operation/"panel").exists()

@pytest.mark.parametrize("leaf",["backup.bin","prepared.json","quarantined.ok"])
def test_tampering_is_not_restore_authority(package,leaf):
    p,h,key=package;r,slot=move(package)
    (slot/leaf).write_bytes(b"tamper")
    other=Q.current_user_cep_quarantine()
    with pytest.raises(H.Unavailable):other.preview_restore(r.operation,Ctl())
    assert not p.exists() and (slot/"panel").is_dir() and (slot/leaf).read_bytes()==b"tamper"

def test_replacement_same_bytes_different_object_not_restorable(package):
    p,h,key=package;r,slot=move(package);d=slot/"panel";old=slot/"replaced"
    d.rename(old)
    make_dir(nt._Windows(),slot,"panel");cs=make_dir(nt._Windows(),d,"CSXS")
    (cs/"manifest.xml").write_bytes(XML);(d/"index.html").write_bytes(b"fixture payload")
    with pytest.raises(H.Unavailable):Q.current_user_cep_quarantine().preview_restore(r.operation,Ctl())
    assert (old/"index.html").is_file() and not p.exists()

def test_saved_ledger_never_supplies_destination_path(package):
    p,h,key=package;r,slot=move(package)
    (slot/"prepared.json").write_bytes(b'{"target":"C:\\\\Windows\\\\x"}')
    assert Q.current_user_cep_quarantine().list_operations(Ctl())[0].status=="needs_review"
    assert not p.exists()

def test_one_use_expiry_and_stale_preview(package,monkeypatch):
    p,h,key=package;svc=Q.current_user_cep_quarantine()
    t=svc.preview_quarantine(key,Ctl())
    with pytest.raises(H.Unavailable):svc.apply(replace(t,folder="other"),Ctl(),approved_whole_current_folder=True)
    with pytest.raises(H.Unavailable):svc.apply(t,Ctl(),approved_whole_current_folder=True)
    t=svc.preview_quarantine(key,Ctl());q=Q.monotonic
    monkeypatch.setattr(Q,"monotonic",lambda:q()+180)
    with pytest.raises(H.Unavailable):svc.apply(t,Ctl(),approved_whole_current_folder=True)
    assert list(h.iterdir())==[] and p.is_dir()

def test_conservative_hosts_and_wrong_name_and_hardlink(package,monkeypatch):
    p,h,key=package;svc=Q.current_user_cep_quarantine()
    for tab in (A.AE.ProcessTable(((1,"CEPHtmlEngine.exe"),),True),A.AE.ProcessTable(((5,"ok.exe"),),False)):
        monkeypatch.setattr(A.AE,"_toolhelp_snapshot",lambda:tab)
        with pytest.raises(H.Unavailable):svc.preview_quarantine(key,Ctl())
    monkeypatch.setattr(A.AE,"_toolhelp_snapshot",lambda:A.AE.ProcessTable(((1,"ok.exe"),),True))
    os.link(p/"index.html",p.parent.parent/"not-in-package")
    with pytest.raises((H.Unavailable,nt.TargetConflict)):svc.preview_quarantine(key,Ctl())
    (p.parent.parent/"not-in-package").unlink()
    p2=p.with_name("another");p.rename(p2)
    k=A.current_user_cep().discover(Ctl()).panels[0].key
    with pytest.raises(H.Unavailable):svc.preview_quarantine(k,Ctl())
    assert not list(h.iterdir())

def test_preview_save_and_independent_inspection_data_snapshot(package):
    p,h,key=package;svc=B.current_user_cep_snapshots();view=svc.preview(key,Ctl())
    assert view.data_scope.startswith("all_observed") and view.mutation_scope=="none"
    assert not svc.saved_keys(Ctl()) and not list(h.iterdir())
    with pytest.raises(H.Unavailable):svc.save(key,view.tree,Ctl(),approved_copy_of_whole_directory=1)
    n=svc.save(key,view.tree,Ctl(),approved_copy_of_whole_directory=True)
    fresh=B.current_user_cep_snapshots()
    assert fresh.saved_keys(Ctl())==(n.key,) and fresh.verify_saved(n.key,Ctl()).status=="source_matches"
    (p/"index.html").write_bytes(b"new")
    assert fresh.verify_saved(n.key,Ctl()).status=="source_changed_or_unavailable"
    assert (p/"index.html").read_bytes()==b"new"
    f=h/H.APP_DIR/B._STORE/(n.key+".bin")
    f.write_bytes(b"partial")
    assert fresh.verify_saved(n.key,Ctl()).status=="stored_data_needs_review" and f.read_bytes()==b"partial"

def test_no_launch_or_profile_access_for_invalid_ids(monkeypatch):
    monkeypatch.setattr(A,"_roots",lambda *a:pytest.fail("not reached"))
    svc=Q.current_user_cep_quarantine()
    for v in ("..\\panel","c:\\opaque","OP-"+"1"*32,None):
        with pytest.raises(H.Unavailable):svc.preview_restore(v,Ctl())
        with pytest.raises(H.Unavailable):svc.preview_quarantine(v,Ctl())


def test_intermediate_host_positive_sticks_before_move(package,monkeypatch):
    p,h,key=package;svc=Q.current_user_cep_quarantine()
    t=svc.preview_quarantine(key,Ctl())
    # During fresh assessment host is observed once. A later clean process
    # table does not erase that positive within the same confirmation cycle.
    monkeypatch.setattr(A,"_hosts",lambda panel:A.AE.ProcessState.SEEN.value)
    with pytest.raises(H.Unavailable):svc.apply(t,Ctl(),approved_whole_current_folder=True)
    assert (p/"index.html").exists()


def test_explicit_recovery_inspection_checks_current_tree_not_just_journal(package):
    p,h,key=package;r,slot=move(package);svc=Q.current_user_cep_quarantine()
    x=svc.inspect_operation(r.operation,Ctl())
    assert x.status=="observed_in_quarantine" and x.stored_matches and not x.live_matches
    (slot/"panel"/"index.html").write_bytes(b"edited later")
    x=svc.inspect_operation(r.operation,Ctl())
    assert x.status=="needs_review" and not x.stored_matches and not x.can_execute
    assert (slot/"panel"/"index.html").read_bytes()==b"edited later"
