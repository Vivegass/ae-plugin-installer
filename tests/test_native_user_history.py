"""H3: native NTFS handles only in pytest's fresh child; never open real history."""
from contextlib import contextmanager, ExitStack, closing
from dataclasses import replace
import os
from pathlib import Path
import sqlite3

import pytest

from ae_plugin_installer import native_user_history as N, user_history_store as H
from ae_plugin_installer import receipts, legacy_history as L, inventory
from ae_plugin_installer import win_targets as W

pytestmark=pytest.mark.skipif(os.name!="nt",reason="Win32 handle semantics")

class Ctl:
    cancelled=False
    def remaining(self):return 3.
    def check(self):
        if self.cancelled:raise H.Unavailable("cancelled")

def empty():return inventory.InventorySnapshot("f",(),(),(),(),(),False)

@pytest.fixture
def tree(tmp_path,monkeypatch):
    w=W._Windows()
    sid=w.principal()
    with ExitStack() as stack:
        parent=N._open_path(w,tmp_path,stack,Ctl())
        home=w.relative(parent,"Scope",kind="dir",create=True,access=W._DIR,share=3)
        w.close(home)
    p=tmp_path/"Scope"
    scope=N._Scope(sid,"fixture-logon",p)
    @contextmanager
    def authority(_w):
        yield scope
    monkeypatch.setattr(N,"_authority",authority)
    return w,scope

def populate(w,scope,raw=None,role="receipts"):
    with ExitStack() as stack:
        h=N._open_path(w,scope.path,stack,Ctl())
        app=w.relative(h,H.APP_DIR,kind="dir",create=True,access=W._DIR,share=3)
        stack.callback(w.close,app)
        if raw is not None:
            fh=w.relative(app,H.NAMES[role],create=True,access=W._EDIT,share=1)
            stack.callback(w.close,fh);w.put(fh,raw)
    return scope.path/H.APP_DIR

def fixture_receipts(tmp_path,sid):
    p=tmp_path/"seed.sqlite"
    with receipts.ReceiptStore.open_fixture(p,receipts.Scope("user",sid)) as db:
        db.begin_run("R","I","Fixture FX","install",sid)
        db.finish_run("R")
    return p.read_bytes()

def test_explicit_read_current_user_and_missing_no_creation(tree,tmp_path):
    w,scope=tree
    service=N.current_user_history()
    assert service.receipts(Ctl())==() and list(scope.path.iterdir())==[]
    raw=fixture_receipts(tmp_path,scope.sid)
    app=populate(w,scope,raw)
    rows=service.readers(empty).receipts.read(Ctl())
    assert [r.package for r in rows]==["Fixture FX"]*2
    assert (app/H.NAMES["receipts"]).read_bytes()==raw
    assert sorted(x.name for x in app.iterdir())==[H.NAMES["receipts"]]
    assert service.legacy(empty(),Ctl())==()
    assert service.readers(empty).import_slot is None
    with pytest.raises(H.Unavailable):service.import_legacy(L.SourceSlot.SOURCE,Ctl())

def test_legacy_rows_never_grant_ownership(tree,tmp_path):
    import io
    w,scope=tree
    seed=tmp_path/"legacy-seed.sqlite"
    with L.LegacyHistory.open_fixture(seed,receipts.Scope("user",scope.sid)) as db:
        db.import_log(L.SourceSlot.EXE,io.BytesIO(b"2026-10-22 08:38:10  Private.zip: One.aex -> C:\\Fixture\\One.aex\n"))
    raw=seed.read_bytes()
    app=populate(w,scope,raw,"legacy")
    row,=N.current_user_history().legacy(empty(),Ctl())
    assert row.source==L.SourceSlot.EXE and row.link is None and row.target_token is None
    assert row.status=="not_covered"
    assert (app/H.NAMES["legacy"]).read_bytes()==raw

def test_sqlite_sidecar_and_open_writer_refused(tree,tmp_path):
    w,s=tree
    raw=fixture_receipts(tmp_path,s.sid);app=populate(w,s,raw);svc=N.current_user_history()
    f=app/H.NAMES["receipts"];j=app/(f.name+"-wal")
    j.write_bytes(b"fixture sidecar")
    with pytest.raises(H.Unavailable):svc.receipts(Ctl())
    assert j.read_bytes()==b"fixture sidecar" and f.read_bytes()==raw
    j.unlink()
    with f.open("r+b"):
        with pytest.raises(H.Unavailable):svc.receipts(Ctl())
    assert len(svc.receipts(Ctl()))==2

def test_unowned_changed_or_multi_link_file_refused(tree,tmp_path):
    w,s=tree;raw=fixture_receipts(tmp_path,s.sid)
    app=populate(w,s,raw);file=app/H.NAMES["receipts"]
    other=tmp_path/"alias";os.link(file,other)
    with pytest.raises(H.Unavailable):N.current_user_history().receipts(Ctl())
    assert file.read_bytes()==raw
    other.unlink()
    # A default inherited file must not masquerade as an explicitly protected index.
    file.unlink();file.write_bytes(raw)
    with pytest.raises(H.Unavailable):N.current_user_history().receipts(Ctl())

def test_notice_change_after_pin_and_reject_after_close(tree,tmp_path):
    w,s=tree;raw=fixture_receipts(tmp_path,s.sid)
    app=populate(w,s,raw)
    with N._NativeReadPort().pin("receipts",None,Ctl()) as lease:
        assert lease.unchanged(lease.evidence)
        (app/"unrelated.fixture").write_bytes(b"")
        assert not lease.unchanged(lease.evidence)
    assert not lease.unchanged(lease.evidence)
    with pytest.raises(H.Unavailable):lease.db_bytes(H.MAX_IMAGE)

def test_factory_inert_known_slots_only(monkeypatch):
    def forbidden(*args):raise AssertionError("no discovery before a valid reader request")
    monkeypatch.setattr(N,"_authority",forbidden)
    api=N.current_user_history()
    assert api.readers(empty).import_slot is None
    with pytest.raises(H.Unavailable):api.import_legacy(L.SourceSlot.EXE,Ctl())
    with pytest.raises(H.Unavailable):
        with N._NativeReadPort().pin("../receipts",None,Ctl()):pass

def test_scope_policy_rejects_remote_profile_and_wrong_folder():
    assert not N._direct_home(Path(r"\\server\users\friend"),Path(r"\\server\users\friend\AppData\Local"))
    assert not N._direct_home(Path(r"C:\Users\A"),Path(r"C:\Users\B\AppData\Local"))
    assert N._direct_home(Path(r"C:\Users\A"),Path(r"C:\Users\A\AppData\Local"))

def test_native_token_vs_shell_never_reads_real_known_folder(tmp_path,monkeypatch):
    # Exercise process/thread/shell-token ABI; replace the two persistence-backed
    # shell-folder lookups so this test never resolves a real user directory.
    seen=[]
    def known(token,guid):
        assert token.value
        seen.append((token.value,guid))
        return tmp_path if guid==N._PROFILE else tmp_path/"AppData"/"Local"
    monkeypatch.setattr(N,"_known",known)
    with N._authority(W._Windows()) as auth:
        assert auth.path==tmp_path/"AppData"/"Local"
        assert H._USER.fullmatch(auth.sid)
        assert len(auth.logon)>4
    assert len(seen)==2 and seen[0][0]==seen[1][0]

def test_changed_principal_during_read_rejected(tree,tmp_path,monkeypatch):
    w,s=tree
    populate(w,s,fixture_receipts(tmp_path,s.sid))
    with N._NativeReadPort().pin("receipts",None,Ctl()) as lease:
        @contextmanager
        def switched(_):
            yield replace(s,logon="another-logon")
        monkeypatch.setattr(N,"_authority",switched)
        with pytest.raises(H.Unavailable):lease.db_bytes(H.MAX_IMAGE)

@pytest.mark.parametrize("acl",["O:SYG:SYD:P(A;;FA;;;SY)",
    "O:{s}G:SYD:P(A;;FW;;;BU)","O:{s}G:SYD:(A;;FA;;;{s})",
    "O:{s}G:SYD:P(OA;CI;GA;;;WD)","O:{s}G:SYD:P(A;;FR;;;BU)"])
def test_unknown_or_shared_acl_never_admitted_for_private_index(acl):
    sid="S-1-5-21-453"
    with pytest.raises(H.Unavailable):N._policy(acl.format(s=sid),sid,True)
