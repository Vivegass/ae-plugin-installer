"""H4: native explicit import on disposable NTFS with genuine SQLite transactions."""
from contextlib import contextmanager, ExitStack, closing
from pathlib import Path
import ctypes
import os
import sqlite3

import pytest

from ae_plugin_installer import native_user_import as T, native_user_history as N
from ae_plugin_installer import user_history_store as H, legacy_history as L, inventory
from ae_plugin_installer import win_targets as W

pytestmark=pytest.mark.skipif(os.name!="nt",reason="native Windows filesystem")
class Ctl:
    cancelled=False
    def remaining(self):return 3.
    def check(self):
        if self.cancelled:raise H.Unavailable("cancelled")
def inv():return inventory.InventorySnapshot("f",(),(),(),(),(),False)

@pytest.fixture
def roots(tmp_path,monkeypatch):
    w=W._Windows();sid=w.principal()
    with ExitStack() as stack:
        p=N._open_path(w,tmp_path,stack,Ctl())
        for name in ("Home","Project"):
            h=w.relative(p,name,kind="dir",create=True,access=W._DIR,share=3)
            w.close(h)
    home=tmp_path/"Home";project=tmp_path/"Project"
    (project/"ae_plugin_installer").mkdir(); (project/"dist").mkdir()
    (project/"ae_plugin_installer"/"core.py").write_bytes(b"# fixture authority\n")
    (project/"dist"/"Pi.exe").write_bytes(b"fixture provenance, never executed")
    for base in (project,project/"dist"):
        (base/"install_log.txt").write_bytes(b"2026-10-22 08:38:10  Private.zip: One.aex -> C:\\Fixture\\One.aex\n")
    @contextmanager
    def auth(_):yield N._Scope(sid,"test-logon",home)
    monkeypatch.setattr(N,"_authority",auth)
    monkeypatch.setattr(T,"_deployment",lambda:T._Deploy("source",project,project/"ae_plugin_installer"/"core.py"))
    return w,home,project

def test_missing_then_two_transactions_and_reopen(roots):
    w,home,pr=roots;s=T.current_user_history();c=Ctl()
    assert s.legacy(inv(),c)==() and list(home.iterdir())==[]
    assert s.import_legacy(L.SourceSlot.SOURCE,c).added==1
    assert s.import_legacy(L.SourceSlot.SOURCE,c).added==0
    assert s.import_legacy(L.SourceSlot.EXE,c).added==1
    app=home/H.APP_DIR
    assert (app/T.JOURNAL).stat().st_size==0
    raw=(app/T.DB).read_bytes()
    assert len(T.current_user_history().legacy(inv(),c))==2
    assert raw==(app/T.DB).read_bytes() and b"Private.zip" not in raw
    assert sorted(x.name for x in app.iterdir())==sorted((T.DB,T.JOURNAL,T.LOCK))
    assert all(r.target_token is None and r.link is None for r in s.legacy(inv(),c))

def test_frozen_exact_exe_slot_only(roots,monkeypatch):
    w,home,pr=roots
    monkeypatch.setattr(T,"_deployment",lambda:T._Deploy("package",pr/"dist",pr/"dist"/"Pi.exe"))
    s=T.current_user_history()
    with pytest.raises(H.Unavailable):s.import_legacy(L.SourceSlot.SOURCE,Ctl())
    assert not (home/H.APP_DIR).exists()
    assert s.import_legacy(L.SourceSlot.EXE,Ctl()).added==1

def test_hardlinked_source_and_cancelled_never_provision(roots,tmp_path):
    w,home,pr=roots;s=T.current_user_history();c=Ctl();c.cancelled=True
    with pytest.raises(H.Unavailable):s.import_legacy(L.SourceSlot.SOURCE,c)
    with pytest.raises(H.Unavailable):s.import_legacy("../install_log.txt",Ctl())
    os.link(pr/"install_log.txt",tmp_path/"src-alias")
    with pytest.raises(H.Unavailable):s.import_legacy(L.SourceSlot.SOURCE,Ctl())
    assert list(home.iterdir())==[]

def test_refuse_nonempty_journal_or_external_writer(roots):
    _,home,_=roots;s=T.current_user_history();s.import_legacy(L.SourceSlot.SOURCE,Ctl())
    app=home/H.APP_DIR;db=app/T.DB;j=app/T.JOURNAL;raw=db.read_bytes()
    j.write_bytes(b"unverified hot journal")
    with pytest.raises(H.Unavailable):s.import_legacy(L.SourceSlot.EXE,Ctl())
    with pytest.raises(H.Unavailable):s.legacy(inv(),Ctl())
    assert j.read_bytes()==b"unverified hot journal" and db.read_bytes()==raw
    j.write_bytes(b"")
    with closing(sqlite3.connect(db,timeout=.1,isolation_level=None)) as other:
        other.execute("BEGIN IMMEDIATE")
        with pytest.raises(H.Unavailable):s.import_legacy(L.SourceSlot.EXE,Ctl())
        other.execute("ROLLBACK")
    assert s.import_legacy(L.SourceSlot.EXE,Ctl()).added==1

def test_cancel_before_commit_rollback_no_partial_cursor(roots,monkeypatch):
    w,home,pr=roots;s=T.current_user_history();c=Ctl()
    s.import_legacy(L.SourceSlot.SOURCE,c)
    app=home/H.APP_DIR;raw=(app/T.DB).read_bytes()
    before=T._before_commit
    def cancel(*args):
        before(*args);c.cancelled=True
    monkeypatch.setattr(T,"_before_commit",cancel)
    with pytest.raises(H.Unavailable):s.import_legacy(L.SourceSlot.EXE,c)
    assert (app/T.DB).read_bytes()==raw and (app/T.JOURNAL).stat().st_size==0
    assert len(s.legacy(inv(),Ctl()))==1
    monkeypatch.setattr(T,"_before_commit",before)
    assert s.import_legacy(L.SourceSlot.EXE,Ctl()).added==1

def test_cap_rejects_rotated_new_line_without_changing_original(roots,monkeypatch):
    # This fixture lowers only H2's upper bound; H2 itself covers the real 32768.
    monkeypatch.setattr(H,"MAX_RECORDS",2)
    _,home,pr=roots;s=T.current_user_history();c=Ctl()
    for slot in (L.SourceSlot.SOURCE,L.SourceSlot.EXE):s.import_legacy(slot,c)
    raw=(home/H.APP_DIR/T.DB).read_bytes()
    p=pr/"new";p.write_bytes(b"x\n");p.replace(pr/"install_log.txt")
    with pytest.raises(H.Unavailable,match="index_too_large"):s.import_legacy(L.SourceSlot.SOURCE,c)
    assert (home/H.APP_DIR/T.DB).read_bytes()==raw and len(s.legacy(inv(),c))==2

@pytest.mark.parametrize("role",["db","journal","lock"])
def test_swapped_linked_members_are_never_modified(roots,tmp_path,role):
    _,home,_=roots;s=T.current_user_history();s.import_legacy(L.SourceSlot.SOURCE,Ctl())
    app=home/H.APP_DIR;p=app/{"db":T.DB,"journal":T.JOURNAL,"lock":T.LOCK}[role]
    original=p.read_bytes()
    os.link(p,tmp_path/"other")
    with pytest.raises(H.Unavailable):s.import_legacy(L.SourceSlot.EXE,Ctl())
    assert p.read_bytes()==original and (tmp_path/"other").read_bytes()==original

# Fixed subprocess program, isolated interpreter, no caller-supplied code/path,
# no home/PATH/PYTHON* environment. It accepts a fresh fixture nonce on stdin.
_CHILD=r'''from pathlib import Path
import ctypes as C,os,sqlite3,sys
from ctypes import wintypes as W
app=Path.cwd()
assert app.name=="AE Plugin Installer" and app.parent.name=="Home"
assert len(sys.argv)==2 and sys.argv[1] in ("busy","crash")
nonce=sys.stdin.buffer.readline(64).decode().strip()
assert len(nonce)==32 and (app/".pi-h4-fixture").read_text("ascii")==nonce
p=app/"legacy-history.sqlite";j=app/"legacy-history.sqlite-journal"
c=sqlite3.connect(p.as_uri()+"?mode=rw",uri=True,timeout=.1,isolation_level=None)
if sys.argv[1]=="busy":
    k=C.WinDLL("kernel32",use_last_error=True)
    f=k.CreateFileW
    f.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE]
    f.restype=W.HANDLE
    h=f(str(app/"legacy-writer.lock"),0x80000000,3,None,3,0,None)
    assert h==W.HANDLE(-1).value and C.get_last_error()==32
    try:c.execute("BEGIN IMMEDIATE")
    except sqlite3.OperationalError as ex:assert ex.sqlite_errorcode==sqlite3.SQLITE_BUSY
    else:raise AssertionError("foreign writer acquired")
    c.close();print("native_lock_busy sqlite_busy")
else:
    assert c.execute("PRAGMA journal_mode=TRUNCATE").fetchone()==("truncate",)
    c.execute("PRAGMA synchronous=FULL");c.execute("PRAGMA cache_size=1")
    c.execute("BEGIN IMMEDIATE")
    c.execute("CREATE TABLE inert_crash_fixture(x BLOB)")
    for i in range(32):c.execute("INSERT INTO inert_crash_fixture VALUES(zeroblob(8192))")
    assert j.stat().st_size>0
    os._exit(47)
'''

def _probe(app,mode):
    import subprocess,sys,uuid
    nonce=uuid.uuid4().hex;(app/".pi-h4-fixture").write_text(nonce,encoding="ascii")
    env={"SystemRoot":os.environ["SystemRoot"],"TMP":str(app.parent),"TEMP":str(app.parent)}
    return subprocess.run([sys.executable,"-I","-B","-c",_CHILD,mode],cwd=app,env=env,
                          input=nonce+"\n",text=True,capture_output=True,timeout=10,check=False)

def test_second_process_respects_pi_lock_and_sqlite_transaction(roots,monkeypatch):
    _,home,_=roots
    service=T.current_user_history()
    service.import_legacy(L.SourceSlot.SOURCE,Ctl())
    before=T._before_commit
    def competitor(*args):
        before(*args)
        r=_probe(home/H.APP_DIR,"busy")
        assert r.returncode==0 and r.stdout.strip()=="native_lock_busy sqlite_busy",r.stderr
    monkeypatch.setattr(T,"_before_commit",competitor)
    assert service.import_legacy(L.SourceSlot.EXE,Ctl()).added==1
    monkeypatch.setattr(T,"_before_commit",before)
    assert service.import_legacy(L.SourceSlot.EXE,Ctl()).added==0
    assert len(service.legacy(inv(),Ctl()))==2

def test_crashed_process_leaves_journal_unchanged_pending_explicit_recovery(roots):
    _,home,_=roots
    service=T.current_user_history()
    service.import_legacy(L.SourceSlot.SOURCE,Ctl())
    app=home/H.APP_DIR;r=_probe(app,"crash")
    assert r.returncode==47,r.stderr
    journal=(app/T.JOURNAL).read_bytes();raw=(app/T.DB).read_bytes()
    assert len(journal)>0
    with pytest.raises(H.Unavailable):service.legacy(inv(),Ctl())
    with pytest.raises(H.Unavailable):service.import_legacy(L.SourceSlot.EXE,Ctl())
    assert (app/T.JOURNAL).read_bytes()==journal and (app/T.DB).read_bytes()==raw

def test_junction_to_other_fixture_rejected_before_provision(roots,tmp_path,monkeypatch):
    import _winapi
    _,home,project=roots
    alias=tmp_path/"alternate"
    _winapi.CreateJunction(str(project),str(alias))
    monkeypatch.setattr(T,"_deployment",lambda:T._Deploy("source",alias,alias/"ae_plugin_installer"/"core.py"))
    with pytest.raises(H.Unavailable):T.current_user_history().import_legacy(L.SourceSlot.SOURCE,Ctl())
    assert list(home.iterdir())==[]

def test_refuse_foreign_schema_and_inherited_db_without_repair(roots,tmp_path):
    _,home,pr=roots;s=T.current_user_history();s.import_legacy(L.SourceSlot.SOURCE,Ctl())
    p=home/H.APP_DIR/T.DB
    with closing(sqlite3.connect(p,isolation_level=None)) as con:
        con.execute("PRAGMA user_version=11")
    before=p.read_bytes()
    with pytest.raises(H.Unavailable):s.import_legacy(L.SourceSlot.EXE,Ctl())
    assert p.read_bytes()==before
    p.unlink();p.write_bytes(before)
    with pytest.raises(H.Unavailable):s.import_legacy(L.SourceSlot.EXE,Ctl())
    assert p.read_bytes()==before
