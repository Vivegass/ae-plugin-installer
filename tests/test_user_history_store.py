"""H2: system evidence is injected; all SQLite images and sources belong to tmp_path."""
from contextlib import contextmanager
from dataclasses import replace
import sqlite3

import pytest
from ae_plugin_installer import user_history_store as H, inventory, legacy_history as L
from ae_plugin_installer.receipts import Scope, ReceiptStore

USER="S-1-5-21-453"
class Ctrl:
    cancelled=False
    def remaining(self):return 3.
def witness(path, kind, parent=(), *, private=True):
    st=path.stat()
    return H.Node(path,(st.st_dev,st.st_ino),parent,kind,USER,
                  frozenset((USER,"S-1-5-18")),True,True,True,private,
                  st.st_nlink if kind=="file" else 1, st.st_size if kind=="file" else 0, (getattr(st,'st_birthtime_ns',st.st_ctime_ns),st.st_mtime_ns))

class Port:
    def __init__(self,tmp):
        self.home=tmp/"LocalAppData"; self.home.mkdir()
        self.deploy=tmp/"Project"; (self.deploy/"dist").mkdir(parents=True)
        self.actor=H.User(USER,USER,"logon-1",False,False,H.LOCAL_APP_DATA,self.home,witness(self.home,"directory").identity)
        self.home_w=witness(self.home,"directory")
        self.deploy_w=witness(self.deploy,"directory",private=False)
        self.run=H.Deployment("source",self.deploy,self.deploy/"ae_plugin_installer"/"__main__.py",True,self.deploy_w.identity,(1,99))
        self.folder=self.home/H.APP_DIR
        self.calls=[]
        self.tweak=lambda v:v
        self.bump=False; self.busy=False
    @contextmanager
    def pin(self, kind, slot, control):
        self.calls.append(("pin",kind,slot))
        role=H.NAMES[kind]; target=self.folder/role
        folder=witness(self.folder,"directory",self.home_w.identity) if self.folder.exists() else None
        db=witness(target,"file",folder.identity) if target.exists() else None
        source=None; parent=None
        if slot is not None:
            parent=self.deploy if slot==L.SourceSlot.SOURCE else self.deploy/"dist"
            if parent.exists() and (parent/"install_log.txt").exists():
                pw=witness(parent,"directory",self.deploy_w.identity if parent!=self.deploy else (),private=False)
                source=witness(parent/"install_log.txt","file",pw.identity,private=False)
                parent=pw
            else:
                parent=None
        v=self.tweak(H.Evidence(kind,self.actor,self.home_w,folder,db,True,True,
                                self.run if slot is not None else None,parent,source))
        outer=self
        class Lease:
            evidence=v
            def db_bytes(self, limit):
                outer.calls.append(("read",kind))
                if outer.busy:raise H.Unavailable("busy")
                return target.read_bytes()
            def source_file(self):
                outer.calls.append(("open-source",slot))
                return source.path.open("rb")
            def unchanged(self,expected):
                return expected==v and not outer.bump
            def publish_legacy(self, expected, raw, ctl):
                outer.calls.append(("publish",expected.kind))
                if outer.bump or ctl.cancelled: return False
                if not self.unchanged(expected):return False
                outer.folder.mkdir(exist_ok=True)
                scratch=outer.folder/"new.tmp"
                scratch.write_bytes(raw)
                scratch.replace(target)
                return True
        yield Lease()

@pytest.fixture
def port(tmp_path):
    p=Port(tmp_path)
    for base in (p.deploy,p.deploy/"dist"):
        (base/"install_log.txt").write_bytes(b"2026-10-22 08:38:10  Private.zip: One.aex -> C:\\Fixture\\One.aex\r\n")
    return p

def snapshot():
    return inventory.InventorySnapshot("r",(),(),(),(),(),False)

def test_no_native_binding_and_read_missing_never_creates(port):
    no=H.UserHistory()
    with pytest.raises(H.Unavailable):no.receipts(Ctrl())
    h=H.UserHistory(port)
    assert h.receipts(Ctrl())==() and h.legacy(snapshot(),Ctrl())==()
    assert [op[0] for op in port.calls]==["pin","pin"] and not port.folder.exists()
    sources=h.readers(snapshot)
    assert sources.import_slot is None
    assert sources.receipts.read(Ctrl())==()

def test_explicit_import_two_sources_idempotent_private(port):
    h=H.UserHistory(port);c=Ctrl()
    assert h.import_legacy(L.SourceSlot.SOURCE,c).added==1
    assert h.import_legacy(L.SourceSlot.SOURCE,c).added==0
    assert h.import_legacy(L.SourceSlot.EXE,c).added==1
    assert [v for op,v,*_ in port.calls if op=="open-source"]==[L.SourceSlot.SOURCE,L.SourceSlot.SOURCE,L.SourceSlot.EXE]
    file=port.folder/H.NAMES["legacy"]
    before=file.read_bytes()
    rows=h.legacy(snapshot(),c)
    assert len(rows)==2 and all(r.possible_copy and r.link is None for r in rows)
    assert b"Private.zip" not in before and b"One.aex" not in before and file.read_bytes()==before
    assert not (port.folder/H.NAMES["receipts"]).exists()
    with pytest.raises(H.Unavailable):h.import_legacy("../install_log.txt",c)

@pytest.mark.parametrize("change",[
 lambda v:replace(v,actor=replace(v.actor,token_sid="S-1-5-21-444")),
 lambda v:replace(v,actor=replace(v.actor,elevated=True)),
 lambda v:replace(v,actor=replace(v.actor,impersonating=True)),
 lambda v:replace(v,actor=replace(v.actor,folder_id="roaming")),
 lambda v:replace(v,home=replace(v.home,local_ntfs=False)),
 lambda v:replace(v,home=replace(v.home,chain_clean=False)),
 lambda v:replace(v,home=replace(v.home,canonical=False)),
 lambda v:replace(v,home=replace(v.home,writers=frozenset(["S-1-1-0"]))),
 lambda v:replace(v,sidecars_clear=False),
 lambda v:replace(v,namespace_pinned=False),
 lambda v:replace(v,source=replace(v.source,links=2)),
 lambda v:replace(v,source=replace(v.source,parent=(1,3))),
 lambda v:replace(v,source=replace(v.source,path=v.home.path/"install_log.txt")),
 lambda v:replace(v,deployment=replace(v.deployment,verified=False))])
def test_bad_provenance_never_opens_bytes_or_creates(port,change):
    port.tweak=change
    with pytest.raises(H.Unavailable):H.UserHistory(port).import_legacy(L.SourceSlot.SOURCE,Ctrl())
    assert len(port.calls)==1 and not port.folder.exists()

def test_stale_cancel_missing_or_busy_never_publish(port):
    h=H.UserHistory(port);c=Ctrl()
    port.bump=True
    with pytest.raises(H.Unavailable):h.import_legacy(L.SourceSlot.SOURCE,c)
    assert not port.folder.exists()
    port.bump=False;c.cancelled=True
    with pytest.raises(H.Unavailable):h.import_legacy(L.SourceSlot.EXE,c)
    c.cancelled=False
    h.import_legacy(L.SourceSlot.SOURCE,c)
    fp=port.folder/H.NAMES["legacy"];raw=fp.read_bytes()
    port.busy=True
    with pytest.raises(H.Unavailable):h.import_legacy(L.SourceSlot.EXE,c)
    assert fp.read_bytes()==raw

def test_receipts_existing_current_scope_schema_no_migration(port):
    h=H.UserHistory(port);c=Ctrl()
    port.folder.mkdir()
    file=port.folder/H.NAMES["receipts"]
    with ReceiptStore.open_fixture(file,Scope("user",USER)) as r:
        r.begin_run("R","I","Sample FX","install",USER)
        r.finish_run("R")
    raw=file.read_bytes()
    rows=h.receipts(c)
    assert len(rows)==2 and all(x.package=="Sample FX" for x in rows)
    assert all("subject" not in x.event and USER not in str(x.event) for x in rows)
    assert file.read_bytes()==raw
    with sqlite3.connect(file) as s:s.execute("PRAGMA user_version=1")
    changed=file.read_bytes()
    with pytest.raises(H.Unavailable):h.receipts(c)
    assert changed==file.read_bytes()

@pytest.mark.parametrize("edit",[
 "UPDATE meta SET sid='S-1-5-21-888'",
 "PRAGMA application_id=1",
 "CREATE TABLE unexpected(col TEXT)",
 "PRAGMA user_version=5"])
def test_foreign_db_not_replaced_or_repaired(port,edit):
    h=H.UserHistory(port);c=Ctrl();h.import_legacy(L.SourceSlot.SOURCE,c)
    file=port.folder/H.NAMES["legacy"]
    with sqlite3.connect(file) as s:s.execute(edit)
    before=file.read_bytes()
    with pytest.raises(H.Unavailable):h.import_legacy(L.SourceSlot.EXE,c)
    assert file.read_bytes()==before

def test_real_sqlite_lock_and_late_cas_dont_advance_history(port,monkeypatch):
    h=H.UserHistory(port);c=Ctrl()
    h.import_legacy(L.SourceSlot.SOURCE,c)
    path=port.folder/H.NAMES["legacy"]
    before=path.read_bytes()
    @contextmanager
    def pin(kind,slot,ctl):
        with Port.pin(port,kind,slot,ctl) as lease:
            read=lease.db_bytes
            def db_bytes(limit):
                # Timeout on the actual SQLite pager in this disposable database.
                con=sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True,timeout=.05)
                try:con.execute("SELECT count(*) FROM observations").fetchone()
                finally:con.close()
                return read(limit)
            lease.db_bytes=db_bytes
            yield lease
    monkeypatch.setattr(port,"pin",pin)
    holder=sqlite3.connect(path,isolation_level=None)
    try:
        holder.execute("BEGIN EXCLUSIVE")
        with pytest.raises(H.Unavailable):h.import_legacy(L.SourceSlot.EXE,c)
        holder.execute("ROLLBACK")
        assert path.read_bytes()==before
    finally:
        holder.close()
    @contextmanager
    def late(kind,slot,ctl):
        with Port.pin(port,kind,slot,ctl) as lease:
            publish=lease.publish_legacy
            def race(expected,raw,job):
                port.bump=True
                return publish(expected,raw,job)
            lease.publish_legacy=race
            yield lease
    monkeypatch.setattr(port,"pin",late)
    with pytest.raises(H.Unavailable,match="publication_not_confirmed"):
        h.import_legacy(L.SourceSlot.EXE,c)
    assert path.read_bytes()==before

def test_idempotence_refresh_cannot_publish_and_bad_acl_never_reads(port):
    h=H.UserHistory(port);c=Ctrl()
    h.import_legacy(L.SourceSlot.SOURCE,c)
    path=port.folder/H.NAMES["legacy"];before=path.read_bytes()
    port.calls.clear()
    h.import_legacy(L.SourceSlot.SOURCE,c)
    assert "publish" not in [op[0] for op in port.calls]
    h.legacy(snapshot(),c)
    assert before==path.read_bytes()
    for change in (
      lambda e:replace(e,actor=replace(e.actor,known_identity=(1,99))),
      lambda e:replace(e,database=replace(e.database,local_ntfs=False)),
      lambda e:replace(e,directory=replace(e.directory,protected=False)),
      lambda e:replace(e,database=replace(e.database,owner="S-1-1-0")),
      lambda e:replace(e,database=replace(e.database,links=2)),
      lambda e:replace(e,database=replace(e.database,generation=()))):
        port.tweak=change;port.calls.clear()
        with pytest.raises(H.Unavailable):h.legacy(snapshot(),c)
        assert [x[0] for x in port.calls]==["pin"]

def test_rotated_source_at_global_limit_keeps_last_readable_image(port):
    """Two legal per-source batches fill the global cap; rotation cannot hide them."""
    h=H.UserHistory(port)
    src=port.deploy/"install_log.txt"
    exe=port.deploy/"dist"/"install_log.txt"
    assert 2*L._MAX_ROWS==H.MAX_RECORDS
    for slot,path in ((L.SourceSlot.SOURCE,src),(L.SourceSlot.EXE,exe)):
        path.write_bytes(b"x\n"*L._MAX_ROWS)
        assert h.import_legacy(slot,Ctrl()).added==L._MAX_ROWS
    original=(port.folder/H.NAMES["legacy"]).read_bytes()
    port.calls.clear()
    # Both original logs are complete and idempotent even at the exact cap.
    for slot in (L.SourceSlot.SOURCE,L.SourceSlot.EXE):
        assert h.import_legacy(slot,Ctrl()).added==0
    assert not any(op[0]=="publish" for op in port.calls)
    rotated=src.with_name("replacement.txt")
    rotated.write_bytes(b"rotation\n")
    rotated.replace(src)
    with pytest.raises(H.Unavailable,match="index_too_large"):
        h.import_legacy(L.SourceSlot.SOURCE,Ctrl())
    assert not any(op[0]=="publish" for op in port.calls)
    assert (port.folder/H.NAMES["legacy"]).read_bytes()==original
    assert len(h.legacy(snapshot(),Ctrl()))==H.MAX_RECORDS
