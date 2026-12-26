"""H4: fixed, current-user SQLite transactions for legacy observations and install audits.

No GUI-selected paths, subprocess, UAC, registry, deletion/ownership decisions or
live discovery during construction. Keep new provenance/receipts separate.
"""
from __future__ import annotations
from contextlib import contextmanager, closing, ExitStack
from dataclasses import dataclass
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import sqlite3
import sys
import uuid

from . import core, native_user_history as N, user_history_store as H
from . import legacy_history as L, win_targets as nt
from .broker_entry import _dll,_fn

DB=H.NAMES["legacy"]
JOURNAL=DB+"-journal"
LOCK="legacy-writer.lock"

@dataclass(frozen=True)
class _Deploy:
    mode:str
    root:Path
    entry:Path

def _deployment():
    if getattr(sys,"frozen",False):
        buf=C.create_unicode_buffer(32768)
        fn=_fn(_dll("kernel32"),"GetModuleFileNameW",W.DWORD,W.HANDLE,W.LPWSTR,W.DWORD)
        n=fn(None,buf,len(buf))
        N._ok(0<n<len(buf) and buf.value==sys.executable,"running_image_mismatch")
        p=Path(buf.value)
        N._ok(p.suffix.casefold()==".exe","unconfirmed_image")
        d=_Deploy("package",p.parent,p)
    else:
        p=Path(core.__file__)
        N._ok(core.__spec__ and core.__spec__.origin==str(p) and p.is_absolute()
              and p.name=="core.py" and p.parent.name=="ae_plugin_installer"
              and p.parent==Path(__file__).parent,"unconfirmed_loaded_project")
        d=_Deploy("source",p.parent.parent,p)
    N._ok(str(core.APP_DIR)==str(d.root) and str(core.LOG_FILE)==str(d.root/"install_log.txt"),
          "unexpected_legacy_location")
    return d

def _child(w,stack,parent,name,kind,access,share,create=False):
    h=w.relative(parent,name,kind=kind,access=access,share=share,create=create)
    stack.callback(w.close,h)
    return h

def _source(w,stack,slot,scope,job):
    d=_deployment()
    N._ok(type(d) is _Deploy and d.mode in ("source","package"),"unsupported_deployment")
    if d.mode=="package":
        N._ok(slot is L.SourceSlot.EXE and d.entry.parent==d.root
              and d.entry.suffix.casefold()==".exe","unsupported_packaged_slot")
    else:
        N._ok(d.entry==d.root/"ae_plugin_installer"/"core.py","unsupported_source_entry")
    root=N._open_path(w,d.root,stack,job)
    N._policy(w.descriptor(root)[0],scope.sid,False)
    package=root if d.mode=="package" else _child(w,stack,root,"ae_plugin_installer","dir",nt._DIR,3)
    N._policy(w.descriptor(package)[0],scope.sid,False)
    anchor=_child(w,stack,package,d.entry.name,"file",nt._READ,1)
    N._policy(w.descriptor(anchor)[0],scope.sid,False)
    parent=root if slot is L.SourceSlot.SOURCE or d.mode=="package" else _child(w,stack,root,"dist","dir",nt._DIR,3)
    N._policy(w.descriptor(parent)[0],scope.sid,False)
    path=d.root/("dist" if parent!=root else "")/"install_log.txt"
    h=_child(w,stack,parent,"install_log.txt","file",nt._READ,1)
    facts=w._facts(h);N._policy(facts[6],scope.sid,False)
    N._ok(facts[0]<=H.MAX_SOURCE,"oversize_legacy_source")
    # PI05 needs a named read-only stream. No read is performed until that
    # stream is proven to be the native pinned ordinary file in this exact slot.
    stream=stack.enter_context(path.open("rb"))
    st=os.fstat(stream.fileno())
    N._ok((st.st_dev,st.st_ino)==N._handle_id(w,h) and st.st_size==facts[0],"source_changed")
    return stream,h,facts

def _get_or_provision(w,parent,name,kind,access,share):
    h=w.relative(parent,name,kind=kind,access=access,share=share,missing=True)
    return h if h is not None else w.relative(parent,name,kind=kind,access=access,share=share,create=True)

def _private(w,h,sid,*,directory=False):
    s=w.descriptor(h)[0]
    N._ok(w.security_matches(s,sid,directory=directory),"noncanonical_private_acl")

def _checked_file(w,h,sid,kind):
    _private(w,h,sid)
    facts=w._facts(h)
    if kind=="db":N._ok(0<facts[0]<=H.MAX_IMAGE,"invalid_index_size")
    elif kind=="idle":N._ok(facts[0]==0,"unverified_nonempty_sidecar")
    return facts

def _no_other_sidecars(w,app,name):
    N._ok(all(N._absent(w,app,name+s) for s in ("-wal","-shm")),"wal_or_shm_present")

def _guid_path(h,db_name):
    name=_fn(_dll("kernel32"),"GetFinalPathNameByHandleW",W.DWORD,W.HANDLE,W.LPWSTR,W.DWORD,W.DWORD)
    b=C.create_unicode_buffer(32768);n=name(h,b,len(b),1)
    N._ok(0<n<len(b) and b.value.startswith(chr(92)*2+"?"+chr(92)+"Volume{")
          and b.value.endswith(chr(92)+H.APP_DIR+chr(92)+db_name),"unverified_sqlite_anchor")
    return b.value

def _seed(w,app,sid,job,role):
    # Publish a *complete, valid empty* DB by handle, with no replacement.
    # This first-time provisioning can survive a cancelled first import; no
    # observation/cursor ever becomes visible until its own SQLite commit.
    if role=="legacy":
        with H._connection(None,"legacy",sid,job,new=True,writable=True) as c:
            raw=c.serialize()
    else:
        N._ok(role=="receipts","invalid_role")
        from . import receipts as R
        with closing(sqlite3.connect(":memory:",isolation_level=None)) as c:
            for _,sqls in sorted(R._MIGRATIONS.items()):
                for sql in sqls:c.execute(sql)
            c.execute("INSERT INTO store_meta VALUES(1,'user',?)",(sid,))
            c.execute(f"PRAGMA application_id={R._APPLICATION_ID}")
            c.execute(f"PRAGMA user_version={R._SCHEMA_VERSION}")
            raw=c.serialize()
    with H._connection(raw,role,sid,job):pass
    h=w.relative(app,"pih4-"+uuid.uuid4().hex+".tmp",create=True,access=nt._EDIT,share=1)
    renamed=False
    try:
        _private(w,h,sid);w.put(h,raw);job.check()
        name=nt._basename(H.NAMES[role])
        buf=C.create_string_buffer(max(C.sizeof(nt._Rename),nt._Rename.name.offset+len(name)+2))
        hdr=nt._Rename.from_buffer(buf);hdr.replace=0;hdr.parent=app;hdr.size=len(name)
        C.memmove(C.addressof(buf)+nt._Rename.name.offset,name,len(name))
        ios=nt._IO()
        N._ok(w.ntset(h,C.byref(ios),buf,len(buf),10)==0,"seed_publish_conflict")
        renamed=True
        return N._handle_id(w,h)
    finally:
        if not renamed:
            # Only the just-created, still-held unnamed-by-caller staging member.
            flag=C.c_ubyte(1);w.setinfo(h,4,C.byref(flag),1)
        w.close(h)

def _read_image(w,h,n,job):
    N._ok(0<n<=H.MAX_IMAGE,"index_too_large")
    w.ok(w.seek(h,0,None,0),"rewind")
    out=bytearray();buf=C.create_string_buffer(64*1024);got=W.DWORD()
    while len(out)<n:
        job.check();want=min(len(buf),n-len(out))
        w.ok(w.read(h,buf,want,C.byref(got),None),"read index")
        N._ok(got.value==want,"short_read");out.extend(buf.raw[:want])
    return bytes(out)

class _TxnParser(H._Legacy):
    @contextmanager
    def _transaction(self):
        # The outer BEGIN IMMEDIATE already holds the writer slot; keep the
        # parser's cursor check and inserts inside that same outer transaction.
        self._job.check()
        N._ok(self._db.in_transaction,"missing_transaction")
        self._db.execute("SAVEPOINT pi_import")
        try:
            yield
            self._job.check()
            self._db.execute("RELEASE pi_import")
        except BaseException:
            # Outer owner always rolls the entire transaction back.
            raise

def _validate(c,sid,job,role):
    # Reuse H2's complete reader contract on the exact pending SQLite image
    # before allowing it to become durable, including its global history cap.
    with H._connection(c.serialize(),role,sid,job):pass

def _before_commit(w,scope,app,db,journal,source,facts,role,job):
    job.check()
    with N._authority(w) as current:N._ok(current==scope,"principal_changed")
    _private(w,app,scope.sid,directory=True);_private(w,db,scope.sid);_private(w,journal,scope.sid)
    _no_other_sidecars(w,app,H.NAMES[role])
    if role=="legacy":N._ok(w._facts(source)==facts,"changed_source")
    job.check()

def _perform(slot,control,*,audit=None):
    if audit is None:
        N._ok(type(slot) is L.SourceSlot,"unknown_slot")
        role="legacy";lock_name=LOCK
    else:
        from . import install_audit as A
        N._ok(slot is None and type(audit) is A._Submission,"invalid_audit")
        role="receipts";lock_name="receipts-writer.lock"
    db_name=H.NAMES[role];journal_name=db_name+"-journal"
    job=H._Budget(control);w=nt._Windows()
    with ExitStack() as held:
        scope=held.enter_context(N._authority(w))
        source=source_facts=None
        if role=="legacy":stream,source,source_facts=_source(w,held,slot,scope,job)
        home=N._open_path(w,scope.path,held,job)
        N._node(w,home,scope.path,"directory",(),scope,False)
        job.check()
        app=_get_or_provision(w,home,H.APP_DIR,"dir",nt._DIR,3);held.callback(w.close,app)
        _private(w,app,scope.sid,directory=True)
        lock=_get_or_provision(w,app,lock_name,"file",nt._READ,0);held.callback(w.close,lock)
        _checked_file(w,lock,scope.sid,"idle")
        _no_other_sidecars(w,app,db_name)
        db=w.relative(app,db_name,access=nt._READ,share=3,missing=True)
        if db is None:
            N._ok(N._absent(w,app,journal_name),"orphan_journal")
            new_id=_seed(w,app,scope.sid,job,role)
            db=_child(w,held,app,db_name,"file",nt._READ,3)
            N._ok(N._handle_id(w,db)==new_id,"seed_was_replaced")
        else:held.callback(w.close,db)
        _checked_file(w,db,scope.sid,"db")
        # Continuous deny-delete pins for both fixed names throughout SQLite's
        # path-based opens. Reject an already open write handle before handover.
        with ExitStack() as probing:
            guard=_child(w,probing,app,db_name,"file",nt._READ,1)
            facts=_checked_file(w,guard,scope.sid,"db")
            image=_read_image(w,guard,facts[0],job)
            with H._connection(image,role,scope.sid,job):pass
        j=_get_or_provision(w,app,journal_name,"file",nt._READ,3);held.callback(w.close,j)
        _checked_file(w,j,scope.sid,"idle")
        with ExitStack() as probing:
            jguard=_child(w,probing,app,journal_name,"file",nt._READ,1)
            _checked_file(w,jguard,scope.sid,"idle")
        job.check()
        # The SQLite path is a volume-GUID path obtained from the held DB, not
        # a drive letter resolved again after the namespace checks.
        c=held.enter_context(closing(sqlite3.connect(_guid_path(db,db_name),isolation_level=None,
                                timeout=min(.15,job.remaining()))))
        c.execute("PRAGMA trusted_schema=OFF")
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA temp_store=MEMORY")
        c.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED,0)
        c.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,H.MAX_IMAGE)
        c.execute("PRAGMA synchronous=FULL")
        N._ok(c.execute("PRAGMA journal_mode=TRUNCATE").fetchone()==("truncate",),"unsupported_journal")
        page_size=c.execute("PRAGMA page_size").fetchone()[0]
        N._ok(512<=page_size<=65536,"invalid_page_size")
        c.execute("PRAGMA max_page_count="+str(H.MAX_IMAGE//page_size))
        c.set_progress_handler(lambda:int(job.cancelled),128)
        try:
            c.execute("BEGIN IMMEDIATE")
            _validate(c,scope.sid,job,role)
            if role=="legacy":
                parsed=_TxnParser(c,scope.sid,N._handle_id(w,db),job)
                result=parsed.import_log(slot,stream)
            else:result=A._append(c,scope.sid,audit)
            _validate(c,scope.sid,job,role)
            _before_commit(w,scope,app,db,j,source,source_facts,role,job)
            job.check()
            c.execute("COMMIT")
            return result
        except BaseException:
            if c.in_transaction:
                c.set_progress_handler(None,0)
                c.execute("ROLLBACK")
            raise

class _NativeHistory(H.UserHistory):
    def import_legacy(self,slot,control):
        try:return _perform(slot,control)
        except H.Unavailable:raise
        except (nt.TargetConflict,sqlite3.OperationalError):
            raise H.Unavailable("history_busy_or_changed") from None
        except Exception:
            raise H.Unavailable("history_import_unavailable") from None

def current_user_history():
    """Call import_legacy only from an explicit, confirmed slot action in the UI."""
    return _NativeHistory(N._NativeReadPort())
