"""H2: current-user history projections and staged legacy import, not a storage broker.

No default Windows port, profile lookup, OS elevation, SQLite path open or file write.
A trusted native implementation must resolve the original unelevated interactive token
and FOLDERID_LocalAppData using THAT token, pin physical root/ancestors/leaves, prove
effective owner/ACL (including delete-child), local NTFS, absence of SQLite sidecars
and concurrent writers, and retain the lease through read or atomic CAS publication.
A successful fixture port cannot grant production permission. Never accept these
objects from a GUI, IPC, registry strings, environment variables, or historical data.
"""
from __future__ import annotations

from contextlib import contextmanager, closing
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from functools import lru_cache
import unicodedata
import json
import math
import os
from pathlib import Path
import re
import sqlite3
from time import monotonic
from typing import Protocol

from . import inventory, legacy_history as legacy, receipts

LOCAL_APP_DATA = "F1B32785-6FBA-4FCF-9D55-7B8E7F157091"
APP_DIR = "AE Plugin Installer"
NAMES = {"legacy":"legacy-history.sqlite", "receipts":"receipts.sqlite"}
MAX_IMAGE = 16 * 1024 * 1024
MAX_SOURCE = 1024 * 1024
MAX_RECORDS = 32768
MAX_WORK = 3.
_SYSTEM = {"S-1-5-18", "S-1-5-32-544"}
_USER = re.compile(r"S-1-(?:5-21|12-1)(?:-[0-9]+){1,6}\Z")


_EVENTS = frozenset(['backup', 'begin', 'finalize', 'finish', 'prepare', 'report'])
_INTENT = frozenset(['install', 'remove', 'restore'])
_LEGACY = frozenset(['ambiguous', 'copy_reported', 'invalid_copy_path', 'invalid_encoding', 'invalid_time', 'line_too_long', 'malformed', 'matched_by_path', 'not_covered', 'not_observed', 'opaque', 'unknown_partial', 'unrecognized'])
_STATUSES = frozenset(['applied', 'cancelled', 'failed', 'needs_review', 'no_change', 'partial', 'prepared', 'reboot_pending', 'skipped', 'unknown'])


@dataclass(frozen=True)
class ReceiptObservation:
    """Sanitized event joined against its same-store package. No authority."""
    event: dict
    package: str


def _display_name(label):
    if not isinstance(label, str) or not 1 <= len(label) <= 120 or not label.strip():
        return "—"
    if any(not (unicodedata.category(c)[0] in "LN" or c in " .-+&()_") for c in label):
        return "—"
    return label.strip()


def _number(value):
    return value if type(value) is int and 0 <= value < 2**63 else 0


def _valid_time(value, *, utc):
    if not isinstance(value, str) or len(value) > 42:
        return False
    try:
        dt = datetime.fromisoformat(value)
        return (dt.tzinfo is not None and dt.utcoffset() == timedelta(0)) if utc else dt.tzinfo is None
    except (ValueError, OverflowError):
        return False


class Unavailable(RuntimeError):
    """Fixed diagnostic only; callers must not expose provider paths/errors."""


@dataclass(frozen=True)
class User:
    token_sid: str
    original_sid: str
    logon: str
    elevated: bool
    impersonating: bool
    folder_id: str
    known_path: Path
    known_identity: tuple
    interactive: bool = True


@dataclass(frozen=True)
class Node:
    path: Path
    identity: tuple  # stable volume + file index from the open handle, not a path hash
    parent: tuple
    kind: str
    owner: str
    writers: frozenset  # resolved effective mutators, including WRITE_DAC/DELETE_CHILD
    local_ntfs: bool
    chain_clean: bool
    canonical: bool
    protected: bool
    links: int
    size: int
    generation: tuple   # native creation and last-write generation


@dataclass(frozen=True)
class Deployment:
    layout: str  # source/package; context comes from the actual running image
    root: Path
    entry: Path
    verified: bool
    root_identity: tuple
    entry_identity: tuple


@dataclass(frozen=True)
class Evidence:
    kind: str
    actor: User
    home: Node
    directory: Node | None  # None only for a verified missing direct child
    database: Node | None
    sidecars_clear: bool
    namespace_pinned: bool  # includes nonexistence/parents and SQLite writer exclusion
    deployment: Deployment | None
    source_parent: Node | None
    source: Node | None


class Lease(Protocol):
    evidence: Evidence
    def db_bytes(self, limit): ...
    def source_file(self): ...
    def unchanged(self, expected): ...
    def publish_legacy(self, expected, raw, control): ...


class LocalPort(Protocol):
    # pin returns a context manager holding above evidence. Metadata discovery only.
    def pin(self, kind, slot, control): ...


def _need(value, reason):
    if not value:
        raise Unavailable(reason)


def _ident(x):
    return type(x) is tuple and len(x)==2 and all(type(i) is int and i>0 for i in x)


def _same_path(a,b):
    # Do not silently fold distinct spelling on case-sensitive directories.
    return str(a)==str(b)


def _path(p):
    _need(isinstance(p,Path), "invalid_path")
    # Local device mapping is checked before any *filesystem* probe.
    inventory._absolute(p)
    if os.name=="nt":
        _need(legacy._parts(str(p)) is not None, "invalid_path")


def _node(w, kind, sid, *, private=False):
    _need(type(w) is Node and w.kind==kind and _ident(w.identity)
          and type(w.generation) is tuple and len(w.generation)==2
          and all(type(i) is int and i>=0 for i in w.generation), "invalid_identity")
    _path(w.path)
    _need(w.local_ntfs is True and w.chain_clean is True and w.canonical is True,"untrusted_path")
    if kind=="file":
        _need(type(w.links) is int and w.links==1 and type(w.size) is int and w.size>=0, "ambiguous_file")
    _need(w.owner in {sid,*_SYSTEM} and type(w.writers) is frozenset
          and w.writers.issubset({sid,*_SYSTEM}), "untrusted_acl")
    if private:
        _need(w.owner==sid and w.protected is True, "not_private")


def _admit(e, role, slot):
    _need(type(e) is Evidence and e.kind==role and role in NAMES, "invalid_lease")
    a=e.actor
    _need(type(a) is User and isinstance(a.token_sid,str) and _USER.fullmatch(a.token_sid)
          and a.token_sid==a.original_sid and isinstance(a.logon,str) and 0<len(a.logon)<=128
          and a.interactive is True and a.elevated is False and a.impersonating is False
          and a.folder_id==LOCAL_APP_DATA, "not_original_user")
    _need(e.namespace_pinned is True and e.sidecars_clear is True, "namespace_busy_or_unpinned")
    sid=a.token_sid
    _node(e.home,"directory",sid)
    _need(e.home.owner==sid and _same_path(e.home.path,a.known_path)
          and e.home.identity==a.known_identity,"known_folder_mismatch")
    if e.directory is not None:
        _node(e.directory,"directory",sid,private=True)
        _need(_same_path(e.directory.path,e.home.path/APP_DIR) and e.directory.parent==e.home.identity
              and e.directory.identity!=e.home.identity,"app_folder_mismatch")
    if e.database is not None:
        _need(e.directory is not None,"db_without_parent")
        _node(e.database,"file",sid,private=True)
        _need(_same_path(e.database.path,e.directory.path/NAMES[role])
              and e.database.parent==e.directory.identity and 0<e.database.size<=MAX_IMAGE
              and e.database.identity not in (e.home.identity,e.directory.identity),"db_mismatch")
    if slot is None:
        _need(e.deployment is None and e.source_parent is None and e.source is None,"unexpected_source")
        return
    _need(role=="legacy" and type(slot) is legacy.SourceSlot,"unknown_slot")
    d=e.deployment
    _need(type(d) is Deployment and d.verified is True and _ident(d.root_identity)
          and _ident(d.entry_identity) and d.root_identity!=d.entry_identity,"unverified_deployment")
    _path(d.root);_path(d.entry)
    if d.layout=="source":
        _need(_same_path(d.entry,d.root/"ae_plugin_installer"/"__main__.py"),"unknown_entry")
        expected=d.root if slot is legacy.SourceSlot.SOURCE else d.root/"dist"
    elif d.layout=="package":
        _need(slot is legacy.SourceSlot.EXE and _same_path(d.entry.parent,d.root)
              and d.entry.suffix.lower()==".exe","unavailable_slot")
        expected=d.root
    else:
        raise Unavailable("unknown_layout")
    par=e.source_parent;src=e.source
    _node(par,"directory",sid);_node(src,"file",sid)
    _need(_same_path(par.path,expected)
          and ((par.identity==d.root_identity) if _same_path(par.path,d.root) else par.parent==d.root_identity)
          and _same_path(src.path,expected/"install_log.txt") and src.parent==par.identity
          and src.size<=MAX_SOURCE and src.identity not in (par.identity,d.entry_identity)
          and (e.database is None or src.identity!=e.database.identity), "source_mismatch")


class _Budget:
    def __init__(self,outer):
        self.outer=outer
        secs=outer.remaining()
        _need(type(secs) in (float,int) and math.isfinite(secs) and secs>0,"cancelled")
        self.deadline=monotonic()+min(MAX_WORK,secs)
        self.check()
    @property
    def cancelled(self):
        return bool(self.outer.cancelled or monotonic()>=self.deadline)
    def remaining(self):
        return max(0.,self.deadline-monotonic())
    def check(self):
        _need(not self.cancelled,"cancelled")


def _schema(conn):
    return tuple(conn.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema ORDER BY type,name LIMIT 150"))


@lru_cache(maxsize=2)
def _expected(kind):
    with closing(sqlite3.connect(":memory:")) as c:
        sqls=legacy._SCHEME if kind=="legacy" else tuple(
            s for _,statements in sorted(receipts._MIGRATIONS.items()) for s in statements)
        for sql in sqls:
            c.execute(sql)
        return _schema(c)


def _sqlite_header(raw):
    _need(type(raw) is bytes and 100<=len(raw)<=MAX_IMAGE
          and raw[:16]==b"SQLite format 3\x00" and raw[18:20]==b"\x01\x01","invalid_image")
    psize=int.from_bytes(raw[16:18],"big")
    psize=65536 if psize==1 else psize
    _need(512<=psize<=65536 and psize & (psize-1)==0
          and len(raw)==int.from_bytes(raw[28:32],"big")*psize,"invalid_page_bounds")


@contextmanager
def _connection(raw,kind,sid,job,*,new=False,writable=False):
    job.check()
    with closing(sqlite3.connect(":memory:",isolation_level=None,timeout=.1)) as c:
        if raw is not None:
            _sqlite_header(raw)
            c.deserialize(raw)
        c.execute("PRAGMA trusted_schema=OFF")
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA temp_store=MEMORY")
        c.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED,0)
        c.setlimit(sqlite3.SQLITE_LIMIT_LENGTH,MAX_IMAGE)
        c.set_progress_handler(lambda:int(job.cancelled),128)
        if new:
            _need(writable and raw is None and kind=="legacy","invalid_create")
            for sql in legacy._SCHEME:c.execute(sql)
            c.execute("INSERT INTO meta VALUES('user',?,?)",(sid,os.urandom(32)))
            c.execute(f"PRAGMA application_id={legacy._APP}")
            c.execute("PRAGMA user_version=1")
        else:
            _need(raw is not None,"absent")
        if not writable:c.execute("PRAGMA query_only=ON")
        magic,version=(legacy._APP,1) if kind=="legacy" else (receipts._APPLICATION_ID,receipts._SCHEMA_VERSION)
        _need(c.execute("PRAGMA application_id").fetchone()==(magic,)
              and c.execute("PRAGMA user_version").fetchone()==(version,)
              and _schema(c)==_expected(kind),"unsupported_schema")
        if kind=="legacy":
            meta=c.execute("SELECT scope,sid,length(key),typeof(key) FROM meta LIMIT 2").fetchall()
            _need(meta==[("user",sid,32,"blob")],"wrong_scope")
        else:
            _need(c.execute("SELECT scope,sid FROM store_meta LIMIT 2").fetchall()==[("user",sid)],
                  "wrong_scope")
            _need(not c.execute("SELECT 1 FROM runs WHERE actor_sid<>? LIMIT 1",(sid,)).fetchone(),
                  "mixed_scope")
        table="observations" if kind=="legacy" else "events"
        _need(c.execute(f"SELECT count(*) FROM (SELECT 1 FROM {table} LIMIT ?) ",
                        (MAX_RECORDS+1,)).fetchone()[0]<=MAX_RECORDS,"index_too_large")
        _need(c.execute("PRAGMA foreign_key_check").fetchone() is None,"unverified_index")
        job.check()
        yield c


class _Legacy(legacy.LegacyHistory):
    """Reuse PI-05 parser/append/lineage on an admitted *in-memory* image only."""
    def __init__(self,c,sid,identity,job):
        self._db=c
        self.scope=receipts.Scope("user",sid)
        self._key=c.execute("SELECT key FROM meta").fetchone()[0]
        self._identity=identity
        self._job=job
    @contextmanager
    def _transaction(self):
        self._job.check()
        with super()._transaction():
            yield
            self._job.check()


def _receipt_rows(c,job):
    # Only the relations matching the event type can supply a package label.
    query="""SELECT e.sequence,e.event_type,e.utc,e.data,i.label FROM events e
        LEFT JOIN steps s ON e.event_type IN ('prepare','finalize') AND s.id=e.subject
        LEFT JOIN reports p ON e.event_type='report' AND p.id=e.subject
        LEFT JOIN runs r ON r.id=CASE WHEN e.event_type IN ('begin','finish') THEN e.subject
                  WHEN s.id IS NOT NULL THEN s.run_id WHEN p.id IS NOT NULL THEN p.run_id END
        LEFT JOIN instances i ON i.id=r.instance_id ORDER BY e.sequence"""
    result=[]
    for seq,tag,utc,data,label in c.execute(query):
        job.check()
        _need(type(seq) is int and 0<seq<2**63 and tag in _EVENTS,"invalid_event")
        _need(type(data) is str and len(data)<=128*1024,"oversized_event")
        payload=json.loads(data)
        _need(type(payload) is dict,"invalid_event")
        safe={}
        if payload.get("status") in _STATUSES:safe["status"]=payload["status"]
        if payload.get("intent") in _INTENT:safe["intent"]=payload["intent"]
        if tag=="backup":safe["verified"]=payload.get("verified") is True
        if tag=="report":
            safe["sandbox"]=payload.get("sandbox") is True
            safe["step_count"]=_number(payload.get("step_count"))
        _need(_valid_time(utc,utc=True),"invalid_event_time")
        result.append(ReceiptObservation({"sequence":seq,"event_type":tag,"utc":utc,"data":safe},
                                     _display_name(label)))
    return tuple(result)


class UserHistory:
    def __init__(self,port: LocalPort | None=None):
        self._port=port

    @contextmanager
    def _view(self,role,slot,control):
        _need(self._port is not None,"native_store_not_connected")
        try:
            job=_Budget(control)
            with self._port.pin(role,slot,job) as lease:
                e=lease.evidence
                _admit(e,role,slot)
                _need(lease.unchanged(e),"stale")
                raw=None
                if e.database is not None:
                    job.check()
                    raw=lease.db_bytes(MAX_IMAGE)
                    _need(type(raw) is bytes and len(raw)==e.database.size,"changed_image")
                yield lease,e,raw,job
        except Unavailable:
            raise
        except Exception:
            raise Unavailable("storage_unavailable") from None

    def _read(self,role,snapshot,control):
        with self._view(role,None,control) as (lease,e,raw,job):
            result=()
            if raw is not None:
                with _connection(raw,role,e.actor.token_sid,job) as c:
                    if role=="receipts":
                        result=_receipt_rows(c,job)
                    else:
                        _need(type(snapshot) is inventory.InventorySnapshot
                              and len(snapshot.entries)<=MAX_RECORDS,"invalid_inventory")
                        hist=_Legacy(c,e.actor.token_sid,e.database.identity,job)
                        result=hist.history(snapshot)
                        # Path tokens are only internal join keys, not a UI data field.
                        result=tuple(replace(r,target_token=None,
                            time_local=r.time_local if _valid_time(r.time_local,utc=False) else None,
                            status=r.status if r.status in _LEGACY else "unrecognized") for r in result)
            job.check()
            _need(lease.unchanged(e),"stale")
            return result

    def receipts(self,control):
        return self._read("receipts",None,control)

    def legacy(self,snapshot,control):
        return self._read("legacy",snapshot,control)

    def readers(self,inventory_supplier):
        # Optional Qt adapter. Storage and CLI never import the window package.
        from . import ui_history as ui
        if self._port is None:return ui.HistorySources()
        def receipt_views(control):
            return tuple(ui.ReceiptView(row.event,row.package) for row in self.receipts(control))
        return ui.HistorySources(ui.ReadOnly(receipt_views,MAX_WORK),
                  ui.ReadOnly(lambda control:self.legacy(inventory_supplier(),control),MAX_WORK),None,"user")

    def import_legacy(self,slot,control):
        _need(type(slot) is legacy.SourceSlot,"unknown_slot")
        with self._view("legacy",slot,control) as (lease,e,raw,job):
            sid=e.actor.token_sid
            with _connection(raw,"legacy",sid,job,new=raw is None,writable=True) as c:
                hist=_Legacy(c,sid,e.database.identity if e.database else None,job)
                previous=hist._cursor(slot)
                job.check()
                with lease.source_file() as f:
                    st=os.fstat(f.fileno())
                    _need((st.st_dev,st.st_ino)==e.source.identity and st.st_size==e.source.size
                          and (getattr(st,"st_birthtime_ns",st.st_ctime_ns),st.st_mtime_ns)==e.source.generation
                          and _same_path(f.name,e.source.path) and not f.writable(),"stale_source")
                    result=hist.import_log(slot,f)
                job.check()
                _need(lease.unchanged(e),"stale")
                if raw is not None and not result.added and previous==hist._cursor(slot):
                    return result  # duplicate import: no writes or generation churn
                staged=c.serialize()
                _need(len(staged)<=MAX_IMAGE,"index_too_large")
            # Reopen the exact bytes as a reader, before allowing the CAS. A pair
            # of valid per-source imports can otherwise overflow the global limit
            # after rotation and publish a database that no reader can reopen.
            with _connection(staged,"legacy",sid,job):
                pass
            job.check()
            # This port operation must reacquire all facts under the SAME lease and
            # apply expected-absent/exact-generation CAS before any disk write.
            # It alone creates a private directory/file when necessary, never on tab open.
            _need(lease.publish_legacy(e,staged,job) is True,"publication_not_confirmed")
            return result
