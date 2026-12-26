"""H7 parent-local install provenance: diagnostic only. Nothing here authorizes mutation.

Use before_copy BEFORE dispatch, after_copy after validating that same job and before
releasing its extracted payload. Pass its exact result to H5 record_completed.
Only call project_current from an explicit inventory refresh on an I/O worker.
Display a match as 'observed by Pi (install report)', never as exclusive ownership.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import threading
from weakref import WeakValueDictionary, finalize
from uuid import UUID

from . import core, install_file_observation as files, inventory
from . import native_ae_read as read, native_ae_scope as admission
from . import native_user_history, user_history_store as H
from .receipts import FileProof
from .ui_preview import subject_id
from .win_targets import _Standard, _Windows, NativeUnavailable, TargetConflict


_lock=threading.Lock()
_pending=WeakValueDictionary()
_observed=WeakValueDictionary()
_REPORT_PAGE=48
_REPORT_BYTES=2*1024*1024
_MAX_ROWS=files._MAX_ROWS
_MAX_FILES=4
_MAX_TOTAL=64*1024*1024
_STATUS={"appeared_matching_payload":"creator_not_observed", "preexisting_matching":"present_before_copy",
         "preexisting_changed":"present_before_copy","shared":"shared_host_directory"}
_UNKNOWN={"before_not_proven","copy_not_reported","after_not_proven","namespace_changed","source_changed",
          "target_not_observed","target_bytes_differ"}
_DIAG={"not_sampled","observed","target_outside_registered_root","file_observation_limit","ambiguous_leaf",
       "unavailable_or_ambiguous_leaf","overlapping_direct_actions","time_limit"}
_ROW=frozenset("step action area relative status reason before_state before source after before_diagnostic after_diagnostic".split())


def before_copy(plan,roots,sandbox,*,request_id,extracted_root):
    if sandbox is not None:return None
    p=files.capture_before(plan,roots,sandbox,request_id=request_id,extracted_root=extracted_root)
    if type(p) is not files.Pending or p.reason!="captured":return None
    with _lock:_pending[id(p)]=p
    return p


def after_copy(pending,plan,result,roots,sandbox,*,request_id):
    # A worker's JSON or a look-alike dataclass must never become a local observation.
    if pending is None:return None
    with _lock:
        if _pending.pop(id(pending),None) is not pending:return None
    if sandbox is not None:return None
    out=files.compare_after(pending,plan,result,roots,sandbox,request_id=request_id)
    if type(out) is not files.Comparison or out.reason!="observed":return None
    with _lock:_observed[id(out)]=out
    return out


def _check(ok):
    if not ok: raise ValueError("invalid_install_observation")


def _hash(s):return type(s) is str and re.fullmatch(r"[a-f0-9]{64}",s) is not None


def _proof(v):
    if v is None:return None
    _check(type(v) is dict and set(v)=={"physical_id","sha256","size"} and
           type(v["physical_id"]) is str and re.fullmatch(r"w1-[a-f0-9]{16}-[a-f0-9]{32}",v["physical_id"]) and
           int(v["physical_id"][3:19],16)>0 and int(v["physical_id"][20:],16)>0 and
           _hash(v["sha256"]) and type(v["size"]) is int and 0<=v["size"]<=files._LIMIT)
    return FileProof(v["sha256"],v["size"],v["physical_id"])


def _relative(value):
    if type(value) is not str or not 1<=len(value)<=1024:return False
    path=Path(value)
    return (not path.anchor and str(path)==value and 0<len(path.parts)<=32 and
            path.suffix.lower()==".aex" and all(read._component(p) for p in path.parts))


def _validate(doc,rid,digest,details):
    _check(type(doc) is dict and set(doc)=={"version","evidence","request_id","submission_digest","verified_owner","can_remove","rows"}
           and type(doc["version"]) is int and doc["version"]==1 and doc["evidence"]=="unprivileged_parent_observations"
           and type(rid) is UUID and rid.int and doc["request_id"]==rid.hex and _hash(digest)
           and doc["submission_digest"]==digest and doc["verified_owner"] is False and doc["can_remove"] is False
           and type(doc["rows"]) is list and 0<len(doc["rows"])<=_MAX_ROWS)
    steps=defaultdict(list)
    for s in details:
        if (type(s) is dict and s.get("kind")=="copy" and type(s.get("step")) is int and
                type(s.get("action")) is int and s["step"]>=0 and s["action"]>=0):
            steps[s["step"],s["action"]].append(s)
    seen=set()
    for r in doc["rows"]:
        _check(type(r) is dict and set(r)==_ROW and type(r["step"]) is int and type(r["action"]) is int)
        key=(r["step"],r["action"])
        _check(key not in seen and len(steps[key])==1)
        seen.add(key);s=steps[key][0]
        area,rel,status,reason=r["area"],r["relative"],r["status"],r["reason"]
        _check((area==rel=="" or area in ("ae_plugins","mediacore") and _relative(rel)) and
               r["before_diagnostic"] in _DIAG and r["after_diagnostic"] in _DIAG)
        old,src,after=(_proof(r[k]) for k in ("before","source","after"))
        _check(r["before_state"]==("unknown" if r["before_diagnostic"]!="observed" else "present" if old else "absent"))
        if status=="unknown":_check(reason in _UNKNOWN);continue
        _check(status in _STATUS and reason==_STATUS[status] and src and after and src.identity!=after.identity
               and (src.size,src.sha256)==(after.size,after.sha256) and r["before_diagnostic"]==r["after_diagnostic"]=="observed"
               and s.get("reported_status")=="applied" and s.get("reason")=="copied" and s.get("status")=="needs_review"
               and s.get("evidence")=="copy_api_returned" and type(s.get("target")) is str and _relative(rel)
               and tuple(Path(s["target"]).parts[-len(Path(rel).parts):])==Path(rel).parts)
        _check((status=="shared")==(area=="mediacore") and area in ("ae_plugins","mediacore"))
        if status=="appeared_matching_payload":_check(old is None)
        if status=="preexisting_matching":_check(old==after)
        if status=="preexisting_changed":_check(old is not None and old!=after)
    return doc


def for_audit(observation,rid,digest,steps):
    if type(observation) is not files.Comparison:return None
    with _lock:
        if _observed.get(id(observation)) is not observation:return None
    try:
        # Validate before handing anything to the storage layer. No raw source paths,
        # payload bytes, free-form messages, callables, or arbitrary field names.
        return _validate(observation.for_report(request_id=rid,submission_digest=digest),rid,digest,steps)
    except (ValueError,TypeError,KeyError,AttributeError):return None


@dataclass(frozen=True)
class Match:
    subject: str
    request_id: UUID
    source: str="pi_report_observed"

    @property
    def verified_owner(self):return False

    @property
    def can_remove(self):return False


@dataclass(frozen=True)
class Projection:
    revision: str
    reason: str
    matches: tuple[Match,...]=()
    host_id: str | None=None
    checked: int=0
    total: int=0
    reports_checked: int=0
    phase: str="unavailable"
    withheld: int=0  # previously matched count in a checkpoint; never a current claim

    @property
    def progress_only(self):return self.reason in ("budget","finished")

    @property
    def complete(self):return self.phase=="done" and self.reason=="checked"

    @property
    def unknown(self):return self.checked-len(self.matches)-self.withheld

    @property
    def unprocessed(self):return self.total-self.checked


def _unique(pairs):
    out={}
    for k,v in pairs:
        _check(k not in out);out[k]=v
    return out


def _history_page(c,sid,job,visible,after):
    """Keyset page in a stable, admitted image. No matches until ALL pages have passed."""
    q="""SELECT p.id,p.run_id,p.payload,i.id FROM reports p JOIN runs r ON r.id=p.run_id
         JOIN instances i ON r.instance_id=i.id WHERE p.id GLOB 'h5-report-*'
         AND p.id>? AND p.sandbox=0 AND r.intent='install' AND r.actor_sid=?
         ORDER BY p.id LIMIT ?"""
    refs=[];count=total=0;last=after
    for report,run,raw,inst in c.execute(q,(after,sid,_REPORT_PAGE)):
        job.check()
        H._need(type(raw) is str and len(raw)<=512*1024,"oversized_report")
        if count and total+len(raw)>_REPORT_BYTES:return refs,count,last,False
        count+=1;total+=len(raw);last=report
        ridhex=report.removeprefix("h5-report-")
        _check(re.fullmatch(r"[a-f0-9]{32}",ridhex) and run=="h5-run-"+ridhex and inst=="h5-instance-"+ridhex)
        audit=json.loads(raw,object_pairs_hook=_unique)["install_audit"]
        _check(type(audit) is dict and type(audit["version"]) is int and audit["version"]==1)
        if "copy_observation" not in audit:continue
        rid=UUID(hex=ridhex)
        steps=audit["steps"];_check(type(steps) is list and len(steps)<=4096)
        evidence=_validate(audit["copy_observation"],rid,audit["submission_digest"],steps)
        by_action={(s["step"],s["action"]):s for s in steps if s.get("kind")=="copy"}
        for row in evidence["rows"]:
            if row["status"]!="appeared_matching_payload":continue
            i,j=row["step"],row["action"];s=by_action[(i,j)]
            if s["target"] not in visible:continue
            _check(visible[s["target"]].relative.parts==Path(row["relative"]).parts)
            sql=c.execute("SELECT ordinal,kind,status,reason,code FROM report_steps WHERE report_id=? AND step=? AND action=? LIMIT 2",(report,i,j)).fetchall()
            _check(type(s.get("ordinal")) is int and sql==[(s["ordinal"],"copy","needs_review","copied",None)])
            refs.append((s["target"],_proof(row["after"]),rid))
    return refs,count,last,count<_REPORT_PAGE


def _visible(snapshot,host):
    _check(len(snapshot.entries)<=H.MAX_RECORDS and len(snapshot.resources)<=H.MAX_RECORDS)
    by_id=defaultdict(list)
    for r in snapshot.resources:by_id[r.id].append(r)
    ids=Counter(e.physical_id for e in snapshot.entries);places=Counter(str(e.location) for e in snapshot.entries)
    rows={}
    expected=host/"Support Files"/"Plug-ins"
    reports=[r for r in snapshot.root_reports if r.root.kind=="ae_plugins" and
             str(r.root.path)==str(expected) and str(r.root.host)==str(host)]
    H._need(len(reports)==1 and reports[0].status=="scanned","missing_scan_coverage")
    for e in snapshot.entries:
        path=str(e.location);res=by_id[e.physical_id]
        if (e.kind=="aex" and e.physical_presence=="present" and e.identity_kind=="file_id" and e.root.kind=="ae_plugins" and str(e.root.host)==str(host)
                and str(e.root.path)==str(expected) and str(expected/e.relative)==path and _relative(str(e.relative)) and
                ids[e.physical_id]==places[path]==len(res)==1 and res[0].identity_kind=="file_id"
                and tuple(str(p) for p in res[0].locations)==(path,)):
            rows[path]=e
    return rows


class _ChangeFence:
    """One sticky, read-only subtree notification. Does not lock any plug-in file."""
    def __init__(self,w,dir_handle):
        import ctypes as C
        from ctypes import wintypes as W
        from .broker_entry import _dll,_fn
        k=_dll("kernel32")
        final=_fn(k,"GetFinalPathNameByHandleW",W.DWORD,W.HANDLE,W.LPWSTR,W.DWORD,W.DWORD)
        begin=_fn(k,"FindFirstChangeNotificationW",W.HANDLE,W.LPCWSTR,W.BOOL,W.DWORD)
        self._end=_fn(k,"FindCloseChangeNotification",W.BOOL,W.HANDLE)
        self._wait=_fn(k,"WaitForSingleObject",W.DWORD,W.HANDLE,W.DWORD)
        buf=C.create_unicode_buffer(32768)
        size=final(dir_handle,buf,len(buf),1)   # VOLUME_NAME_GUID, on the pinned root
        prefix=chr(92)*2+"?"+chr(92)+"Volume{"
        H._need(0<size<len(buf) and buf.value.startswith(prefix),"unverified_watch_anchor")
        self.identity=w.identity(dir_handle)
        h=begin(buf.value,True,0x11f) # name, directory name, attributes, size, last write, ACL
        H._need(h not in (None,W.HANDLE(-1).value),"unobservable_directory")
        self._h=h
        self._cleanup=finalize(self,self._end,h)
    def clean(self):return self._cleanup.alive and self._wait(self._h,0)==258
    def close(self):self._cleanup()


def _admitted(w,host):
    known=admission._known_context(w)
    local=host/"Support Files"/"Plug-ins"
    reg=tuple(x for x in admission._machine_records() if str(x.host)==str(host))
    return (str(host)==str(known.program/"Adobe"/"Adobe After Effects 2026") and bool(reg)
            and all(r.local is None or str(r.local)==str(local) for r in reg))


def _checked_files(host,visible,refs,sid,job,session):
    # Every name opened originates in an admitted inventory row, never in SQLite.
    H._need(len(refs)<=_MAX_FILES,"file_limit")
    w=_Windows();actor=read._token(w);H._need(actor[0]==sid,"actor_changed")
    H._need(_admitted(w,host),"unsupported_host")
    matches=[];total=0
    with ExitStack() as stack:
        pins=admission._Pins(w,stack)
        anchor=pins.dir(host/"Support Files"/"Plug-ins")
        if session.watch is None:session.watch=_ChangeFence(w,anchor)
        H._need(session.watch.identity==w.identity(anchor) and session.watch.clean(),"stale")
        for key,history in refs.items():
            job.check();e=visible[key]
            try:
                parent=pins.dir(e.location.parent)
                handle=w.relative(parent,e.relative.name,share=1,missing=True)
                if handle is None:continue
                try:
                    physical,fs=read._ids(w,handle)
                    if fs!=e.physical_id:continue
                    size=w.get(handle,1,_Standard()).size
                    if size<0 or size>files._LIMIT:continue
                    same=[(rid,proof) for rid,proof in history if proof.identity==physical.key and proof.size==size]
                    if not same:continue
                    total+=size;H._need(total<=_MAX_TOTAL,"byte_limit")
                    state,_=w.file_state(handle)
                    found=[rid for rid,proof in same if state.proof.sha256==proof.sha256]
                    if len(found)==1:matches.append(Match(subject_id(e),found[0]))
                finally:w.close(handle)
            except (NativeUnavailable,TargetConflict,OSError,admission._Refusal):
                continue  # unsupported/locked/stale leaf has no verified projection
        pins._check()
        H._need(read._token(w)==actor and _admitted(w,host),"scope_changed")
        H._need(session.watch.clean(),"stale")
    job.check()
    return tuple(matches)


class _Session:
    """Worker-local, one explicit refresh only. Only a sticky read-only change notification can span calls."""
    def __init__(self,snapshot,host_id):
        self.snapshot=snapshot
        self.host_id=host_id if type(host_id) is str and len(host_id)<=128 else None
        self.revision=""
        self.host=None
        self.watch=None
        self.phase="history"
        self.total=self.checked=self.reports=self.index=0
        self.cursor=""
        self.visible={}
        self.refs={}
        self.queue=()
        self.matches=[]
        self.store=None
        self.raw=None
        self.lock=threading.Lock()

    def result(self,reason=None):
        p=self.phase
        return Projection(self.revision,reason or ("checked" if p=="done" else
            "partial" if p in ("history","files") else p),tuple(self.matches),self.host_id,
            self.checked,self.total,self.reports,p)

    def progress(self,reason):
        # A previous page is not evidence that the store or host is still the
        # same. Expose counters only; keep the checkpoint private for admission
        # by a subsequent, actually funded page.
        return Projection(self.revision,reason,(),self.host_id,self.checked,
                          self.total,self.reports,self.phase,len(self.matches))

    def invalidate(self,reason):
        self.phase=reason
        self.matches.clear();self.checked=0
        self.release()
        return self.result()

    def release(self):
        self.raw=None;self.refs.clear();self.visible.clear();self.queue=()
        if self.watch is not None:self.watch.close();self.watch=None


def begin_projection(snapshot,selected_host_id,*,sandbox=None):
    """Prepare a fresh session without touching the OS. One caller owns its cursor; close it in a finally block."""
    s=_Session(snapshot,selected_host_id)
    try:
        H._need(type(snapshot) is inventory.InventorySnapshot and not snapshot.cancelled
                and type(snapshot.revision) is str and 0<len(snapshot.revision)<=256,"unavailable")
        s.revision=snapshot.revision
        if sandbox is not None:s.invalidate("sandbox");return s
        H._need(s.host_id is not None and len(snapshot.ae_hosts)<=64 and len(snapshot.root_reports)<=512,"unavailable")
        hosts=[h for h in snapshot.ae_hosts if admission.registered_host_id(h)==s.host_id]
        if len(hosts)!=1:s.invalidate("select_one_host");return s
        s.host=hosts[0]
        s.visible=_visible(snapshot,s.host)
        s.total=len(s.visible)
        if not s.total:s.phase="done"
    except Exception:s.invalidate("unavailable")
    return s


def _stop(control):
    # ReadControl.cancelled combines two different signals. An expired page can
    # resume with a fresh budget; an explicit cancellation invalidates all results.
    stop=getattr(control,"stop",None)
    if stop is not None and stop.is_set():return "cancelled"
    rem=control.remaining()
    if type(rem) not in (int,float) or not math.isfinite(rem):return "cancelled"
    if rem<=0:return "budget"
    return "cancelled" if control.cancelled else None


@contextmanager
def _page_store(s,job):
    # Capture the immutable SQLite image once. On following pages verify the
    # original actor, private location, file generation and absence of writers
    # against a fresh native lease. Never carry a SQLite/native handle across calls.
    port=native_user_history.current_user_history()._port
    with port.pin("receipts",None,job) as lease:
        e=lease.evidence
        H._admit(e,"receipts",None)
        if s.store is not None:H._need(e==s.store,"stale")
        H._need(lease.unchanged(e),"stale")
        raw=s.raw
        if s.store is None and e.database is not None:
            raw=lease.db_bytes(H.MAX_IMAGE)
            H._need(type(raw) is bytes and len(raw)==e.database.size,"stale")
        yield e,raw
        job.check();H._need(lease.unchanged(e),"stale")


def _batch(s,job):
    history=s.phase=="history"
    with _page_store(s,job) as (store,raw):
        sid=store.actor.token_sid
        if history:
            rows=[];count=0;last=s.cursor;end=True
            if raw is not None:
                with H._connection(raw,"receipts",sid,job) as db:
                    rows,count,last,end=_history_page(db,sid,job,s.visible,s.cursor)
        else:
            keys=s.queue[s.index:s.index+_MAX_FILES]
            # Multiple historical proofs for one leaf: open it ONCE and hash it
            # only if its current file ID and size match a single-valued claim.
            subset={k:tuple((rid,proof) for proof,rid in s.refs[k].items() if rid is not None)
                    for k in keys}
            result=_checked_files(s.host,s.visible,subset,sid,job,s)
    # Work in the expired/changed/unverified current page never becomes visible.
    job.check()
    if s.watch is not None:H._need(s.watch.clean(),"stale")
    if history:
        s.store=store
        s.cursor=last;s.reports+=count
        H._need(s.reports<=H.MAX_RECORDS,"history_limit")
        for path,proof,rid in rows:
            claims=s.refs.setdefault(path,{})
            if proof not in claims:claims[proof]=rid
            elif claims[proof]!=rid:claims[proof]=None  # competing requests stay ambiguous
        if not end:
            s.raw=raw
            return
        s.raw=None
        s.queue=tuple(s.refs)
        s.checked=s.total-len(s.queue)
        s.phase="files" if s.queue else "done"
    else:
        s.matches.extend(result);s.index+=len(keys);s.checked+=len(keys)
        if s.index==len(s.queue):s.phase="done"
    if s.phase=="done":s.release()


def advance_projection(session,snapshot,selected_host_id,control,*,sandbox=None):
    """Run ONE bounded page. Pass the same accepted snapshot and selected host.

    Call sequentially on an I/O worker; check refresh generation/revision/host
    before painting each immutable result. Matches describe observations made
    during THIS refresh, never exclusive ownership or removal permissions.
    Replace the UI match set on EVERY delivery, including an empty progress-only
    page. On budget display checked/total, not "0 matches"; resume this cursor
    with fresh control. Never replay a completed cursor as a refresh. On stale /
    cancelled / unavailable discard this session. No background scan is started.
    """
    if type(session) is not _Session:return Projection("","unavailable")
    s=session
    with s.lock:
        if sandbox is not None:return s.invalidate("sandbox")
        if s.snapshot is not snapshot or s.host_id!=selected_host_id or getattr(snapshot,"revision","")!=s.revision:
            return s.invalidate("stale")
        if s.phase not in ("history","files","done"):return s.result()
        job=None
        try:
            stop=_stop(control)
            if stop=="cancelled":return s.invalidate(stop)
            if s.watch is not None and not s.watch.clean():return s.invalidate("stale")
            if stop=="budget":return s.progress(stop)
            if s.phase=="done":
                # The first completed file batch already delivered and released
                # its fence. Replaying a sealed cursor cannot revalidate matches.
                return s.progress("finished") if s.matches else s.result()
            job=H._Budget(control)
            _batch(s,job)
            return s.result()
        except Exception as exc:
            try:stop=_stop(control)
            except Exception:stop="cancelled"
            if stop=="cancelled":return s.invalidate(stop)
            if isinstance(exc,H.Unavailable) and str(exc)=="stale":return s.invalidate("stale")
            if s.watch is not None and not s.watch.clean():return s.invalidate("stale")
            if stop=="budget" or (job is not None and job.remaining()<=0):return s.progress("budget")
            return s.invalidate("unavailable")


def close_projection(session):
    """Call in the worker's finally block on completion, cancellation or abandonment."""
    if type(session) is _Session:
        with session.lock:session.invalidate("cancelled")


def project_current(snapshot,selected_host_id,control,*,sandbox=None):
    """One bounded compatibility call. A partial return is NEVER a complete filter.

    For an interactive/progress UI, retain the cursor and use advance_projection
    one page at a time instead of restarting this function.
    """
    s=begin_projection(snapshot,selected_host_id,sandbox=sandbox)
    try:job=H._Budget(control)
    except Exception:return s.invalidate("cancelled")
    try:
        while True:
            if _stop(control)=="cancelled":return s.invalidate("cancelled")
            p=advance_projection(s,snapshot,selected_host_id,job,sandbox=sandbox)
            if p.reason!="partial":return p
    finally:
        close_projection(s)
