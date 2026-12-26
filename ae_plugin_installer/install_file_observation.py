"""H6: parent-only, non-authoritative evidence of ordinary AEX copy actions.

GUI/CLI contract: on an I/O thread call capture_before() *before releasing the
plan to its executor*. Pass the actual directory allocated during extraction
(Entry.tmp / TemporaryDirectory), never a worker-supplied path. After the same
submission use compare_after() while the extraction is still available. No open
handle or exclusive lock survives either call. The same H5 request UUID joins
the diagnostic; do not put it into the receipts ownership or backup tables.

The current exact issuer admits the standard registered AE 2026 local plug-in
directory and separately labels MediaCore shared. No folder/ZXP expansion, no
arbitrary source root or target-path fallback, no reads of live AE preferences.
Before/after observations plus an installer report do NOT identify the writer.
"""
from __future__ import annotations

from collections import Counter
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
import threading
import time
from uuid import UUID

from . import core, native_ae_read as read, native_ae_scope as admission
from .native_observation import _identity
from .receipts import FileProof
from .win_targets import _Windows, _Standard, NativeUnavailable, TargetConflict

_LIMIT=16*1024*1024
_MAX_ROWS=8
_ERRORS=(OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,admission._Refusal)


class _Unavailable(Exception):
    pass


def _need(condition, reason):
    if not condition: raise _Unavailable(reason)


@dataclass(frozen=True)
class Evidence:
    step: int
    action: int
    area: str
    relative: str
    status: str
    reason: str
    before_state: str = "unknown"  # None proof alone must never mean absent
    before: FileProof | None = None
    source: FileProof | None = None
    after: FileProof | None = None
    before_diagnostic: str = "not_sampled"
    after_diagnostic: str = "not_sampled"

    @property
    def verified_owner(self): return False

    @property
    def can_remove(self): return False


@dataclass(frozen=True)
class Comparison:
    reason: str
    rows: tuple[Evidence,...] = ()
    request_id: UUID | None = None
    plan_digest: str | None = None
    result_digest: str | None = None
    submission_digest: str | None = None

    def for_report(self, *, request_id, submission_digest):
        """For the matching H5 report only. Never a source of ownership/authority."""
        if (self.reason!="observed" or type(request_id) is not UUID or
            request_id!=self.request_id or submission_digest!=self.submission_digest):
            return None
        def file(p):
            return None if p is None else {"sha256":p.sha256,"size":p.size,"physical_id":p.identity}
        return {"version":1,"evidence":"unprivileged_parent_observations","request_id":request_id.hex,
                "submission_digest":self.submission_digest,"verified_owner":False,"can_remove":False,
                "rows":[{"step":r.step,"action":r.action,"area":r.area,"relative":r.relative,
                         "status":r.status,"reason":r.reason,"before_state":r.before_state,
                         "before_diagnostic":r.before_diagnostic,"after_diagnostic":r.after_diagnostic,
                         "source":file(r.source),"before":file(r.before),"after":file(r.after)} for r in self.rows]}


@dataclass(frozen=True)
class _Wish:
    step: int
    action: int
    src: Path
    dst: Path


@dataclass(frozen=True)
class _Sample:
    reason: str
    area: str = ""
    relative: str = ""
    namespaces: tuple = ()
    source: FileProof | None = None
    target: FileProof | None = None


class Pending:
    """One local comparison per submission. Not a capability to mutate anything."""
    def __init__(self,reason,identifier=None,digest=None,extracted=None,wishes=(),samples=()):
        self.reason=reason
        self._id,self._digest,self._extracted=identifier,digest,extracted
        self._wishes,self._samples=wishes,samples
        self._used=False
        self._lock=threading.Lock()
        self._start=time.monotonic()

    def __reduce__(self): raise TypeError("parent-local observation")


def _digest(obj):
    h=hashlib.sha256(); size=0
    for part in json.JSONEncoder(sort_keys=True,separators=(",",":"),allow_nan=False).iterencode(obj):
        size+=len(part)
        _need(size<=2*1024*1024,"submission_limit")
        h.update(part.encode("ascii"))
    return h.hexdigest()


def _within(base,path):
    # Only exact case/spelling, no deliberate inputs normalized to another path.
    return (len(path.parts)>len(base.parts) and
            path.parts[:len(base.parts)]==base.parts and admission._plain(str(path)) is not None)


def _inputs(plan,roots,rid,extracted):
    _need(type(rid) is UUID and rid.int and type(plan) is core.Plan and
          type(roots) in (tuple,list) and len(roots)==1 and type(roots[0]) is type(Path())
          and admission._plain(str(roots[0])) is not None,"unsupported_submission")
    _need(isinstance(extracted,Path) and isinstance(plan.root,Path) and
          str(extracted)==str(plan.root) and admission._plain(str(extracted)) is not None and
          re.fullmatch(r"aeinst_[a-z0-9_]{8}",extracted.name),"no_parent_extraction")
    _need(len(plan.steps)<=256 and sum(len(s.actions) for s in plan.steps)<=512,"submission_limit")
    wishes=[]
    for i,step in enumerate(plan.steps):
        for j,a in enumerate(step.actions):
            if (type(a) is not core.Action or a.kind!="copy" or not isinstance(a.item,Path) or
                a.item.suffix.lower()!=".aex" or not _within(extracted,a.item) or
                type(a.dest) is not core.Dest or a.dest.kind not in ("ae","abs")):continue
            if a.dest.kind=="ae" and (Path(a.dest.path).anchor or ".." in Path(a.dest.path).parts):continue
            dests=a.dest.resolve(roots)
            if len(dests)!=1:continue
            target=dests[0]/a.item.name
            if admission._plain(str(target)) is not None:wishes.append(_Wish(i,j,a.item,target))
    _need(wishes,"no_direct_aex")
    _need(len(wishes)<=_MAX_ROWS,"copy_observation_limit")
    return _digest([plan.to_dict(),[str(r) for r in roots]]),tuple(wishes)


def _layout(w,host,extracted):
    # Neither the plan, selected host string, nor the worker grants read access.
    known=admission._known_context(w)
    _need(str(extracted.parent)==str(known.profile/"AppData"/"Local"/"Temp"),"no_parent_extraction")
    _need(str(host)==str(known.program/"Adobe"/"Adobe After Effects 2026"),"unregistered_scope")
    registrations=tuple(x for x in admission._machine_records() if str(x.host)==str(host))
    _need(registrations,"unregistered_scope")
    approved={}
    for area,path,field in (("ae_plugins",host/"Support Files"/"Plug-ins","local"),
                            ("mediacore",known.program/"Adobe"/"Common"/"Plug-ins"/"7.0"/"MediaCore","shared")):
        values=[getattr(x,field) for x in registrations]
        if all(v is None or str(v)==str(path) for v in values):
            approved[area]=path
    _need(approved,"unregistered_scope")
    return approved


def _file(w,parent,name,*,missing):
    # Only the native leaf NAME_NOT_FOUND result is an absence. A missing parent,
    # an uncertain/link/shared/locked leaf or an invalid size is never an absence.
    handle=w.relative(parent,name,missing=missing,share=1)
    if handle is None:return None
    try:
        _need(0<=w.get(handle,1,_Standard()).size<=_LIMIT,"file_observation_limit")
        state,_=w.file_state(handle)
        return FileProof(state.proof.sha256,state.proof.size,_identity(w,handle).key)
    finally:
        w.close(handle)


def _namespace(pins,path):
    h=pins.dir(path)
    chain=tuple(_identity(pins.w,pins.cache[str(p)]).key for p in (*reversed(path.parents),path))
    return h,chain


def _sample(w,pins,areas,wish,actor):
    routes=[(area,root) for area,root in areas.items() if _within(root,wish.dst)]
    if len(routes)!=1:return _Sample("target_outside_registered_root")
    area,root=routes[0];rel=str(wish.dst.relative_to(root))
    try:
        src,src_ids=_namespace(pins,wish.src.parent)
        dest,dst_ids=_namespace(pins,wish.dst.parent)
        source=_file(w,src,wish.src.name,missing=False)
        target=_file(w,dest,wish.dst.name,missing=True)
        pins._check()
        _need(source is not None and (target is None or source.identity!=target.identity),"ambiguous_leaf")
        return _Sample("observed",area,rel,(actor,src_ids,dst_ids),source,target)
    except _Unavailable as exc:return _Sample(str(exc),area,rel)
    except _ERRORS:return _Sample("unavailable_or_ambiguous_leaf",area,rel)


def _capture(host,extracted,wishes):
    w=_Windows();actor=read._token(w);areas=_layout(w,host,extracted)
    counts=Counter(str(q.dst).casefold() for q in wishes)
    with ExitStack() as stack:
        pins=admission._Pins(w,stack)
        end=time.monotonic()+3.0
        rows=[]
        for wish in wishes:
            if counts[str(wish.dst).casefold()]>1:row=_Sample("overlapping_direct_actions")
            elif time.monotonic()>end:row=_Sample("time_limit")
            else:row=_sample(w,pins,areas,wish,actor)
            rows.append(row)
        pins._check()
        _need(read._token(w)==actor and _layout(w,host,extracted)==areas,"scope_changed")
        return tuple(rows)


def capture_before(plan,roots,sandbox,*,request_id,extracted_root):
    if sandbox is not None:return Pending("sandbox")
    if sys.platform!="win32":return Pending("unsupported_platform")
    try:
        digest,wishes=_inputs(plan,roots,request_id,extracted_root)
        samples=_capture(roots[0],extracted_root,wishes)
        return Pending("captured",request_id,digest,extracted_root,wishes,samples)
    except _Unavailable as exc:return Pending(str(exc))
    except _ERRORS:return Pending("unavailable")


def _compare(q,old,new,row):
    def evidence(status,reason):
        before_state=("unknown" if old.reason!="observed" else
                      "present" if old.target is not None else "absent")
        return Evidence(q.step,q.action,old.area,old.relative,status,reason,before_state,
                        old.target,old.source,new.target,old.reason,new.reason)
    if old.reason!="observed":return evidence("unknown","before_not_proven")
    if row is None:return evidence("unknown","copy_not_reported")
    if new.reason!="observed":return evidence("unknown","after_not_proven")
    if (new.area,new.relative,new.namespaces)!=(old.area,old.relative,old.namespaces):
        return evidence("unknown","namespace_changed")
    if new.source!=old.source:return evidence("unknown","source_changed")
    if new.target is None:return evidence("unknown","target_not_observed")
    if (new.target.size,new.target.sha256)!=(old.source.size,old.source.sha256):
        return evidence("unknown","target_bytes_differ")
    if old.area=="mediacore":return evidence("shared","shared_host_directory")
    if old.target is None:return evidence("appeared_matching_payload","creator_not_observed")
    if old.target==new.target:return evidence("preexisting_matching","present_before_copy")
    return evidence("preexisting_changed","present_before_copy")


def compare_after(pending,plan,result,roots,sandbox,*,request_id):
    if sandbox is not None:return Comparison("sandbox")
    if type(pending) is not Pending:return Comparison("invalid_observation")
    if pending.reason!="captured":return Comparison(pending.reason)
    with pending._lock:
        if pending._used:return Comparison("already_consumed")
        pending._used=True
    try:
        _need(time.monotonic()-pending._start<=3600,"observation_expired")
        digest,wishes=_inputs(plan,roots,request_id,pending._extracted)
        _need(request_id==pending._id and digest==pending._digest and wishes==pending._wishes,"submission_changed")
        try:
            _need(type(result) is core.RunResult and len(result.steps)<=2048,"invalid_result")
            typed=core.RunResult.from_worker_dict(result.to_dict(),plan,roots,None)
            result_digest=_digest(typed.to_dict())
        except _ERRORS: return Comparison("invalid_result")
        reports={(r.step,r.action,r.target):r for r in typed.steps
                 if r.kind=="copy" and r.status is core.Outcome.APPLIED and r.reason=="copied"}
        selected={q for q,old in zip(wishes,pending._samples)
                  if old.reason=="observed" and (q.step,q.action,str(q.dst)) in reports}
        eligible=tuple(q for q in wishes if q in selected)
        fresh=dict(zip(eligible,_capture(roots[0],pending._extracted,eligible))) if eligible else {}
        rows=tuple(_compare(q,old,fresh.get(q,_Sample("not_sampled")),reports.get((q.step,q.action,str(q.dst))))
                   for q,old in zip(wishes,pending._samples))
        # Deliberately match H5's canonical digest; a UUID alone is insufficient.
        submission_digest=_digest([plan.to_dict(),[str(r) for r in roots],typed.to_dict()])
        new_digest,_=_inputs(plan,roots,request_id,pending._extracted)
        _need(new_digest==digest,"submission_changed")
        return Comparison("observed",rows,request_id,digest,result_digest,submission_digest)
    except _Unavailable as exc:return Comparison(str(exc))
    except _ERRORS:return Comparison("unavailable")

