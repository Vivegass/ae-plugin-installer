"""W3 Windows per-user saved-key transaction primitives. No live authority factory.

The handle-based transaction uses an exact current full E1 observation, not an
E2 display row. This module has only a disposable W0b fixture issuer. The W0c
display capability is NOT a source of write authority; no private View is unwrapped.
A future registered E1/E3 issuer must bind the exact installed host and current
profile, release its read-only prefs leaf before opening the write lease, and
provide pre-provisioned owner-only recovery slots. No GUI activation.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass, field, replace
from enum import Enum
from hashlib import sha256
import json
import re
import struct
import sys
import threading
from time import monotonic_ns
from uuid import uuid4

from . import ae_effect_reader as e1, ae_effect_state as aes
from . import native_ae_read as r, win_targets as nt
from .native_user_history import _policy as _source_acl


_PREF_LEAF = r._PREF[-1]
_BACKUP = "w3-backup.bin"
_JOURNAL = "w3-journal.bin"
_MAX_JOURNAL = 16 * 1024
_MAX_PROCESSES = 16384
_MAX_PREFS = aes.Limits().prefs_bytes
_TTL = 120_000_000_000
_WATCH_NAMES = {"afterfx.exe", "afterfx.com", "afterfxbeta.exe", "aerender.exe", "aerendercore.exe"}
_SCAN_ERR = (OSError,ValueError,TypeError,AttributeError,nt.NativeUnavailable,nt.TargetConflict)


class Refused(RuntimeError):
    """Fixed diagnostic only; not a path or process detail."""


def _need(ok, reason):
    if not ok:
        raise Refused(reason)


class ProcessState(str,Enum):
    NOT_SEEN = "matching_process_not_seen_in_snapshot"
    SEEN = "known_ae_process_seen"
    UNKNOWN = "process_snapshot_unknown"


@dataclass(frozen=True)
class ProcessTable:
    rows: tuple[tuple[int,str],...] = field(repr=False)
    complete: bool


@dataclass(frozen=True)
class ProcessObservation:
    state: ProcessState


class _ProcessEntry(C.Structure):
    _fields_ = [
        ("size",W.DWORD),("usage",W.DWORD),("pid",W.DWORD),("heap",C.c_size_t),
        ("module",W.DWORD),("threads",W.DWORD),("parent",W.DWORD),("base",W.LONG),
        ("flags",W.DWORD),("name",W.WCHAR*260),
    ]


def _toolhelp_snapshot():
    """Bounded process names/IDs only. No process access, executable/path read or launch."""
    _need(sys.platform=="win32" and C.sizeof(C.c_void_p)==8,"unsupported_process_abi")
    kernel=C.WinDLL("kernel32",use_last_error=True,winmode=0x800)
    def fn(name,result,*args):
        f=getattr(kernel,name);f.restype=result;f.argtypes=list(args);return f
    create=fn("CreateToolhelp32Snapshot",W.HANDLE,W.DWORD,W.DWORD)
    first=fn("Process32FirstW",W.BOOL,W.HANDLE,C.POINTER(_ProcessEntry))
    nxt=fn("Process32NextW",W.BOOL,W.HANDLE,C.POINTER(_ProcessEntry))
    close=fn("CloseHandle",W.BOOL,W.HANDLE)
    handle=create(0x2,0)  # TH32CS_SNAPPROCESS, no cross-process handles/module reads.
    _need(handle not in (0,None,W.HANDLE(-1).value),"process_snapshot_unavailable")
    rows=[]; seen=set()
    try:
        row=_ProcessEntry();row.size=C.sizeof(row)
        if not first(handle,C.byref(row)):
            return ProcessTable((),False)
        while True:
            if len(rows)>=_MAX_PROCESSES or row.pid in seen:
                return ProcessTable(tuple(rows),False)
            seen.add(row.pid); rows.append((row.pid,row.name))
            row.size=C.sizeof(row)
            if not nxt(handle,C.byref(row)):
                return ProcessTable(tuple(rows),C.get_last_error()==18)  # ERROR_NO_MORE_FILES.
    finally:
        close(handle)


def observe_ae_processes(snapshot=None):
    """Conservative absence hint across sessions; not a reservation against AE startup.

    Any known AE executable name, including another session or an unconfirmed
    owner, blocks. The selected Adobe identity/build/current SID belong to the
    separate bound scope. This does not claim to detect renamed executables or
    an AE process that starts and exits entirely between observations.
    """
    try:
        table=(snapshot or _toolhelp_snapshot)()
        _need(type(table) is ProcessTable and type(table.rows) is tuple
              and 0<len(table.rows)<=_MAX_PROCESSES,"invalid_process_snapshot")
        valid=True; seen=set()
        for row in table.rows:
            if (type(row) is not tuple or len(row)!=2 or type(row[0]) is not int or
                    not 0<=row[0]<=0xffffffff or type(row[1]) is not str or
                    not 0<len(row[1])<260 or any(ord(c)<32 or c in "/\\:" for c in row[1])):
                valid=False;continue
            if row[1].casefold() in _WATCH_NAMES:
                return ProcessObservation(ProcessState.SEEN)
            if row[0] in seen: valid=False
            seen.add(row[0])
        return ProcessObservation(ProcessState.NOT_SEEN if valid and table.complete is True else ProcessState.UNKNOWN)
    except (Refused,*_SCAN_ERR):
        return ProcessObservation(ProcessState.UNKNOWN)


@dataclass(frozen=True)
class EffectKey:
    match_name: str
    packed_version: int


@dataclass(frozen=True,eq=False)
class Preview(nt._Local):
    id:str
    key:EffectKey
    offset:int
    old_token:bytes
    new_token:bytes
    before_sha256:str
    after_sha256:str


@dataclass(frozen=True,eq=False)
class Grant(nt._Local):
    id:str
    preview_id:str


class ToggleStatus(str,Enum):
    SAVED_PENDING_RESTART="saved_pending_restart"
    REFUSED="refused"
    NEEDS_REVIEW="needs_review"


@dataclass(frozen=True)
class Outcome:
    status:ToggleStatus
    reason:str
    runtime:aes.RuntimeState=aes.RuntimeState.NOT_OBSERVED


@dataclass(frozen=True)
class RecoveryObservation:
    phase:str
    prefs_identity:str|None=None
    backup_identity:str|None=None
    backup_sha256:str|None=None
    after_sha256:str|None=None
    target_generation:str|None=None


@dataclass(frozen=True)
class _Capture:
    member:r._Record
    state:nt.NativeState
    data:bytes=field(repr=False)


@dataclass(frozen=True)
class _Full:
    scope:aes.HostScope
    map:aes.EffectMap
    exact_build:str
    host_generation:str
    inventory_revision:str
    membership_generation:str
    actor:tuple


@dataclass(frozen=True)
class _Intent:
    preview:Preview
    before:_Capture=field(repr=False)
    full:_Full
    source:aes.SavedEvidence
    effect:aes.EffectDescriptor
    after:bytes=field(repr=False)
    enabled:bool


@dataclass
class _OneUse:
    grant:Grant
    intent:_Intent
    expires:int
    spent:bool=False


def _stable_metadata(state):
    return state.security,state.created,state.attrs,state.descriptor


class _PinnedE1:
    """Full E1 adapter: returns exact fixed-scope prefs from the held write lease.

    Avoids opening a second read-port leaf with conflicting share mode. Every
    non-prefs operation is normal checked W0b/E1 traversal; no E2 projection.
    The separately pinned product version is never inferred from folder '26.3'.
    """
    def __init__(self,owner,handle):
        self.owner=owner;self.handle=handle;self.port=owner._port
        self.ctx=replace(self.port.ctx,build="26.3")
    def current_context(self,host):
        return self.ctx if self.port.current_context(host)==self.port.ctx and self.owner._authority() else None
    def current_inventory_revision(self):
        return self.port.current_inventory_revision()
    def observe_aex_membership(self,context,limit):
        if context is not self.ctx: return None
        found=self.port.observe_aex_membership(self.port.ctx,limit)
        return replace(found,context=self.ctx) if found is not None else None
    def stat_file(self,context,path):
        if context is not self.ctx:return None
        if str(path)==str(self.owner._prefs):
            return self.owner._capture(self.handle).member.witness
        return self.port.stat_file(self.port.ctx,path)
    def read_file(self,context,expected,limit):
        if context is not self.ctx:return None
        if str(expected.path)==str(self.owner._prefs):
            captured=self.owner._capture(self.handle)
            if captured.member.witness!=expected or len(captured.data)>limit:return None
            return e1.ReadBlob(expected,captured.data)
        return self.port.read_file(self.port.ctx,expected,limit)


def _json(obj):
    return json.dumps(obj,separators=(",",":"),sort_keys=True,ensure_ascii=True).encode("ascii")


class _ToggleSession(nt._Local):
    """Native transaction code used with an independently issued scope and vault.

    Only open_fixture_toggle currently constructs this session. It gifts neither
    an arbitrary preference path nor a protected recovery slot to an untrusted
    caller. The future issuer must bind/admit both sides before enabling this.
    """
    production_enabled=False

    def __init__(self,port,parent,parents,storage,storage_ids,authorized,process,verify_authority):
        self._port=port;self._parent=parent;self._parents=parents
        self._storage=storage;self._storage_ids=storage_ids
        self._authorized=authorized;self._probe=process;self._authority=verify_authority
        self._w=port._w;self._prefs=port.prefs_path
        self._root=port._roots["prefs"][0];self._actor=port.actor
        self._exact_build=port.ctx.build
        self._thread=threading.get_ident();self._closed=False;self._busy=False
        self._intents={};self._grants={};self._confirmed=set()
        with self._target(edit=False) as handle:
            self._initial=self._row(handle)

    def _active(self):
        _need(not self._closed and threading.get_ident()==self._thread and
              self._port.actor==self._actor and self._port.ctx.build==self._exact_build
              and self._authority(),"write_scope_changed")
        self._port._active()
        _need(self._parents[-1]==r._ids(self._w,self._parent)[0],"prefs_parent_changed")
    def _row(self,handle):
        return r._record(self._w,handle,self._root,"prefs",r._PREF,self._parents)

    @contextmanager
    def _target(self,edit):
        self._active();w=self._w
        handle=w.relative(self._parent,_PREF_LEAF,access=nt._READ | (2 if edit else 0),share=1)
        try:
            row=self._row(handle)
            _source_acl(w.descriptor(handle)[0],self._actor[0],False)
            if hasattr(self,"_initial"):
                _need(row.physical==self._initial.physical and row.parent_ids==self._initial.parent_ids,
                      "prefs_physical_identity_changed")
            yield handle
        finally:
            w.close(handle)

    def _capture(self,handle):
        self._active();before=self._row(handle);w=self._w
        _need(0<before.witness.size<=_MAX_PREFS,"prefs_size_unverified")
        state,_=w.file_state(handle)
        _need(0<state.proof.size<=_MAX_PREFS,"prefs_size_unverified")
        _source_acl(state.descriptor,self._actor[0],False)
        data=w.read_verified_bytes(handle,state,_MAX_PREFS)
        _need(self._row(handle)==before,"prefs_drifted_during_read")
        self._active()
        return _Capture(before,state,data)

    def _observe_full(self,handle):
        self._active()
        initial=self._capture(handle)
        proxy=_PinnedE1(self,handle)
        result=e1.refresh_effects(self._port.inventory,self._port.host,self._authorized,port=proxy)
        _need(result.status is e1.RefreshStatus.OBSERVED and result.binaries and
              len(result.binaries)==len(self._authorized),"full_exact_e1_map_unavailable")
        first=result.binaries[0]
        scope=aes.HostScope("26.3",f"{proxy.ctx.current_sid}:{proxy.ctx.profile_identity}",
                            initial.member.witness.physical_id)
        _need(all(b.context==proxy.ctx and b.inventory_revision==self._port.inventory.revision
                  and b.membership_generation==first.membership_generation and b.map_revision==first.map_revision
                  and b.prefs.identity==scope.prefs_identity and b.prefs.sha256==initial.state.proof.sha256
                  and b.prefs_generation==initial.member.witness.generation for b in result.binaries),
              "e1_observation_sources_disagree")
        current=self._capture(handle)
        _need(current==initial,"prefs_drifted_during_full_e1")
        exact=aes.EffectMap(scope,first.map_revision,True,
                            tuple(f.descriptor for b in result.binaries for f in b.effects))
        return current,_Full(scope,exact,self._exact_build,proxy.ctx.host_generation,
                             self._port.inventory.revision,first.membership_generation,self._actor)

    def _snapshot(self,capture,proof):
        return aes.PrefsSnapshot(proof.scope,capture.member.witness.generation,capture.data)
    def _not_running(self):
        try: answer=self._probe()
        except Exception: raise Refused("ae_process_not_clear") from None
        _need(type(answer) is ProcessObservation and answer.state is ProcessState.NOT_SEEN,"ae_process_not_clear")

    def preview(self,key,*,enabled):
        _need(type(key) is EffectKey and type(key.match_name) is str and type(key.packed_version) is int
              and type(enabled) is bool,"invalid_effect_selection")
        _need(not self._busy,"transaction_in_progress")
        with self._target(edit=False) as h:
            self._not_running()
            before,full=self._observe_full(h)
            matched=[ef for ef in full.map.effects if ef.match_name==key.match_name and ef.effect_version==key.packed_version]
            _need(len(matched)==1,"unresolved_exact_effect_key")
            effect=matched[0]
            snap=self._snapshot(before,full)
            found=aes.read_saved(snap,full.map,effect)
            _need(found.evidence is not None,found.reason)
            plan=aes.plan_toggle(snap,full.map,effect,found.evidence,enabled=enabled)
            _need(plan.kind is aes.PlanKind.PROPOSED and type(plan.proposed_bytes) is bytes,plan.reason)
            start,end=found.evidence.span
            desired=b"01" if enabled else b"00"
            _need(0<=start and end==start+2 and end<=len(before.data) and
                  plan.proposed_bytes==before.data[:start+1]+desired[1:]+before.data[end:], "not_exact_one_byte")
            self._not_running()
        p=Preview(uuid4().hex,key,start+1,found.evidence.value,desired,
                  before.state.proof.sha256,sha256(plan.proposed_bytes).hexdigest())
        self._intents[p.id]=_Intent(p,before,full,found.evidence,effect,plan.proposed_bytes,enabled)
        return p

    def confirm(self,preview,*,confirmed_preview_id):
        self._active()
        _need(type(preview) is Preview and type(preview.id) is str and preview.id in self._intents
              and self._intents[preview.id].preview is preview,"unissued_preview")
        _need(type(confirmed_preview_id) is str and confirmed_preview_id==preview.id,"explicit_confirmation_required")
        _need(preview.id not in self._confirmed and not self._busy,"preview_already_used")
        grant=Grant(uuid4().hex,preview.id)
        self._grants[grant.id]=_OneUse(grant,self._intents[preview.id],monotonic_ns()+_TTL)
        self._confirmed.add(preview.id)
        return grant

    @contextmanager
    def _slot(self,name,edit=False):
        self._active();w=self._w
        _need(name in (_BACKUP,_JOURNAL),"unknown_recovery_slot")
        _need(w.security_matches(w.descriptor(self._storage)[0],self._actor[0],directory=True),
              "unprotected_recovery_root")
        h=w.relative(self._storage,name,access=nt._READ | (2 if edit else 0),share=1 if edit else 7)
        try:
            _need(r._ids(w,h)[0]==self._storage_ids[name]
                  and w.security_matches(w.descriptor(h)[0],self._actor[0]),"unprotected_recovery_file")
            r._stream_ok(w,h)
            yield h
        finally:
            w.close(h)

    def _record_frame(self,journal,payload,offset):
        w=self._w; encoded=_json(payload)
        frame=struct.pack("<I",len(encoded))+encoded+sha256(encoded).digest()
        _need(offset+len(frame)<=_MAX_JOURNAL and w.get(journal,1,nt._Standard()).size==offset,
              "recovery_slot_not_appendable")
        w.ok(w.seek(journal,offset,None,0),"journal seek")
        wrote=W.DWORD()
        w.ok(w.write(journal,frame,len(frame),C.byref(wrote),None),"journal append")
        _need(wrote.value==len(frame),"incomplete_journal_record")
        w.ok(w.flush(journal),"durable journal record")
        _need(r._slice(w,journal,offset,len(frame))==frame,"journal_readback_mismatch")
        return offset+len(frame)

    def _frames(self,journal):
        w=self._w; n=w.get(journal,1,nt._Standard()).size
        _need(0<=n<=_MAX_JOURNAL,"recovery_journal_unverified")
        raw=r._slice(w,journal,0,n) if n else b""
        at=0;out=[]
        while at<n:
            _need(len(out)<2 and at+4<=n,"recovery_journal_unverified")
            size=int.from_bytes(raw[at:at+4],"little");end=at+4+size
            _need(0<size<=4096 and end+32<=n,"recovery_journal_unverified")
            data=raw[at+4:end]
            _need(sha256(data).digest()==raw[end:end+32],"recovery_journal_unverified")
            record=json.loads(data)
            _need(type(record) is dict,"recovery_journal_unverified")
            out.append(record);at=end+32
        if out:
            _need(out[0].get("phase")=="prepared","recovery_journal_unverified")
        if len(out)==2:
            _need(out[1].get("phase") in ("verified_saved","uncertain","refused") and
                  out[0].get("job")==out[1].get("job"),"recovery_journal_unverified")
        return out

    def _inspect_backup(self,backup,first):
        w=self._w
        n=first.get("size")
        _need(type(n) is int and 0<n<=_MAX_PREFS,"recovery_backup_unverified")
        def claim():
            basic=w.get(backup,0,nt._Basic());std=w.get(backup,1,nt._Standard())
            _need(std.size==n and not std.pending and not std.directory and std.links==1,
                  "recovery_backup_unverified")
            return (r._ids(w,backup)[0].key,w.descriptor(backup)[1],basic.created,basic.written,basic.changed,basic.attrs)
        before=claim()
        _need(before[:2]==(first.get("backup"),first.get("backup_acl")),"recovery_backup_unverified")
        digest=sha256()
        for at in range(0,n,r._PART):
            digest.update(r._slice(w,backup,at,min(r._PART,n-at)))
        _need(claim()==before and digest.hexdigest()==first.get("before"),"recovery_backup_unverified")

    def inspect_recovery(self):
        """Read-only diagnostic of this pre-provisioned slot, never auto-recovery."""
        try:
            with self._slot(_JOURNAL) as journal:
                records=self._frames(journal)
            if not records:return RecoveryObservation("empty")
            first=records[0];last=records[-1]
            with self._slot(_BACKUP) as backup:
                self._inspect_backup(backup,first)
            return RecoveryObservation(last["phase"],first.get("target"),first.get("backup"),
                                       first.get("before"),last.get("after"),first.get("generation"))
        except (Refused,*_SCAN_ERR):
            return RecoveryObservation("unknown")

    def _apply(self,record,handle,backup,journal):
        intent=record.intent; p=intent.preview;w=self._w
        pos=0;attempted=False
        try:
            _need(monotonic_ns()<record.expires,"expired_grant")
            _need(not self._frames(journal) and w.get(backup,1,nt._Standard()).size==0,"recovery_slot_not_empty")
            self._not_running()
            before,full=self._observe_full(handle)
            _need(before==intent.before and full==intent.full,"full_precondition_changed")
            plan=aes.plan_toggle(self._snapshot(before,full),full.map,intent.effect,intent.source,enabled=intent.enabled)
            _need(plan.kind is aes.PlanKind.PROPOSED and plan.proposed_bytes==intent.after,"exact_plan_changed")
            _need(r._ids(w,backup)[0]!=before.member.physical and r._ids(w,journal)[0]!=before.member.physical,
                  "aliased_recovery_objects")
            _need(w._stream(handle,len(before.data),backup)==p.before_sha256,"backup_bytes_mismatch")
            copied,_=w.file_state(backup)
            with self._slot(_BACKUP) as independent:
                actual,_=w.file_state(independent)
                _need(actual==copied and actual.proof.sha256==p.before_sha256 and
                      actual.proof.size==len(before.data),"backup_readback_failed")
            pos=self._record_frame(journal,{
                "phase":"prepared","job":record.grant.id,"target":before.member.physical.key,"before":p.before_sha256,
                "generation":before.member.witness.generation,"backup":r._ids(w,backup)[0].key,"backup_acl":copied.security,
                "old":p.old_token.hex(),"new":p.new_token.hex(),"offset":p.offset,"size":len(before.data),
                "desired":p.after_sha256,"source_acl":before.state.security,
                "scope":r._digest(full.actor,full.exact_build,full.host_generation,full.scope.profile_id),
                "membership":full.membership_generation,
            },0)
            fresh,fresh_full=self._observe_full(handle)
            _need(fresh==before and fresh_full==full,"full_precondition_changed")
            w.ok(w.seek(handle,p.offset,None,0),"exact preference byte position")
            self._active()
            self._not_running()
            _need(monotonic_ns()<record.expires,"expired_grant")
            attempted=True; wrote=W.DWORD()
            w.ok(w.write(handle,p.new_token[1:],1,C.byref(wrote),None),"one-byte preference write")
            _need(wrote.value==1,"short_preference_write")
            w.ok(w.flush(handle),"preference flush")
            self._not_running()
            after,after_full=self._observe_full(handle)
            _need(after_full==full and after.data==intent.after and after.member.physical==before.member.physical
                  and _stable_metadata(after.state)==_stable_metadata(before.state),"saved_readback_unverified")
            with _independent(self,after) as recheck:
                _need(recheck==after,"separate_prefs_readback_unverified")
            final_backup,_=w.file_state(backup)
            _need(final_backup==copied,"backup_changed")
            self._not_running()
            self._active()
            self._record_frame(journal,{"phase":"verified_saved","job":record.grant.id,
                                        "after":after.state.proof.sha256},pos)
            return Outcome(ToggleStatus.SAVED_PENDING_RESTART,"saved_bytes_verified_runtime_unknown")
        except (Refused,*_SCAN_ERR) as error:
            if pos:
                try:
                    self._record_frame(journal,{"phase":"uncertain" if attempted else "refused",
                                                "job":record.grant.id},pos)
                except (Refused,*_SCAN_ERR):
                    return Outcome(ToggleStatus.NEEDS_REVIEW,"journal_or_write_outcome_unknown")
            if attempted:return Outcome(ToggleStatus.NEEDS_REVIEW,"write_attempted_verify_manually")
            return Outcome(ToggleStatus.REFUSED,str(error) if type(error) is Refused else "native_scope_refused")

    def apply(self,grant):
        if not(type(grant) is Grant and type(grant.id) is str and grant.id in self._grants
               and self._grants[grant.id].grant is grant):
            return Outcome(ToggleStatus.REFUSED,"unissued_grant")
        try:
            self._active()
        except (Refused,*_SCAN_ERR):
            return Outcome(ToggleStatus.REFUSED,"write_scope_changed")
        record=self._grants[grant.id]
        if record.spent:return Outcome(ToggleStatus.REFUSED,"grant_already_used")
        if self._busy:return Outcome(ToggleStatus.REFUSED,"transaction_in_progress")
        self._busy=True;record.spent=True
        try:
            with self._target(edit=True) as target,self._slot(_BACKUP,edit=True) as backup,self._slot(_JOURNAL,edit=True) as log:
                return self._apply(record,target,backup,log)
        except (Refused,*_SCAN_ERR) as error:
            return Outcome(ToggleStatus.REFUSED,str(error) if type(error) is Refused else "native_scope_refused")
        finally:
            self._busy=False


@contextmanager
def _independent(owner,after):
    # This independent read permits sharing with the existing write handle.
    # It never grants WRITE_DATA itself and verifies the canonical namespace ID.
    w=owner._w
    h=w.relative(owner._parent,_PREF_LEAF,access=nt._READ,share=7)
    try:
        result=owner._capture(h)
        _need(result==after,"separate_prefs_readback_unverified")
        yield result
    finally:
        w.close(h)


@contextmanager
def open_fixture_toggle(volume,*,process):
    """Native handles on one W0b synthetic tree only. No external path acceptance."""
    _need(type(volume) is nt.FixtureVolume and callable(process),"disposable_fixture_required")
    volume._check()
    w=volume._w
    with r.open_fixture_port(volume) as port, ExitStack() as stack:
        ctx=port.ctx
        _need(ctx.build=="26.3" and port.inventory.complete,"full_exact_e1_map_unavailable")
        _need(port.prefs_path.is_relative_to(volume._path),"outside_disposable_fixture")
        base,parent=port._roots["prefs"]
        chain=[r._ids(w,parent)[0]]
        for name in r._PREF[:-1]:
            parent=stack.enter_context(r._child(w,parent,name,directory=True))
            chain.append(r._ids(w,parent)[0])
        grants=[]
        for entry in port.inventory.entries:
            observed=port.stat_file(ctx,entry.location)
            _need(observed is not None,"fixture_member_unavailable")
            proof=port.canonical_proof(ctx,observed,maximum=r._MAX)
            _need(proof is not None,"fixture_digest_unavailable")
            grants.append(e1.AuthorizedAex(observed.physical_id,proof.sha256))
        storage=volume._dirs["copies"];ids={}
        for name in (_BACKUP,_JOURNAL):
            with volume._open("copies",name,create=True,edit=True) as fresh:
                volume._known["copies",name]=w.identity(fresh)
                ids[name]=r._ids(w,fresh)[0]
        session=_ToggleSession(port,parent,tuple(chain),storage,ids,tuple(grants),process,
                               lambda: port.current_context(port.host)==ctx)
        try:yield session
        finally:session._closed=True

