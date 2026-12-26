"""W4 native current-user transaction for three observed existing saved prefs keys.

No UI or automatic activation. Preview obtains read-only evidence. An original,
unexpired in-process confirmation explicitly acknowledging ALL sharers is needed.
The writer re-admits its own OS scope; a display result is never a capability.
Recovery is observation only. Requires native Windows x64, NTFS and a normal
interactive shell; unsupported installations fail closed. No process launch,
registry changes, elevation, plugin changes, auto-replay or rollback.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
from dataclasses import dataclass, field
import ctypes as C
from ctypes import wintypes as W
from hashlib import sha256
import json
import re
from threading import get_ident
from time import monotonic_ns
from uuid import uuid4

from . import ae_effect_display as d, ae_effect_state as aes, ae_effect_native_write as w3
from . import native_ae_scope as w0, native_ae_read as r
from . import native_user_history as h, native_user_import as u, user_history_store as H
from . import native_cep_quarantine as stores, cep_directory_fixture as handles
from . import saved_effect_key_preview as e3, win_targets as nt

_SCOPE="all_effects_sharing_existing_saved_key_restart_required"
_TTL=120_000_000_000
_STORE="ae-saved-keys-v1"
_FILES={"prepared.json","backup.bin","verified.ok","settled.ok","pending.check","finished.ok","needs-review"}
_need=w3._need
_Fail=(OSError,ValueError,TypeError,w3.Refused,h.H.Unavailable,w0._Refusal,
       nt.TargetConflict,nt.NativeUnavailable,aes._Unsupported)
_put=stores._put


@dataclass(frozen=True,eq=False)
class Confirmation(nt._Local):
    id:str
    key:str
    build:str
    before:bool
    after:bool
    message:str
    scope:str=_SCOPE


@dataclass(frozen=True)
class Result:
    status:str
    operation:str|None=None


@dataclass(frozen=True)
class Observation:
    operation:str
    phase:str  # a recorded result, never a current runtime claim
    backup_verified:bool=False
    can_execute:bool=False


@dataclass(frozen=True)
class _Evidence:
    scope:d.DisplayScope
    a:d.SourceStamp
    p:d.SourceStamp
    report:e3.KeyReview
    case:e3._Case


def _actor_match(s,scope):
    session,sep,luid=s.logon.partition(":")
    _need(sep and scope.sid==s.sid and scope.logon_id=="session-"+session+"-logon-"+luid,
          "not_same_interactive_shell")


def _clear():
    _need(w3.observe_ae_processes().state is w3.ProcessState.NOT_SEEN,"ae_open_or_unknown")


def _facts(snapshot,req,enabled):
    case=e3._choose(snapshot,req,enabled)
    _need(case is not None,"unsupported_saved_key")
    w=nt._Windows()
    with h._authority(w) as actor, w0.open_registered_display(snapshot,req) as admission:
        _need(admission.port is not None and admission.reason=="ready" and
              not admission.skipped and admission.prefs_status=="pinned","unavailable_registered_case")
        with admission.port.begin(req) as session:
            _need(session is not None,"expired_scope")
            scope=session.scope;_actor_match(actor,scope)
            _clear()
            report=e3._inspect(session,req,case,enabled)
            _need(report.status=="projected_one_byte" and report.changed_bytes==1 and
                  report.blockers==(e3._NO_LIVE,) and report.shared_impact,"not_a_single_saved_key_change")
            with session.open_candidate(req.subject_ids[0]) as a:
                _need(a is not None,"missing_candidate")
                binary=d._checked_stamp(a,scope,req.subject_ids[0],"aex",d._LIMITS.pe_bytes,"invalid_candidate")
            with session.open_prefs() as p:
                _need(p is not None,"no_saved_prefs")
                prefs=d._checked_stamp(p,scope,None,"prefs-effects",d._LIMITS.prefs_bytes,"invalid_prefs")
            _need(session.is_current(scope,prefs) is True,"stale_registration")
            _clear()
            return _Evidence(scope,binary,prefs,report,case)


@contextmanager
def _vault(w,s,local,*,create=False,mutate=False):
    with ExitStack() as st:
        parent=local
        for label in (H.APP_DIR,_STORE):
            parent=stores._directory(w,parent,label,st,create,not create)
            if parent is None:
                yield None;return
            u._private(w,parent,s.sid,directory=True)
        if mutate:
            lock=u._get_or_provision(w,parent,stores._LOCK,"file",nt._READ,0)
            st.callback(w.close,lock);u._private(w,lock,s.sid)
            _need(w._facts(lock)[0]==0,"invalid_vault_lock")
        yield parent


def _record_bytes(w,s,op,name,limit):
    return stores._read(w,s,op,name,limit)


def _observe(w,s,root,opid,*,audit_unsettled=False):
    try:
        with stores._operation(w,s,root,opid) as op:
            names=handles._children(w,op)
            _need(not any(names.values()) and set(names)<=_FILES,"invalid_recovery_members")
            _need({"prepared.json","backup.bin"}<=set(names),"incomplete_preparation")
            raw=_record_bytes(w,s,op,"prepared.json",4096)
            m=json.loads(raw)
            fields={"schema","operation","sid","store","slot","key","build","target","scope","generation","size",
                    "before","after","backup_object","backup_acl"}
            _need(type(m) is dict and set(m)==fields and w3._json(m)==raw and type(m["schema"]) is int and
                  m["schema"]==1 and m["operation"]==opid and m["sid"]==s.sid and
                  m["store"]==w.identity(root) and m["slot"]==w.identity(op) and
                  type(m["build"]) is str and e3._FIXED_BUILD.fullmatch(m["build"]) and
                  d._physical(m["target"]) and
                  all(type(m[k]) is str and re.fullmatch(r"[a-f0-9]{64}",m[k]) for k in
                      ("scope","generation","before","after","backup_acl")) and m["after"]!=m["before"] and
                  type(m["key"]) is str and m["key"] in
                  {f"{x.match_name} {x.effect_version}" for x in e3._OBSERVED.values()} and
                  type(m["size"]) is int and 0<m["size"]<=d._LIMITS.prefs_bytes,
                  "unverified_preparation")
            with handles._handle(w,op,"backup.bin",share=1) as backup:
                u._private(w,backup,s.sid)
                _need(w.identity(backup)==m["backup_object"] and w.descriptor(backup)[1]==m["backup_acl"] and
                      w.get(backup,1,nt._Standard()).size==m["size"],"backup_identity_or_size_changed")
                state=w.file_state(backup)[0]
                _need(state.proof.sha256==m["before"],"damaged_backup")
            if "needs-review" in names or "verified.ok" not in names:
                return Observation(opid,"needs_review",True)
            mark=_record_bytes(w,s,op,"verified.ok",32)
            _need(mark==sha256(raw).digest(),"damaged_completion")
            pending,done="pending.check" in names,"finished.ok" in names
            _need(pending!=done,"missing_or_ambiguous_completion_latch")
            latch=_record_bytes(w,s,op,"pending.check" if pending else "finished.ok",32)
            _need(latch==sha256(b"w4-final-sample-latch\0"+raw).digest(),"damaged_completion_latch")
            if "settled.ok" not in names:
                return Observation(opid,"bytes_read_back" if audit_unsettled and pending else "needs_review",True)
            seal=_record_bytes(w,s,op,"settled.ok",32)
            _need(seal==sha256(b"w4-postverify-observation\0"+raw).digest(),"damaged_host_check_marker")
            if pending:
                return Observation(opid,"awaiting_final_sample" if audit_unsettled else "needs_review",True)
            return Observation(opid,"verified_saved_recorded",True)
    except _Fail:
        return Observation(opid,"needs_review")


def _machine(host,local,common):
    rows=[x for x in w0._machine_records() if str(x.host)==str(host)]
    _need(bool(rows) and all((x.local is None or str(x.local)==str(local)) and
                               (x.shared is None or str(x.shared)==str(common)) for x in rows),
          "registration_changed")
    return tuple(sorted({(str(x.host),str(x.local),str(x.shared)) for x in rows}))


@contextmanager
def _native(w,s,ev):
    """Independent derivation, never unwraps the W0c read capability/private port."""
    sc=ev.scope;k=w0._known_context(w);actor=r._token(w);_actor_match(s,sc)
    _need(actor==(sc.sid,sc.logon_id) and h._direct_home(k.profile,s.path) and
          str(k.roaming)==str(k.profile/"AppData"/"Roaming"),"unverified_current_profile")
    host=k.program/"Adobe"/"Adobe After Effects 2026"
    _need(w0.registered_host_id(host)==sc.host_id,"not_standard_2026")
    local=host/"Support Files"/"Plug-ins";common=k.program/"Adobe"/"Common"/"Plug-ins"/"7.0"/"MediaCore"
    registration=_machine(host,local,common)
    parts=next(parts for parts,case in e3._OBSERVED.items() if case==ev.case)
    with ExitStack() as st:
        pins=w0._Pins(w,st)
        prof=pins.dir(k.profile);roam=pins.dir(k.roaming);appdata=pins.dir(s.path)
        exedir=pins.dir(host/"Support Files")
        exe=st.enter_context(r._child(w,exedir,"AfterFX.exe",data=True))
        def parent(base,trail):
            p=pins.dir(base);chain=[r._ids(w,p)[0]]
            for name in trail:
                p=st.enter_context(r._child(w,p,name,directory=True));chain.append(r._ids(w,p)[0])
            return p,tuple(chain)
        bparent,bchain=parent(common,parts[:-1])
        binary=st.enter_context(r._child(w,bparent,parts[-1],data=True))
        prefparent,pchain=parent(k.roaming,r._PREF[:-1])
        target=st.enter_context(handles._handle(w,prefparent,r._PREF[-1],access=nt._READ|0x2,share=1))
        def current():
            _clear();pins._check()
            with h._authority(w) as now: _need(now==s and r._token(w)==actor,"session_changed")
            _need(w0._known_context(w)==k and _machine(host,local,common)==registration,"scope_changed")
            host_id=r._ids(w,exe)[0];pr=r._ids(w,prof)[0];ro=r._ids(w,roam)[0]
            basic=w.get(exe,0,nt._Basic());std=w.get(exe,1,nt._Standard())
            r._stream_ok(w,exe)
            build=w0._version(w,exe)
            generation=r._digest(r._digest(host_id,basic.created,basic.written,basic.changed,std.size,build),
                                 r._digest(pr,ro,actor))
            _need(host_id.key==sc.host_physical_id and build==sc.build and pr.key==sc.profile_physical_id and
                  ro.key==sc.roaming_physical_id and generation==sc.generation,"host_or_profile_changed")
            record=r._record(w,binary,common,"mediacore",parts,bchain)
            _need(record.physical.key==ev.a.physical_id and record.witness.generation==ev.a.generation and
                  record.witness.size==ev.a.size,"candidate_changed")
        def capture(hnd,original):
            row=r._record(w,hnd,k.roaming,"prefs",r._PREF,pchain)
            _need(row.physical.key==ev.p.physical_id and 0<row.witness.size==ev.p.size<=d._LIMITS.prefs_bytes,
                  "prefs_identity_or_size_changed")
            if original: _need(row.witness.generation==ev.p.generation,"prefs_generation_changed")
            h._policy(w.descriptor(hnd)[0],s.sid,False)
            state=w.file_state(hnd)[0]
            data=w.read_verified_bytes(hnd,state,d._LIMITS.prefs_bytes)
            _need(r._record(w,hnd,k.roaming,"prefs",r._PREF,pchain)==row,"unstable_prefs")
            return state,data
        current()
        # The independent held AEX is re-parsed after the read-only issuer closed.
        class PinnedRange:
            stamp=ev.a
            def unchanged(self):
                rec=r._record(w,binary,common,"mediacore",parts,bchain)
                return rec.physical.key==ev.a.physical_id and rec.witness.generation==ev.a.generation
            def read_at(self,offset,n):
                _need(self.unchanged(),"candidate_changed")
                return r._slice(w,binary,offset,n)
        lease=PinnedRange()
        source=d._RangeReader(lease,ev.a,d._MAX_CANDIDATE_BYTES,[d._MAX_CANDIDATE_BYTES],lambda:None)
        case=ev.case
        _need(d._static_keys(source)==[(case.resource,case.language,case.match_name,case.effect_version,False)]
              and lease.unchanged(),"saved_key_resource_changed")
        yield appdata,prefparent,target,current,capture


class CurrentUserSavedKeys(nt._Local):
    def __init__(self):
        self._pending=None;self._thread=get_ident()

    def preview(self,snapshot,request,*,enabled):
        _need(get_ident()==self._thread,"wrong_thread")
        self._pending=None
        ev=_facts(snapshot,request,enabled)
        view=ev.report
        msg=(f"AE {view.build}: "+("включить " if enabled else "выключить ")+f"«{view.key}». "
             "Все эффекты с этим ключом могут измениться. Потребуется перезапустить After Effects.")
        ticket=Confirmation(uuid4().hex,view.key,view.build,view.observed_enabled,enabled,msg)
        self._pending=(ticket,snapshot,request,ev,monotonic_ns()+_TTL)
        return ticket

    def apply(self,ticket,*,confirmed_id,confirmed_scope):
        pending=self._pending
        if get_ident()!=self._thread or not pending or pending[0] is not ticket:
            return Result("refused")
        self._pending=None
        _,snapshot,req,expected,expires=pending
        opid=None
        def alive():
            _need(monotonic_ns()<expires,"expired_saved_key_confirmation")
        try:
            _need(type(confirmed_id) is str and confirmed_id==ticket.id and
                  type(confirmed_scope) is str and confirmed_scope==_SCOPE,"specific_consent_required")
            alive();_clear()
            fresh=_facts(snapshot,req,ticket.after)
            _need(fresh==expected,"preview_evidence_changed")
            w=nt._Windows()
            with h._authority(w) as s, _native(w,s,fresh) as (local,parent,target,current,capture):
                before,data=capture(target,True)
                _need(before.proof.sha256==fresh.report.before_digest,"prefs_digest_changed")
                start,end=aes._target_pref(data,fresh.case,d._LIMITS)
                old=b"01" if ticket.before else b"00";new=b"01" if ticket.after else b"00"
                _need(end==start+2 and data[start:end]==old and new!=old,"existing_token_changed")
                result=data[:start+1]+new[1:]+data[end:]
                _need(sha256(result).hexdigest()==fresh.report.after_digest,"different_one_byte_result")
                current();alive()
                with _vault(w,s,local,create=True,mutate=True) as vault:
                    ops=stores._operations(w,vault)
                    _need(len(ops)<stores._MAX_OPS,"vault_capacity")
                    _need(all(_observe(w,s,vault,which).phase=="verified_saved_recorded" for which in ops),
                          "unresolved_prior_operation")
                    fresh_id="op-"+uuid4().hex
                    with stores._operation(w,s,vault,fresh_id,create=True) as op:
                        opid=fresh_id
                        try:
                            _put(w,s,op,"backup.bin",data)
                            _need(_record_bytes(w,s,op,"backup.bin",len(data))==data,"independent_backup_failed")
                            with handles._handle(w,op,"backup.bin",share=1) as b:
                                u._private(w,b,s.sid)
                                backup_id=w.identity(b); backup_acl=w.descriptor(b)[1]
                            raw=w3._json({"schema":1,"operation":opid,"sid":s.sid,"store":w.identity(vault),
                                "slot":w.identity(op),"key":ticket.key,"build":ticket.build,"target":fresh.p.physical_id,
                                "scope":r._digest(fresh.scope.generation,fresh.scope.profile_physical_id,s.sid),
                                "generation":fresh.p.generation,"size":len(data),"before":before.proof.sha256,
                                "backup_object":backup_id,"backup_acl":backup_acl,
                                "after":fresh.report.after_digest})
                            _put(w,s,op,"prepared.json",raw)
                            _need(_record_bytes(w,s,op,"prepared.json",4096)==raw,"preparation_readback_failed")
                            latch=sha256(b"w4-final-sample-latch\0"+raw).digest()
                            _put(w,s,op,"pending.check",latch)
                            _need(_record_bytes(w,s,op,"pending.check",32)==latch,"initial_latch_not_verified")
                            current()
                            _need(capture(target,True)==(before,data),"prefs_drifted_during_backup")
                            w.ok(w.seek(target,start+1,None,0),"preference position")
                            n=W.DWORD()
                            _clear()
                            # Toolhelp/OS calls can consume the rest of the consent lifetime.
                            # Read the clock AFTER the final probe, directly before WriteFile.
                            alive()
                            w.ok(w.write(target,new[1:],1,C.byref(n),None),"saved preference byte")
                            _need(n.value==1,"short_saved_byte")
                            w.ok(w.flush(target),"saved preference flush")
                            current();after,actual=capture(target,False)
                            _need(actual==result and after.proof.sha256==fresh.report.after_digest and
                                  w3._stable_metadata(after)==w3._stable_metadata(before),"verify_saved_bytes")
                            with handles._handle(w,parent,r._PREF[-1],access=nt._READ,share=7) as separate:
                                _need(capture(separate,False)==(after,actual),"independent_saved_readback")
                            _need(_record_bytes(w,s,op,"backup.bin",len(data))==data,"backup_changed")
                            with handles._handle(w,op,"backup.bin",share=1) as verified:
                                u._private(w,verified,s.sid)
                                _need(w.identity(verified)==backup_id and w.descriptor(verified)[1]==backup_acl,
                                      "backup_identity_changed")
                            current()
                            _put(w,s,op,"verified.ok",sha256(raw).digest())
                            # Never regard the data-readback marker alone as a settled operation.
                            # If the process stops here or the sticky observation refuses, recovery
                            # remains needs_review even if the best-effort diagnostic cannot be saved.
                            _need(_observe(w,s,vault,opid,audit_unsettled=True).phase=="bytes_read_back",
                                  "record_not_verified")
                            _clear()
                            _put(w,s,op,"settled.ok",sha256(b"w4-postverify-observation\0"+raw).digest())
                            _need(_observe(w,s,vault,opid,audit_unsettled=True).phase=="awaiting_final_sample",
                                  "completion_not_verified")
                            # A new or unknown host at this late sample is a sticky refusal; never
                            # retry the probe or the preference write. A start AFTER the last sample,
                            # or a process that lives only BETWEEN samples, is not observable here.
                            with handles._handle(w,op,"pending.check",access=nt._READ|0x10000,share=1) as held:
                                u._private(w,held,s.sid)
                                guard=w.file_state(held)[0]
                                _need(guard.proof.size==32 and w.read_verified_bytes(held,guard,32)==latch,
                                      "completion_latch_changed")
                                # The verified data+backup+journal and this durable pending latch already exist.
                                # Refusal here needs no fresh durable write. Publication moves only that same
                                # small application-owned latch within this operation; never touches prefs.
                                _clear()
                                handles._rename(w,held,op,"finished.ok")  # native, same volume, no replace
                                with handles._handle(w,op,"finished.ok",share=7) as confirmed:
                                    _need(w.identity(confirmed)==guard.proof.identity and
                                          w.file_state(confirmed)[0].proof.sha256==guard.proof.sha256,
                                          "completion_publication_unknown")
                            return Result("saved_pending_restart",opid)
                        except _Fail:
                            stores._mark_review(w,s,op)
                            return Result("needs_review",opid)
        except _Fail:
            return Result("needs_review" if opid else "refused",opid)

    def inspect_recovery(self):
        """Read only retained records in the current user's vault, never run or replay a write."""
        w=nt._Windows()
        with h._authority(w) as s, ExitStack() as st:
            pins=w0._Pins(w,st);local=pins.dir(s.path)
            with _vault(w,s,local) as vault:
                return tuple(_observe(w,s,vault,id) for id in stores._operations(w,vault))


def current_user_saved_keys():
    """No discovery, preference reads or directory creation until an explicit operation."""
    return CurrentUserSavedKeys()
