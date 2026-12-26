"""Non-elevated, current-user-only CEP directory quarantine. No GUI connection.

Supported: manifest-validated AEFT-only direct user CEP folder whose literal
name equals its bundle ID; standard interactive token, fixed local NTFS,
ordinary, bounded contents. No machine paths, arbitrary callers' paths,
deletion, reconstruction from backup, UAC, startup actions or auto-replay.
The caller must DISPLAY the issued scope/risks and obtain a fresh confirmation.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from threading import RLock
from time import monotonic
from uuid import uuid4
import re

from . import native_cep_admission as A, native_cep_snapshots as B
from . import native_user_history as N, native_user_import as U
from . import user_history_store as H, win_targets as nt, cep_directory_fixture as D

_STORE="cep-quarantine-v1"
_LOCK="operation.lock"
_MAX_OPS=24
_TTL=90
_NAME=re.compile(r"op-[0-9a-f]{32}")
_ALLOWED={"backup.bin","prepared.json","quarantined.ok","restore-prepared","restored.ok",
          "needs-review","panel"}
_need=N._ok


@dataclass(frozen=True,eq=False)
class Confirmation(nt._Local):
    action:str
    folder:str
    bundle:str
    tree:str
    observed_files:tuple[str,...]
    bytes:int
    scope:str="entire_current_folder_including_user_settings_and_late_files"
    restart_race:str="host_start_cannot_be_excluded"
    owner_evidence:bool=False


@dataclass(frozen=True)
class Result:
    operation:str
    status:str


@dataclass(frozen=True)
class RecoveryObservation:
    operation:str
    phase:str
    status:str
    live_matches:bool
    stored_matches:bool
    can_execute:bool=False


@dataclass(frozen=True)
class _Pending:
    ticket:Confirmation
    sid:str
    logon:str
    root_ids:tuple[str,...]
    physical:str
    panel_key:str
    op:str
    expires:float


def _oid(v):
    _need(type(v) is str and _NAME.fullmatch(v),"invalid_operation_id")


def _host_clear(p):
    _need(p.hosts==("AEFT",),"unsupported_cep_hosts")
    table=A.AE._toolhelp_snapshot()
    # Existing validator fails closed on broken/partial observations. Check
    # CEP helper processes conservatively, even if they belong to another host.
    state=A.AE.observe_ae_processes(lambda:table)
    _need(state.state==A.AE.ProcessState.NOT_SEEN and
          not any(name.casefold() in ("cephtmlengine.exe","cephtmlengine") for _,name in table.rows),
          "host_open_or_unknown")


def _restrict(p):
    _need(p.folder==p.bundle and p.hosts==("AEFT",),"unsupported_panel_layout_or_hosts")
    nt._basename(p.folder)


def _directory(w,parent,name,st,create=False,optional=False):
    h=w.relative(parent,name,kind="dir",access=nt._DIR|nt._READ,share=3,missing=True)
    if h is None:
        if create:h=w.relative(parent,name,kind="dir",create=True,access=nt._DIR|nt._READ,share=3)
        elif optional:return None
        else:raise H.Unavailable("missing_vault_member")
    st.callback(w.close,h)
    return h


@contextmanager
def _vault(w,s,local,*,create=False,write=False):
    with ExitStack() as st:
        parent=local
        for name in (H.APP_DIR,_STORE):
            parent=_directory(w,parent,name,st,create,not create)
            if parent is None:
                yield None;return
            U._private(w,parent,s.sid,directory=True)
            _need(w.identity(parent).split(":")[1]==w.identity(local).split(":")[1],"different_volume")
        if write:
            lh=U._get_or_provision(w,parent,_LOCK,"file",nt._READ,0)
            st.callback(w.close,lh);U._private(w,lh,s.sid);_need(w._facts(lh)[0]==0,"invalid_vault_lock")
        yield parent


def _operations(w,v):
    if v is None:return ()
    children=D._children(w,v)
    _need(len(children)<=_MAX_OPS+1 and all((n==_LOCK and not d) or (d and _NAME.fullmatch(n))
            for n,d in children.items()),"invalid_vault_entries")
    return tuple(sorted(n for n in children if n!=_LOCK))


@contextmanager
def _operation(w,s,v,name,*,create=False):
    _oid(name);_need(v is not None,"missing_vault")
    with D._handle(w,v,name,kind="dir",create=create,access=nt._DIR|nt._READ,share=3) as op:
        U._private(w,op,s.sid,directory=True)
        yield op


def _read(w,s,parent,name,limit):
    with D._handle(w,parent,name,share=1) as h:
        U._private(w,h,s.sid);_need(0<w._facts(h)[0]<=limit,"damaged_record")
        state=w.file_state(h)[0]
        return w.read_verified_bytes(h,state,limit)


def _put(w,s,parent,name,data):
    with D._handle(w,parent,name,create=True,access=nt._EDIT,share=1) as f:
        U._private(w,f,s.sid);w.put(f,data)
        _need(w.read_verified_bytes(f,w.file_state(f)[0],len(data))==data,"record_not_verified")


def _intent(w,s,ext,ids,v,op,oid,p,d,blob):
    return A._wire({"kind":"CEP-whole-current-folder/1","operation":oid,"sid":s.sid,
                   "roots":ids,"live_parent":w.identity(ext),"vault":w.identity(v),"slot":w.identity(op),
                   "object":w.identity(d),"panel":p.panel.key,"bundle":p.panel.bundle,
                   "tree":p.tree,"content_backup":sha256(blob).hexdigest()})


def _phase(w,s,op):
    # Markers are ONLY evidence of a recorded phase. They cannot choose an
    # object or destination or authorize execution, including after restart.
    names=D._children(w,op)
    if ("needs-review" in names or not set(names)<=_ALLOWED or
        any(isdir!=(name=="panel") for name,isdir in names.items()) or
        not {"backup.bin","prepared.json"}<=names.keys()):
        return "needs_review"
    raw=_read(w,s,op,"prepared.json",8192);marker=sha256(raw).digest()
    for name in ("quarantined.ok","restore-prepared","restored.ok"):
        if name in names and _read(w,s,op,name,32)!=marker:return "needs_review"
    phases=set(names)-{"backup.bin","prepared.json","panel"}
    if not phases:return "prepared_needs_review"
    if phases=={"quarantined.ok"} and "panel" in names:return "quarantined_recorded"
    if phases=={"quarantined.ok","restore-prepared"}:return "restore_prepared_needs_review"
    if phases=={"quarantined.ok","restore-prepared","restored.ok"} and "panel" not in names:
        return "restored_recorded"
    return "needs_review"


def _mark_review(w,s,op):
    try:_put(w,s,op,"needs-review",b"inspect; never replay\n")
    except (OSError,ValueError,TypeError,RuntimeError):pass


def _absent(w,parent,name):
    with D._handle(w,parent,name,kind="dir",missing=True,access=nt._DIR,share=7) as h:
        _need(h is None,"destination_occupied")


def _same(w,s,job):
    job.check()
    with N._authority(w) as active:_need(s==active,"principal_changed")


def _probe_vault_panel(w,s,ext,ids,v,op,oid,d,job):
    # Independently derive the only possible restore basename from THIS opened
    # folder's manifest; no saved path or JSON value ever becomes a target.
    native=A._panel(w,s,ext,ids,"observation",d)
    native=A._panel(w,s,ext,ids,native.bundle,d)
    _restrict(native)
    p,blob=B._capture_at(w,s,ext,ids,native.key,job,native,d)
    raw=_intent(w,s,ext,ids,v,op,oid,p,d,blob)
    _need(_read(w,s,op,"prepared.json",8192)==raw and
          _read(w,s,op,"backup.bin",B._MAX)==blob and
          _read(w,s,op,"quarantined.ok",32)==sha256(raw).digest(),
          "origin_or_backup_unverified")
    return p,blob,raw


def _ticket(kind,p):
    return Confirmation(kind,p.panel.folder,p.panel.bundle,p.tree,p.files,p.bytes)


class CurrentUserCEPQuarantine:
    def __init__(self):
        self._pending=None
        self._guard=RLock()

    def preview_quarantine(self,panel_key,control):
        A._exact(panel_key);j=H._Budget(control)
        with self._guard:
            self._pending=None
            with A._roots(j) as (w,s,local,ext,ids):
                with A._selected(w,s,ext,ids,panel_key,j) as (native,d):
                    _restrict(native);_host_clear(native)
                    p,_=B._capture_at(w,s,ext,ids,panel_key,j,native,d)
                    _need(p.can_save_data,"host_open_or_unknown")
                    _same(w,s,j);t=_ticket("quarantine",p)
                    self._pending=_Pending(t,s.sid,s.logon,ids,w.identity(d),panel_key,"",monotonic()+_TTL)
                    return t

    def list_operations(self,control):
        """Restart inspection only. No implicit backup/restore/removal/provisioning."""
        j=H._Budget(control)
        with A._roots(j) as (w,s,local,ext,ids), _vault(w,s,local) as v:
            out=[]
            for oid in _operations(w,v):
                j.check()
                try:
                    with _operation(w,s,v,oid) as op:phase=_phase(w,s,op)
                except A._REJECT:phase="needs_review"
                out.append(Result(oid,phase))
            return tuple(out)

    def inspect_operation(self,operation,control):
        """Independent live observation for ONE selected slot, even after a crash.
        A negative match does not assert that a directory is empty or absent.
        No move, repair, provisioning, marker write or other recovery action.
        """
        _oid(operation);j=H._Budget(control)
        with A._roots(j) as (w,s,local,ext,ids), _vault(w,s,local) as v:
            _need(operation in _operations(w,v),"unknown_operation")
            phase="needs_review";live=stored=False
            with _operation(w,s,v,operation) as op:
                try:
                    phase=_phase(w,s,op)
                    backup=_read(w,s,op,"backup.bin",B._MAX)
                    key,tree=B._parsed_key(backup,sha256(backup).hexdigest())
                    raw=_read(w,s,op,"prepared.json",8192)
                    def matches(p,d):
                        a,blob=B._capture_at(w,s,ext,ids,key,j,p,d)
                        return (a.panel.key==key and a.tree==tree and blob==backup and
                                _intent(w,s,ext,ids,v,op,operation,a,d,blob)==raw)
                    try:
                        with A._selected(w,s,ext,ids,key,j) as (p,d):live=matches(p,d)
                    except A._REJECT:j.check()
                    try:
                        with D._handle(w,op,"panel",kind="dir",access=nt._DIR|nt._READ,share=3) as d:
                            b=A._panel(w,s,ext,ids,"observation",d).bundle
                            p=A._panel(w,s,ext,ids,b,d);_restrict(p);stored=matches(p,d)
                            if stored:_absent(w,ext,b)
                    except A._REJECT:
                        j.check()
                        # A competing object at the original name also requires review.
                        if stored:phase="needs_review"
                except A._REJECT:j.check()
                if phase=="quarantined_recorded" and stored and not live:
                    status="observed_in_quarantine"
                elif phase=="restored_recorded" and live and not stored:
                    status="observed_restored"
                else:status="needs_review"
                return RecoveryObservation(operation,phase,status,live,stored)

    def preview_restore(self,operation,control):
        _oid(operation);j=H._Budget(control)
        with self._guard:
            self._pending=None
            with A._roots(j) as (w,s,local,ext,ids), _vault(w,s,local) as v:
                _need(ext is not None and operation in _operations(w,v),"unknown_operation_or_origin")
                with _operation(w,s,v,operation) as op:
                    _need(_phase(w,s,op)=="quarantined_recorded","incomplete_or_ambiguous_transaction")
                    with D._handle(w,op,"panel",kind="dir",access=nt._DIR|nt._READ,share=3) as d:
                        p,_,raw=_probe_vault_panel(w,s,ext,ids,v,op,operation,d,j)
                        _need(p.can_save_data,"host_open_or_unknown")
                        _absent(w,ext,p.panel.folder);_host_clear(p.panel);_same(w,s,j)
                        t=_ticket("restore",p)
                        self._pending=_Pending(t,s.sid,s.logon,ids,w.identity(d),p.panel.key,operation,
                                               monotonic()+_TTL)
                        return t

    def apply(self,ticket,control,*,approved_whole_current_folder):
        """One local preview object; a boolean alone can NEVER select an object."""
        j=H._Budget(control)
        with self._guard:
            pend,self._pending=self._pending,None
            _need(approved_whole_current_folder is True and pend and pend.ticket is ticket
                  and monotonic()<=pend.expires,"expired_or_unapproved_confirmation")
            with A._roots(j) as (w,s,local,ext,ids):
                _need((s.sid,s.logon,ids)==(pend.sid,pend.logon,pend.root_ids) and ext is not None,
                      "scope_changed")
                if ticket.action=="quarantine":
                    with A._selected(w,s,ext,ids,pend.panel_key,j) as (p,d):
                        _restrict(p);_need(w.identity(d)==pend.physical,"different_panel")
                        _host_clear(p)
                    # Release read-only panel handle before opening the exact
                    # DELETE-access handle; immediately re-identify BOTH sources.
                with _vault(w,s,local,create=ticket.action=="quarantine",write=True) as v:
                    keys=_operations(w,v)
                    new=ticket.action=="quarantine"
                    if new:
                        _need(len(keys)<_MAX_OPS,"operation_limit")
                        oid="op-"+uuid4().hex
                    else:
                        oid=pend.op;_need(oid in keys,"unknown_operation")
                    with _operation(w,s,v,oid,create=new) as op:
                        prepared=False
                        try:
                            if not new:_need(_phase(w,s,op)=="quarantined_recorded","not_restorable")
                            a,an,b,bn=(ext,ticket.folder,op,"panel") if new else (op,"panel",ext,ticket.folder)
                            with D._handle(w,a,an,kind="dir",access=nt._DIR|nt._READ|0x10000,share=1) as d:
                                _need(w.identity(d)==pend.physical,"different_panel")
                                if new:
                                    native=A._panel(w,s,ext,ids,an,d);_restrict(native)
                                    _need(native.key==pend.panel_key,"panel_changed")
                                    p,blob=B._capture_at(w,s,ext,ids,native.key,j,native,d)
                                    raw=_intent(w,s,ext,ids,v,op,oid,p,d,blob)
                                else:
                                    p,blob,raw=_probe_vault_panel(w,s,ext,ids,v,op,oid,d,j)
                                _need(p.can_save_data,"host_open_or_unknown")
                                _need(p.panel.key==pend.panel_key and p.panel.folder==ticket.folder and
                                      p.tree==ticket.tree and p.files==ticket.observed_files and
                                      p.bytes==ticket.bytes,"changed_since_confirmation")
                                _absent(w,b,bn);_host_clear(p.panel);_same(w,s,j)
                                marker=sha256(raw).digest()
                                if new:
                                    _put(w,s,op,"backup.bin",blob);_put(w,s,op,"prepared.json",raw)
                                else:_put(w,s,op,"restore-prepared",marker)
                                prepared=True
                                _need(_read(w,s,op,"backup.bin",B._MAX)==blob and
                                      _read(w,s,op,"prepared.json",8192)==raw,"recovery_evidence_changed")
                                _need(A._tree(w,s,d,j)[0]==ticket.tree,"tree_changed_before_move")
                                _absent(w,b,bn);_host_clear(p.panel);_same(w,s,j)
                                _need(monotonic()<=pend.expires,"confirmation_expired")
                                D._rename(w,d,b,bn)  # one NTFS, handle-relative, replace=FALSE
                            # No open descendants across the directory rename. Full current
                            # contents move together. Late changes => preserve them and flag.
                            _absent(w,a,an)
                            with D._handle(w,b,bn,kind="dir",access=nt._DIR|nt._READ,share=3) as moved:
                                _need(w.identity(moved)==pend.physical,"different_object_after_move")
                                native=A._panel(w,s,ext,ids,ticket.folder,moved)
                                p2,after=B._capture_at(w,s,ext,ids,native.key,j,native,moved)
                                _need(p2.can_save_data,"host_open_or_unknown")
                                _need(p.panel==p2.panel and blob==after and p2.tree==ticket.tree,
                                      "contents_changed_during_move")
                                _host_clear(native);_same(w,s,j);_absent(w,a,an)
                                _put(w,s,op,"quarantined.ok" if new else "restored.ok",marker)
                                _absent(w,a,an)
                            return Result(oid,"quarantined" if new else "restored")
                        except Exception:
                            # Never remove the slot, replacement, backup, late file, or either
                            # directory. A missing terminal marker already means needs_review.
                            if new or prepared:_mark_review(w,s,op)
                            raise


def current_user_cep_quarantine():
    return CurrentUserCEPQuarantine()
