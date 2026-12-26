"""Owner-private, bounded CEP *data snapshots*. No panel-move/restore authority.

A complete read of a narrow, ordinary tree on the current-user CEP route can be
saved only after a separate approval to copy all those files. Current-user
readers can enumerate their snapshots again after restart and verify what still
exists. A snapshot is NOT an install receipt, NTFS backup (SACL/EAs are not
covered), frozen filesystem image or executable restore recipe. No user-data
write other than this private snapshot store, no automatic cleanup/replay.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import re

from . import native_cep_admission as A
from . import native_user_history as N, native_user_import as U
from . import user_history_store as H, win_targets as nt
from . import cep_directory_fixture as D

_STORE="cep-data-snapshots-v1"
_LOCK="capture.lock"
_LIMIT=4*1024*1024
_META=256*1024
_COUNT=24
_MAGIC=b"PiCEPData1\x00"
_MAX=len(_MAGIC)+128+4+_META+_LIMIT
_ID=re.compile(r"([0-9a-f]{64})\.bin")
_need=N._ok


@dataclass(frozen=True)
class Snapshot:
    key:str
    status:str
    can_restore:bool=False
    can_quarantine:bool=False


@dataclass(frozen=True)
class ScopePreview:
    panel:A.Panel
    tree:str
    # Paths displayed here are relative only. Never accept them back from UI.
    files:tuple[str,...]
    bytes:int
    can_save_data:bool
    data_scope:str="all_observed_regular_files_including_unknown_or_user_data"
    mutation_scope:str="none"
    guarantees:str="no_sacl_ea_or_atomic_tree_snapshot"


def _capture(w,s,ext,ids,selected,job):
    with A._selected(w,s,ext,ids,selected,job) as (p,d):
        return _capture_at(w,s,ext,ids,selected,job,p,d)


def _capture_at(w,s,ext,ids,selected,job,p,d):
    rows=[];items=[];parts=[];seen=set();size=0
    def walk(h,path,depth):
        nonlocal size
        job.check();_need(len(rows)<A._MAX_NODES and depth<=10,"tree_budget")
        sd,sh=w.descriptor(h);N._policy(sd,s.sid,False);D._plain_directory(w,h)
        ident=w.identity(h);_need(ident not in seen,"repeated_identity");seen.add(ident)
        rows.append((path,"d",ident,sh));names=D._children(w,h)
        for name,isdir in names.items():
            job.check()
            rel=path+"/"+name if path else name
            _need(len(rel)<=512 and len(rows)<A._MAX_NODES,"tree_budget")
            with D._handle(w,h,name,kind="dir" if isdir else "file",
                           access=nt._READ|(nt._DIR if isdir else 0),share=1) as ch:
                if isdir:
                    walk(ch,rel,depth+1)
                else:
                    f=w._facts(ch);N._policy(f[6],s.sid,False)
                    _need(f[0]<=_LIMIT-size and f[1] not in seen,"snapshot_capacity_or_alias")
                    v=w.file_state(ch)[0];data=w.read_verified_bytes(ch,v,_LIMIT-size)
                    _need(w._facts(ch)==f,"member_changed")
                    parts.append(data);items.append(rel);size+=len(data);seen.add(f[1])
                    rows.append((rel,"f",f[:6],v.proof.sha256))
        _need(names==D._children(w,h),"namespace_changed")
    walk(d,"",0)
    tree=A._hash(rows)
    _need(A._tree(w,s,d,job)[0]==tree and A._panel(w,s,ext,ids,p.folder,d)==p,
          "observation_changed")
    header=A._wire({"sid":s.sid,"schema":1,"folder":p.folder,"bundle":p.bundle,
                     "declared":p.hosts,"entries":rows})
    _need(len(header)<=_META,"snapshot_metadata_capacity")
    blob=b"".join((_MAGIC,selected.encode("ascii"),tree.encode("ascii"),
                   len(header).to_bytes(4,"big"),header,*parts))
    clear=A._hosts(p)==A.AE.ProcessState.NOT_SEEN.value
    return ScopePreview(p,tree,tuple(items),size,clear),blob


def _store(w,s,local,st,create):
    h=local
    for name in (H.APP_DIR,_STORE):
        d=w.relative(h,name,kind="dir",access=nt._DIR|nt._READ,share=3,missing=True)
        if d is None:
            if not create:return None
            d=w.relative(h,name,kind="dir",create=True,access=nt._DIR|nt._READ,share=3)
        st.callback(w.close,d);U._private(w,d,s.sid,directory=True)
        _need(w.identity(d).split(":")[1]==w.identity(local).split(":")[1],"different_vault_volume")
        h=d
    return h


def _keys(w,v):
    d=D._children(w,v)
    _need(len(d)<=_COUNT+1 and all(not isdir and (name==_LOCK or _ID.fullmatch(name))
                                    for name,isdir in d.items()),"unrecognized_snapshot_store")
    return tuple(sorted(n[:-4] for n in d if n!=_LOCK))


def _blob(w,s,h):
    U._private(w,h,s.sid);n=w._facts(h)[0]
    _need(len(_MAGIC)+132<n<=_MAX,"invalid_snapshot_size")
    st=w.file_state(h)[0]
    return w.read_verified_bytes(h,st,_MAX)


def _parsed_key(data,key):
    # No persisted path or manifest is interpreted or used to select any object.
    # A same-user file is only evidence. Full equality with an independently
    # generated live snapshot is required for a positive observation.
    n=len(_MAGIC)
    _need(sha256(data).hexdigest()==key and data.startswith(_MAGIC),"changed_snapshot")
    panel=data[n:n+64].decode("ascii");tree=data[n+64:n+128].decode("ascii")
    A._exact(panel);A._exact(tree)
    h=int.from_bytes(data[n+128:n+132],"big")
    _need(0<h<=_META and n+132+h<=len(data),"malformed_snapshot")
    return panel,tree


class CurrentUserCEPSnapshots:
    def preview(self,panel_key,control):
        A._exact(panel_key);j=H._Budget(control)
        with A._roots(j) as (w,s,local,ext,ids):
            return _capture(w,s,ext,ids,panel_key,j)[0]

    def save(self,panel_key,tree_digest,control,*,approved_copy_of_whole_directory):
        A._exact(panel_key);A._exact(tree_digest)
        _need(approved_copy_of_whole_directory is True,"separate_copy_consent_required")
        j=H._Budget(control)
        with A._roots(j) as (w,s,local,ext,ids), ExitStack() as st:
            p,blob=_capture(w,s,ext,ids,panel_key,j)
            _need(p.tree==tree_digest and p.can_save_data,"stale_or_hosts_unclear")
            key=sha256(blob).hexdigest();name=key+".bin";j.check()
            with N._authority(w) as current:_need(current==s,"principal_changed")
            v=_store(w,s,local,st,True)
            lock=U._get_or_provision(w,v,_LOCK,"file",nt._READ,0)
            st.callback(w.close,lock);U._private(w,lock,s.sid)
            _need(w._facts(lock)[0]==0,"invalid_lock")
            keys=_keys(w,v)
            _need(A._hosts(p.panel)==A.AE.ProcessState.NOT_SEEN.value,"host_changed")
            j.check()
            if key in keys:
                with D._handle(w,v,name,share=1) as existing:
                    _need(_blob(w,s,existing)==blob,"existing_snapshot_conflict")
                return Snapshot(key,"saved_observation")
            _need(len(keys)<_COUNT,"snapshot_store_full")
            # CREATE_NEW only. A partial write from an interruption remains
            # detectable; repeating this request NEVER overwrites or replays it.
            with D._handle(w,v,name,access=nt._EDIT,create=True,share=1) as f:
                U._private(w,f,s.sid);w.put(f,blob)
                _need(_blob(w,s,f)==blob,"snapshot_not_verified")
            return Snapshot(key,"saved_observation")

    def saved_keys(self,control):
        j=H._Budget(control)
        with A._roots(j) as (w,s,local,ext,ids), ExitStack() as st:
            v=_store(w,s,local,st,False)
            return () if v is None else _keys(w,v)

    def verify_saved(self,key,control):
        A._exact(key);j=H._Budget(control)
        with A._roots(j) as (w,s,local,ext,ids), ExitStack() as st:
            v=_store(w,s,local,st,False)
            if v is None:return Snapshot(key,"missing")
            try:
                with D._handle(w,v,key+".bin",share=1,missing=True) as f:
                    if f is None:return Snapshot(key,"missing")
                    blob=_blob(w,s,f)
                panel,tree=_parsed_key(blob,key)
            except A._REJECT:
                j.check();return Snapshot(key,"stored_data_needs_review")
            try:
                p,current=_capture(w,s,ext,ids,panel,j)
                same=current==blob and p.tree==tree
            except A._REJECT:
                j.check();same=False
            return Snapshot(key,"source_matches" if same else "source_changed_or_unavailable")


def current_user_cep_snapshots():
    """No discovery, new directory, user-profile write, or process access at construction."""
    return CurrentUserCEPSnapshots()
