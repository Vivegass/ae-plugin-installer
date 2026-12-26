"""Current-user CEP admission and persistent *observations*, not a mutation API.

Uses the shell and primary token verified by H3. A UI supplies an opaque row
fingerprint, never a path. Explicitly recording an observation writes only the
app's protected LocalAppData subdirectory. Nothing here opens a panel with
write/DELETE access. A note is neither a backup nor authorization to move it.
"""
from __future__ import annotations

import ctypes as C
from ctypes import wintypes as W
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from xml.parsers import expat

from . import native_user_history as N, native_user_import as U
from . import user_history_store as H, win_targets as nt
from . import cep_directory_fixture as D  # handle-only helpers; no fixture issuer
from . import ae_effect_native_write as AE

_ROAM = "3EB685DB-65F9-4CF6-A03A-E3EF65729F3D"
_STORE = "cep-admission-v1"
_LOCK = "record.lock"
_HEX = re.compile(r"[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_MAX_TREE = 32 * 1024 * 1024
_MAX_NODES = 384
_MAX_XML = 65536
_MAX_NOTES = 48
_BLOCK = "no_durable_quarantine_transaction"
_need = N._ok


@dataclass(frozen=True)
class Panel:
    key: str
    folder: str
    bundle: str
    hosts: tuple[str, ...]


@dataclass(frozen=True)
class Assessment:
    panel: Panel
    tree: str
    files: int
    directories: int
    bytes: int
    host_check: str
    can_quarantine: bool = False
    can_restore: bool = False
    blocker: str = _BLOCK


@dataclass(frozen=True)
class Catalog:
    panels: tuple[Panel, ...]
    unsupported: int


@dataclass(frozen=True)
class Note:
    key: str
    state: str  # admission_recorded, observed_again, needs_review or missing
    can_execute: bool = False


def _wire(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def _hash(obj):
    return sha256(_wire(obj)).hexdigest()


def _exact(value):
    _need(type(value) is str and _HEX.fullmatch(value), "invalid_opaque_key")


def _roaming(w, scope):
    # Resolve using this same primary-token session, not APPDATA or a UI root.
    t = W.HANDLE()
    w.ok(w.tk(W.HANDLE(-1), 8 | 4, C.byref(t)), "current process token")
    try:
        sid, session, logon = N._facts(w, t)
        _need((sid, str(session)+":"+logon) == (scope.sid, scope.logon), "principal_changed")
        p = N._known(t, N._PROFILE)
        home = N._known(t, H.LOCAL_APP_DATA)
        roam = N._known(t, _ROAM)
        _need(N._direct_home(p, home) and scope.path == home and
              str(roam) == str(p/"AppData"/"Roaming"), "redirected_cep_home")
        return p, roam
    finally:
        w.close(t)


@contextmanager
def _roots(job):
    job.check()
    w = nt._Windows()
    with ExitStack() as st:
        s = st.enter_context(N._authority(w))
        profile, roam = _roaming(w, s)
        _need(roam == profile/"AppData"/"Roaming" and s.path == profile/"AppData"/"Local",
              "unexpected_home_layout")
        h = N._open_path(w, profile, st, job)
        ids = []
        def check(d):
            N._policy(w.descriptor(d)[0], s.sid, False)
            ids.append(w.identity(d))
            return d
        def child(parent, name, optional=False, enumerate_dir=False):
            job.check()
            d = w.relative(parent, name, kind="dir",
                           access=nt._DIR | (nt._READ if enumerate_dir else 0), share=3, missing=optional)
            if d is not None:
                st.callback(w.close, d)
                return check(d)
            return None
        check(h)
        appdata = child(h, "AppData")
        local = child(appdata, "Local")
        r = child(appdata, "Roaming")
        ext = r
        for name in ("Adobe", "CEP", "extensions"):
            ext = child(ext, name, True, name == "extensions")
            if ext is None: break
        _need(len(set(ids)) == len(ids) and len({v.split(":")[1] for v in ids}) == 1,
              "unverified_user_volume")
        yield w, s, local, ext, tuple(ids)


def _xml(raw, *, allow_schema_instance=False):
    _need(0 < len(raw) <= _MAX_XML, "manifest_size")
    # UTF-8 only; rejecting declarations via parser callbacks also covers mixed
    # case, whitespace, doctypes with subsets, entity references, etc.
    text = raw.decode("utf-8-sig")
    _need("\0" not in text, "unsupported_manifest")
    parser = expat.ParserCreate()
    stack, bundle, hosts, extids = [], [], [], []
    counts = {"ExtensionList":0, "ExecutionEnvironment":0, "HostList":0}
    def start(tag, attrs):
        stack.append(tag)
        if (allow_schema_instance and len(stack)==1 and
                attrs.get("xmlns:xsi")=="http://www.w3.org/2001/XMLSchema-instance"):
            del attrs["xmlns:xsi"]
        _need(len(stack)<=32 and ":" not in tag and "xmlns" not in attrs and
              not any(k.startswith("xmlns:") for k in attrs), "unsupported_xml")
        if len(stack)==1:
            b=attrs.get("ExtensionBundleId","")
            _need(tag=="ExtensionManifest" and _ID.fullmatch(b), "bad_bundle_id")
            bundle.append(b)
        path=tuple(stack[1:])
        if path in (("ExecutionEnvironment",),("ExtensionList",),("ExecutionEnvironment","HostList")):
            counts[path[-1]] += 1
        if tag=="Host":
            v=attrs.get("Name","")
            _need(path==("ExecutionEnvironment","HostList","Host") and
                  re.fullmatch(r"[A-Z][A-Z0-9]{2,9}",v) and len(hosts)<32 and v not in hosts,
                  "ambiguous_host_declaration")
            hosts.append(v)
        if path==("ExtensionList","Extension"):
            v=attrs.get("Id","")
            _need(_ID.fullmatch(v) and v not in extids and len(extids)<64, "invalid_extension_id")
            extids.append(v)
    def deny(*_):
        raise H.Unavailable("xml_declaration_forbidden")
    parser.StartElementHandler=start
    parser.EndElementHandler=lambda _:stack.pop()
    parser.StartDoctypeDeclHandler=deny
    parser.EntityDeclHandler=deny
    parser.ExternalEntityRefHandler=deny
    parser.Parse(text,True)
    _need(bundle and hosts and extids and all(n==1 for n in counts.values()), "incomplete_manifest")
    return bundle[0], tuple(sorted(hosts))


def _panel(w, s, ext, ids, name, d):
    acl=w.descriptor(d)
    N._policy(acl[0],s.sid,False)
    D._plain_directory(w,d)
    with D._handle(w,d,"CSXS",kind="dir",access=nt._DIR,share=3) as cs:
        N._policy(w.descriptor(cs)[0],s.sid,False)
        D._plain_directory(w,cs)
        with D._handle(w,cs,"manifest.xml",share=1) as f:
            facts=w._facts(f)
            N._policy(facts[6],s.sid,False)
            _need(0<facts[0]<=_MAX_XML,"manifest_size")
            state=w.file_state(f)[0]
            raw=w.read_verified_bytes(f,state,_MAX_XML)
            b,hosts=_xml(raw)
            key=_hash(("cep-user-v1",s.sid,ids,name,w.identity(d),acl[1],w.identity(cs),
                       facts[1],state.proof.sha256,b,hosts))
            return Panel(key,name,b,hosts)


_REJECT=(H.Unavailable,nt.TargetConflict,nt.NativeUnavailable,ValueError,expat.ExpatError,OSError)
def _catalog(w,s,ext,ids,job):
    panels=[];unsupported=0
    if ext is None:return Catalog((),0)
    for name,isdir in D._children(w,ext).items():
        job.check()
        if not isdir:continue
        try:
            with D._handle(w,ext,name,kind="dir",access=nt._DIR|nt._READ,share=3) as d:
                panels.append(_panel(w,s,ext,ids,name,d))
        except _REJECT:
            unsupported+=1
    return Catalog(tuple(panels),unsupported)


@contextmanager
def _selected(w,s,ext,ids,key,job):
    _exact(key)
    cat=_catalog(w,s,ext,ids,job)
    match=[p for p in cat.panels if p.key==key]
    _need(len(match)==1,"stale_or_unknown_panel")
    p=match[0]
    with D._handle(w,ext,p.folder,kind="dir",access=nt._DIR|nt._READ,share=3) as d:
        _need(p==_panel(w,s,ext,ids,p.folder,d),"panel_changed")
        yield p,d


def _tree(w,s,root,job):
    rows=[];seen=set();size=0;files=0;dirs=0
    def visit(h,path,depth):
        nonlocal size,files,dirs
        job.check()
        _need(len(rows)<_MAX_NODES and depth<=10,"tree_budget")
        acl=w.descriptor(h);N._policy(acl[0],s.sid,False);D._plain_directory(w,h)
        i=w.identity(h);_need(i not in seen,"repeated_identity");seen.add(i)
        dirs+=1;rows.append((path,"d",i,acl[1]))
        names=D._children(w,h)
        for name,isd in names.items():
            job.check()
            rel=path+"/"+name if path else name
            _need(len(rel)<=512 and len(rows)<_MAX_NODES,"tree_budget")
            with D._handle(w,h,name,kind="dir" if isd else "file",
                           access=nt._READ|(nt._DIR if isd else 0),share=1) as c:
                if isd:
                    visit(c,rel,depth+1)
                else:
                    facts=w._facts(c)
                    N._policy(facts[6],s.sid,False)
                    _need(facts[0]<=_MAX_TREE-size and facts[1] not in seen,"tree_budget_or_alias")
                    v=w.file_state(c)[0]
                    _need(facts==w._facts(c),"member_changed")
                    size+=facts[0];files+=1;seen.add(facts[1])
                    rows.append((rel,"f",facts[:6],v.proof.sha256))
        _need(names==D._children(w,h),"namespace_changed")
    visit(root,"",0)
    return _hash(rows),files,dirs,size


def _hosts(p):
    # First supported panel declaration is AE-only; multi-host/unknown stays
    # visible but never receives a successful host preflight. No process lock.
    if p.hosts!=("AEFT",):return "unsupported_hosts"
    out=AE.observe_ae_processes()
    return out.state.value


def _assess(w,s,ext,ids,key,job):
    with _selected(w,s,ext,ids,key,job) as (p,d):
        a=_tree(w,s,d,job);job.check()
        _need(a==_tree(w,s,d,job) and _panel(w,s,ext,ids,p.folder,d)==p,"panel_changed")
        return Assessment(p,*a,_hosts(p))


def _store(w,s,local,st,create):
    def dd(parent,name):
        h=w.relative(parent,name,kind="dir",access=nt._DIR|nt._READ,share=3,missing=True)
        if h is None and create:
            h=w.relative(parent,name,kind="dir",create=True,access=nt._DIR|nt._READ,share=3)
        if h is not None:
            st.callback(w.close,h);U._private(w,h,s.sid,directory=True)
        return h
    app=dd(local,H.APP_DIR)
    return dd(app,_STORE) if app is not None else None


def _record_data(a,sid):
    return {"v":1,"purpose":"admission_observation_only","sid":sid,"panel":a.panel.key,
            "folder":a.panel.folder,"bundle":a.panel.bundle,"hosts":a.panel.hosts,"tree":a.tree,
            "files":a.files,"dirs":a.directories,"bytes":a.bytes}


def _bytes(w,s,h):
    U._private(w,h,s.sid)
    facts=w._facts(h);_need(0<facts[0]<=4096,"invalid_note")
    v=w.file_state(h)[0]
    return w.read_verified_bytes(h,v,4096)


class CurrentUserCEP:
    """Construction is inert. All operations require explicit invocation."""
    def discover(self,control):
        job=H._Budget(control)
        with _roots(job) as (w,s,_,ext,ids): return _catalog(w,s,ext,ids,job)

    def assess(self,panel_key,control):
        _exact(panel_key);job=H._Budget(control)
        with _roots(job) as (w,s,_,ext,ids): return _assess(w,s,ext,ids,panel_key,job)

    def record(self,panel_key,tree_digest,control,*,approved):
        """One confirmed immutable preview note. Does NOT prepare a filesystem move."""
        _exact(panel_key);_exact(tree_digest);_need(approved is True,"confirmation_required")
        job=H._Budget(control)
        with _roots(job) as (w,s,local,ext,ids), ExitStack() as st:
            a=_assess(w,s,ext,ids,panel_key,job)
            _need(a.tree==tree_digest and a.host_check==AE.ProcessState.NOT_SEEN.value,
                  "changed_tree_or_host_not_clear")
            obj=_record_data(a,s.sid);raw=_wire(obj);key=sha256(raw).hexdigest()
            vault=_store(w,s,local,st,True)
            lock=U._get_or_provision(w,vault,_LOCK,"file",nt._READ,0)
            st.callback(w.close,lock);U._private(w,lock,s.sid)
            _need(w._facts(lock)[0]==0,"invalid_lock")
            job.check()
            name=key+".json"
            with D._handle(w,vault,name,share=1,missing=True) as f:
                if f is not None:
                    _need(_bytes(w,s,f)==raw,"persisted_note_conflict")
                    return Note(key,"admission_recorded")
            names=D._children(w,vault)
            _need(len(names)<=_MAX_NOTES and
                  all(not d and (n==_LOCK or re.fullmatch(r"[0-9a-f]{64}\.json",n))
                      for n,d in names.items()), "note_capacity_or_unknown_entry")
            with D._handle(w,vault,name,create=True,access=nt._EDIT,share=1) as f:
                U._private(w,f,s.sid);w.put(f,raw)
                _need(_bytes(w,s,f)==raw,"note_not_verified")
            # A crash/torn record is never an instruction; audit reads it as needs_review.
            return Note(key,"admission_recorded")

    def check_note(self,note_key,control):
        """After a restart, independently re-observe; never auto-adopt or replay."""
        _exact(note_key);job=H._Budget(control)
        with _roots(job) as (w,s,local,ext,ids), ExitStack() as st:
            vault=_store(w,s,local,st,False)
            if vault is None:return Note(note_key,"missing")
            try:
                with D._handle(w,vault,note_key+".json",share=1,missing=True) as f:
                    if f is None:return Note(note_key,"missing")
                    raw=_bytes(w,s,f)
                _need(sha256(raw).hexdigest()==note_key,"note_changed")
                obj=json.loads(raw)
                _need(type(obj) is dict and obj.get("sid")==s.sid,"note_scope_changed")
                a=_assess(w,s,ext,ids,obj.get("panel"),job)
                state="observed_again" if raw==_wire(_record_data(a,s.sid)) else "needs_review"
            except _REJECT:
                job.check()
                state="needs_review"
            return Note(note_key,state)

    def quarantine(self,*args,**kwargs):
        raise H.Unavailable(_BLOCK)
    def restore(self,*args,**kwargs):
        raise H.Unavailable(_BLOCK)


def current_user_cep():
    return CurrentUserCEP()
