"""W0b: local handle-only reading beneath admitted roots; no default live issuer.

Only open_fixture_port() issues roots here. Its known folders/registered host are
synthetic. Never turn its test attestation into a way to admit a real installation.
Metadata enumeration and byte I/O use separate access masks. No plugin loading,
writes, registry enumeration, environment discovery or native handle wire format.
"""
from __future__ import annotations
from contextlib import ExitStack, contextmanager
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PureWindowsPath
import re
import threading
from uuid import uuid4

from . import ae_effect_reader as e1, inventory as inv
from .native_observation import PhysicalId
from .receipts import FileProof
from .win_targets import (FixtureVolume, NativeUnavailable, TargetConflict, _Attrs,
                          _Basic, _IO, _Id, _Standard, _Tag, _Unicode)

FIXTURE_EXE = b"Pi synthetic registered AfterFX 26.3 - not executable"
_MAX = 64*1024*1024
_PREFMAX = 2*1024*1024
_PART = 64*1024
_ERR = (OSError,ValueError,TypeError,TargetConflict,NativeUnavailable)
_PREF = ("Adobe","After Effects","26.3","Adobe After Effects 26.3 Prefs-effects.txt")
_D = 0x10
_R = 0x400


def _ok(condition):
    if not condition:
        raise TargetConflict("unverified local observation")


def _digest(*parts):
    return hashlib.sha256("\0".join(str(p) for p in parts).encode("utf-8")).hexdigest()


def _token(w):
    # Reject any thread impersonation; distinguish a failed query from ERROR_NO_TOKEN.
    adv=C.WinDLL("advapi32",use_last_error=True)
    threadtoken=adv.OpenThreadToken
    threadtoken.argtypes=[W.HANDLE,W.DWORD,W.BOOL,C.POINTER(W.HANDLE)];threadtoken.restype=W.BOOL
    imp=W.HANDLE()
    if threadtoken(W.HANDLE(-2),8,True,C.byref(imp)):
        w.close(imp); raise TargetConflict("impersonated thread")
    _ok(C.get_last_error()==1008)
    sid=w.principal()  # PI07 verifies non-elevated process token.
    t=W.HANDLE();w.ok(w.tk(W.HANDLE(-1),8,C.byref(t)),"process token")
    try:
        n=W.DWORD();session=W.DWORD()
        w.ok(w.tinfo(t,12,C.byref(session),4,C.byref(n)),"token session")
        stats=C.create_string_buffer(256)
        w.ok(w.tinfo(t,10,stats,len(stats),C.byref(n)),"token statistics")
        _ok(n.value>=16)
        # TOKEN_STATISTICS: TokenId then AuthenticationId (two consecutive LUIDs).
        return sid, f"session-{session.value}-logon-{stats.raw[8:16].hex()}"
    finally:
        w.close(t)


def _component(name):
    return (type(name) is str and 0<len(name)<=255 and name not in (".","..")
            and name[-1] not in " ." and not re.search(r"~[0-9]+(?:[.]|$)",name)
            and not PureWindowsPath(name).is_reserved()
            and not any(ord(c)<32 or c in '<>:"/\\|?*' for c in name))


@contextmanager
def _child(w,parent,name,*,directory=False,data=False,listing=False):
    """One existing component, no-follow, no shell/absolute paths, no writes."""
    _ok(_component(name) and not (directory and data) and (directory or not listing))
    enc=name.encode("utf-16-le"); u_buf=C.create_unicode_buffer(name)
    u=_Unicode(len(enc),len(enc)+2,C.cast(u_buf,W.LPWSTR))
    attr=_Attrs(C.sizeof(_Attrs),parent,C.pointer(u),0,None,None)
    io=_IO(); h=W.HANDLE()
    access=0x100000|0x80|(0x20 if directory else 0)|(1 if listing or data else 0)
    status=w.ntopen(C.byref(h),access,C.byref(attr),C.byref(io),None,0,
                    3 if directory else 1,1,0x200000|0x20,None,0)
    _ok(status==0)
    try:
        tag=w.get(h,9,_Tag());st=w.get(h,1,_Standard())
        _ok(not tag.attrs&_R and not tag.tag and not st.pending and
            bool(st.directory)==directory and (directory or st.links==1))
        actual=C.create_string_buffer(65540)
        w.ok(w.info(h,2,actual,len(actual)),"canonical component")
        n=int.from_bytes(actual.raw[:4],"little")
        _ok(0<n<=len(actual)-4 and n%2==0 and
            actual.raw[4:4+n].decode("utf-16-le").rsplit("\\",1)[-1]==name)
        yield h
    finally:
        w.close(h)


def _ids(w,h):
    # Two independent observations on ONE live object. Do not parse PI04 fs: keys
    # or derive st_ino from a FILE_ID_INFO byte-order assumption.
    raw=w.get(h,18,_Id())
    physical=PhysicalId(raw.volume,bytes(raw.file))
    import _winapi,msvcrt
    me=_winapi.GetCurrentProcess()
    duplicate=_winapi.DuplicateHandle(me,h.value if isinstance(h,W.HANDLE) else h,
                                      me,0,False,_winapi.DUPLICATE_SAME_ACCESS)
    try:
        fd=msvcrt.open_osfhandle(duplicate,os.O_RDONLY | os.O_BINARY)
    except BaseException:
        _winapi.CloseHandle(duplicate);raise
    try:
        s=os.fstat(fd)
        _ok(s.st_dev and s.st_ino)
        return physical,f"fs:{s.st_dev:x}:{s.st_ino:x}"
    finally: os.close(fd)


def _stream_ok(w,h):
    b=C.create_string_buffer(4096)
    w.ok(w.info(h,7,b,len(b)),"stream metadata")
    raw=b.raw
    _ok(raw[:4]==bytes(4) and int.from_bytes(raw[4:8],"little")==14
        and raw[24:38].decode("utf-16-le")=="::$DATA")


def _slice(w,h,offset,n):
    _ok(type(offset) is int and offset>=0 and type(n) is int and 0<=n<=_PART)
    w.ok(w.seek(h,offset,None,0),"range seek")
    b=C.create_string_buffer(max(1,n));got=W.DWORD()
    w.ok(w.read(h,b,n,C.byref(got),None),"range read")
    _ok(got.value==n)
    return b.raw[:n]


def _names(w,h):
    # FILE_FULL_DIR_INFO: names start at byte 68 (Windows SDK). First call
    # restarts enumeration; subsequent calls advance the same directory handle.
    buf=C.create_string_buffer(64*1024); klass=15
    while True:
        if not w.info(h,klass,buf,len(buf)):
            _ok(C.get_last_error() in (18,38)); return
        klass=14;off=0; raw=buf.raw
        while True:
            _ok(off+68<=len(raw))
            step=int.from_bytes(raw[off:off+4],"little")
            n=int.from_bytes(raw[off+60:off+64],"little")
            extent=step if step else len(raw)-off
            _ok(0<n<=510 and n%2==0 and 68+n<=extent<=len(raw)-off)
            name=raw[off+68:off+68+n].decode("utf-16-le")
            if name not in (".",".."):
                yield name,int.from_bytes(raw[off+56:off+60],"little")
            if not step: break
            _ok(step%8==0); off+=step


@dataclass(frozen=True)
class _Record:
    area: str
    parts: tuple
    parent_ids: tuple
    physical: PhysicalId
    witness: e1.FileWitness


def _record(w,h,base,area,parts,parents):
    st=w.get(h,1,_Standard()); b=w.get(h,0,_Basic()); t=w.get(h,9,_Tag())
    _ok(not st.pending and not st.directory and st.links==1 and not t.tag and not t.attrs&_R)
    _stream_ok(w,h)
    native,fs=_ids(w,h)
    _ok(all(x.volume==native.volume for x in parents) and native not in parents)
    gen=_digest("member-v1",*(x.key for x in parents),native.key,b.created,b.written,b.changed,b.attrs,st.size)
    witness=e1.FileWitness(base.joinpath(*parts),fs,gen,st.size,1,True,True,True)
    return _Record(area,parts,parents,native,witness)


class _Port:
    def _active(self):
        _ok(not self.closed and threading.get_ident()==self._thread and _token(self._w)==self.actor)
        self._volume._check()
        for h,identity in self._anchors:
            _ok(_ids(self._w,h)[0]==identity)
        _ok(self._host_state()==self.host_state)

    def _host_state(self):
        w=self._w; h=self._exe
        b=w.get(h,0,_Basic());s=w.get(h,1,_Standard())
        _ok(not s.directory and not s.pending and s.links==1)
        return _ids(w,h)[0],b.created,b.written,b.changed,s.size

    def current_context(self,host):
        if type(host) is not type(self.host) or str(host)!=str(self.host): return None
        try: self._active(); return self.ctx
        except _ERR: return None

    def current_inventory_revision(self):
        return None if self.closed else self.inventory.revision

    def _walk(self,max_files):
        self._active(); _ok(type(max_files) is int and 0<max_files<=512)
        files=[];roots=[];seen=set();paths=set();visited=set()
        count=dirs=0;complete=True;held_dirs=[];held_files=[]

        def walk(area,base,h,parts,parents):
            nonlocal count,dirs,complete
            this,fs=_ids(self._w,h);before=self._w.get(h,0,_Basic()).changed
            _ok(this not in visited and len(parts)<=16 and dirs<256)
            visited.add(this);dirs+=1;chain=parents+(this,)
            held_dirs.append((h,this,before))
            if not parts: roots.append(e1.RootWitness(base,fs,True,True,True))
            folded=set()
            for name,attrs in _names(self._w,h):
                count+=1
                if count>4096: raise TargetConflict("tree entry budget")
                _ok(_component(name) and name.casefold() not in folded)
                folded.add(name.casefold())
                if attrs&_R: complete=False;continue
                try:
                    if attrs&_D:
                        if dirs>=256 or len(parts)>=16: complete=False;continue
                        child=sweep.enter_context(_child(self._w,h,name,directory=True,listing=True))
                        walk(area,base,child,parts+(name,),chain)
                    elif name.lower().endswith((".prm",".blaceplugin")): complete=False
                    elif name.lower().endswith(".aex"):
                        if len(files)>=max_files: complete=False;continue
                        child=sweep.enter_context(_child(self._w,h,name))
                        r=_record(self._w,child,base,area,parts+(name,),chain)
                        k=str(r.witness.path).casefold()
                        _ok(r.physical not in seen and k not in paths)
                        seen.add(r.physical);paths.add(k);files.append(r)
                        held_files.append((child,base,r))
                except _ERR: complete=False
            _ok(self._w.get(h,0,_Basic()).changed==before and _ids(self._w,h)[0]==this)
        # A local observation interval, never an atomic filesystem snapshot.
        # Pin every traversed directory and accepted AEX until after BOTH roots.
        # Late changes in a completed sibling must invalidate this entire census.
        with ExitStack() as sweep:
            for area in ("ae_plugins","mediacore"):
                base,h=self._roots[area]
                try: walk(area,base,h,(),())
                except _ERR: complete=False
            try:
                for h,base,r in held_files:
                    _ok(_record(self._w,h,base,r.area,r.parts,r.parent_ids)==r)
                for h,identity,changed in held_dirs:
                    _ok(_ids(self._w,h)[0]==identity and self._w.get(h,0,_Basic()).changed==changed)
                self._active()
            except _ERR: complete=False
        return tuple(roots),tuple(files),complete

    def observe_aex_membership(self,context,max_files):
        if context is not self.ctx: return None
        try:
            roots,files,complete=self._walk(max_files)
            return e1.AexMembership(context,complete,roots,tuple(r.witness for r in files))
        except _ERR: return None

    @contextmanager
    def _open(self,area,parts,*,data=False):
        self._active()
        base,h=self._roots[area]
        with ExitStack() as stack:
            parents=(_ids(self._w,h)[0],)
            for name in parts[:-1]:
                h=stack.enter_context(_child(self._w,h,name,directory=True))
                pid=_ids(self._w,h)[0];_ok(pid not in parents);parents+=(pid,)
            h=stack.enter_context(_child(self._w,h,parts[-1],data=data))
            record=_record(self._w,h,base,area,parts,parents)
            yield record,h
            _ok(_record(self._w,h,base,area,parts,parents)==record)
            self._active()

    def _route(self,path):
        _ok(type(path) is type(self.host))
        if str(path)==str(self.prefs_path): return "prefs",_PREF,None
        row=self.entries.get(str(path))
        _ok(row is not None)
        return row.area,row.parts,row

    def stat_file(self,context,path):
        if context is not self.ctx: return None
        try:
            area,parts,known=self._route(path)
            with self._open(area,parts) as (row,_):
                _ok(known is None or known==row)
            return row.witness
        except _ERR: return None

    def _content(self,context,expected,maximum):
        _ok(context is self.ctx and type(expected) is e1.FileWitness)
        area,parts,known=self._route(expected.path)
        cap=_PREFMAX if area=="prefs" else _MAX
        _ok(type(maximum) is int and maximum>0 and 0<expected.size<=min(cap,maximum))
        # Verify the path/key/generation before opening a data-capable handle.
        _ok(self.stat_file(context,expected.path)==expected)
        with self._open(area,parts,data=True) as (row,h):
            _ok((known is None or known==row) and row.witness==expected)
            blob=b"".join(_slice(self._w,h,p,min(_PART,expected.size-p))
                          for p in range(0,expected.size,_PART))
        return row,blob

    def read_file(self,context,expected,limit):
        try:
            row,blob=self._content(context,expected,limit); return e1.ReadBlob(row.witness,blob)
        except _ERR: return None

    def canonical_proof(self,context,witness,*,maximum):
        try:
            row,blob=self._content(context,witness,maximum)
            return FileProof(hashlib.sha256(blob).hexdigest(),len(blob),row.physical.key)
        except _ERR: return None

    def subject_for(self,path):
        return next((s for s,r in self._subjects.items() if str(r.witness.path)==str(path)), None)

    def display_request(self,subjects,visible=()):
        """Only the trusted controller selects members of this refresh; new choice invalidates old."""
        from . import ae_effect_display as d
        self._active()
        _ok(type(subjects) is tuple and 0<len(subjects)<=512 and type(visible) is tuple
            and all(type(s) is str and s in self._subjects for s in subjects)
            and all(type(s) is str and s in subjects for s in visible)
            and len(set(subjects))==len(subjects) and len(set(visible))==len(visible))
        self.selected=d.DisplayRequest(self.display_host,self.inventory.revision,uuid4().hex,subjects,visible)
        return self.selected

    @contextmanager
    def begin(self,request):
        from . import ae_effect_display as d
        try:
            self._active();_ok(type(request) is d.DisplayRequest and request is self.selected)
            session=_DisplaySession(self,request,d)
        except (NativeUnavailable,TargetConflict):
            session=None
        # The caller (including emit/cancel) never executes inside the native
        # conversion boundary. A failed scope yields the normal unavailable token.
        if session is None:
            yield None;return
        try: yield session
        finally: session.closed=True

    def __reduce__(self): raise TypeError("local read capability")


class _Range:
    def __init__(self,session,row,h,stamp):
        self._session=session;self._record=row;self._h=h;self.stamp=stamp;self._closed=False

    def unchanged(self):
        try:
            p=self._session._active()
            _ok(not self._closed)
            r=self._record; base,_=p._roots[r.area]
            return _record(p._w,self._h,base,r.area,r.parts,r.parent_ids)==r
        except _ERR: return False

    def read_at(self,offset,length):
        if (type(offset) is not int or type(length) is not int or offset<0 or length<0
                or length>_PART or offset+length>self.stamp.size or not self.unchanged()):
            raise ValueError("unapproved range")
        try:
            result=_slice(self._session.port._w,self._h,offset,length)
        except (NativeUnavailable,TargetConflict):
            # Candidate parsing handles ValueError locally; invalidate the whole
            # epoch as well so earlier saved flags cannot be published as current.
            self._session._stale=True
            raise ValueError("native range unavailable") from None
        if not self.unchanged():
            self._session._stale=True
            raise ValueError("range source changed")
        return result


class _DisplaySession:
    def __init__(self,p,request,d):
        self.port=p;self.request=request;self.types=d;self.closed=False
        self.scope=d.DisplayScope(p.display_host,p.inventory.revision,request.selection_revision,p.ctx.build,
                p._host_state()[0].key,*p.actor,p.ctx.profile_identity,
                _ids(p._w,p._roots["prefs"][1])[0].key,_digest(p.ctx.host_generation,p.ctx.profile_generation))
        self._seen={};self._prefs_checked=False;self._prefs=None;self._stale=False

    def _active(self):
        _ok(not self.closed and not self._stale and self.port.selected is self.request)
        self.port._active()
        return self.port

    def _stamp(self,id,row):
        return self.types.SourceStamp(self.scope,id,"aex" if id is not None else "prefs-effects",
                                      row.physical.key,row.witness.generation,row.witness.size)

    def _current_record(self,id):
        p=self._active()
        if id is None: area,parts,known="prefs",_PREF,None
        else:
            _ok(type(id) is str and id in self.request.subject_ids)
            known=p._subjects[id];area,parts=known.area,known.parts
        with p._open(area,parts) as (row,_):
            _ok((known is None or known==row) and
                0<row.witness.size<=(_PREFMAX if id is None else _MAX))
        return row

    @contextmanager
    def _lease(self,id):
        with ExitStack() as held:
            try:
                r=self._current_record(id)
                row,h=held.enter_context(self.port._open(r.area,r.parts,data=True))
                _ok(row==r)
                stamp=self._stamp(id,row)
            except _ERR:
                # Even a partially acquired data lease is closed before caller code.
                # This also runs its native postconditions, if it had reached enter.
                try: held.close()
                except (NativeUnavailable,TargetConflict): self._stale=True
                lease=None
                if id is None: self._prefs_checked=True;self._prefs=None
            else:
                if id is None: self._prefs_checked=True;self._prefs=stamp
                else: self._seen[id]=stamp
                lease=_Range(self,row,h,stamp)
            if lease is None:
                yield None;return
            try: yield lease
            finally: lease._closed=True
            # On a consumer exception, ExitStack instead propagates that exception
            # into _open while unwinding; do not mistake it for a failed read.
            try: held.close()
            except (NativeUnavailable,TargetConflict):
                self._stale=True
                raise ValueError("read lease invalidated") from None

    def open_prefs(self): return self._lease(None)
    def open_candidate(self,subject_id):
        # None is reserved to the separate scope-derived preferences method.
        if subject_id is None: raise ValueError("invalid candidate")
        return self._lease(subject_id)

    def is_current(self,scope,prefs_stamp):
        try:
            self._active()
            if scope is not self.scope or prefs_stamp!=self._prefs: return False
            if self._prefs_checked:
                try: current=self._stamp(None,self._current_record(None))
                except _ERR: current=None
                if current != self._prefs: return False
            return all(self._stamp(id,self._current_record(id))==stamp for id,stamp in self._seen.items())
        except _ERR: return False


@contextmanager
def open_fixture_port(volume, *, build="26.3"):
    """Read the fixed synthetic host layout ONLY under the PI07 allocator.

    Mock registered executable bytes and Known Folders are intentionally distinct
    from a production issuer. Even a matching live registry value or path cannot
    select a root here. Callers must never substitute an actual user directory.
    """
    _ok(type(volume) is FixtureVolume and build=="26.3")
    volume._check()
    p=_Port();p._thread=threading.get_ident();p._volume=volume;p._w=w=volume._w;p.closed=False;p.actor=_token(w)
    p.host=volume._path/"live";profile=volume._path/"copies";common=volume._path/"vault"
    with ExitStack() as stack:
        add=lambda parent,name,**kw: stack.enter_context(_child(w,parent,name,**kw))
        base=volume._dirs["base"]
        host=add(base,"live",directory=True)
        sf=add(host,"Support Files",directory=True)
        p._exe=add(sf,"AfterFX.exe",data=True)
        p.host_state=p._host_state()
        _ok(p.host_state[-1]==len(FIXTURE_EXE) and _slice(w,p._exe,0,len(FIXTURE_EXE))==FIXTURE_EXE)
        local=add(sf,"Plug-ins",directory=True,listing=True)
        shared=add(base,"vault",directory=True,listing=True)
        prof=add(base,"copies",directory=True)
        appdata=add(prof,"AppData",directory=True)
        roaming=add(appdata,"Roaming",directory=True)
        rpath=profile/"AppData"/"Roaming"
        p._roots={"ae_plugins":(p.host/"Support Files"/"Plug-ins",local),
                 "mediacore":(common,shared),"prefs":(rpath,roaming)}
        p._anchors=tuple((h,_ids(w,h)[0]) for h in (host,sf,local,shared,prof,appdata,roaming))
        p.ctx=e1.LocalContext(p.host,build,p.host_state[0].key,_digest(*p.host_state),p.actor[0],
                              p.actor[0],profile,rpath,_ids(w,prof)[0].key,
                              _digest(_ids(w,prof)[0],_ids(w,roaming)[0],p.actor),common)
        p.prefs_path=rpath.joinpath(*_PREF)
        _,files,complete=p._walk(512)
        p.entries={str(r.witness.path):r for r in files}
        roots={k:inv.ScanRoot(k,path,p.host if k=="ae_plugins" else None)
               for k,(path,h) in p._roots.items() if k!="prefs"}
        entries=tuple(inv.InventoryEntry(roots[r.area],Path(*r.parts),"aex",r.witness.physical_id,
                      "file_id",(),None) for r in files)
        resources=tuple(inv.PhysicalResource(e.physical_id,"file_id",(e.location,)) for e in entries)
        reports=tuple(inv.RootReport(r,"scanned" if complete else "partial") for r in roots.values())
        p.inventory=inv.InventorySnapshot(uuid4().hex,(p.host,),reports,entries,resources,(),False)
        p._subjects={uuid4().hex:r for r in files};p.display_host=uuid4().hex;p.selected=None
        try: yield p
        finally: p.closed=True
