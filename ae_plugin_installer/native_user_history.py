"""H3: explicit, read-only Windows user-history provider. No filesystem writes.

current_user_history() performs no discovery. An explicit history read admits
only the primary, non-elevated interactive shell user's existing direct
LocalAppData SQLite, not a GUI-selected path. No profile enumeration, source
TXT reads, migrations, machine ledger, or ownership grant. Unusual deployments
(redirected LocalAppData, no shell, non-NTFS, unknown DACL) fail closed.
"""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass
from pathlib import Path
import re
import uuid

from . import user_history_store as H, win_targets as nt
from .broker_entry import _dll, _fn

_P=C.c_void_p
_D=W.DWORD
_H=W.HANDLE
_INVALID=_H(-1).value
_PROFILE="5E6C858F-0E22-4760-9AFE-EA3317B67173"

def _ok(condition,code):
    if not condition:raise H.Unavailable(code)

@dataclass(frozen=True)
class _Scope:
    sid:str
    logon:str
    path:Path

def _direct_home(profile,path):
    return (re.fullmatch(r"[A-Za-z]:",profile.drive) is not None
            and profile.is_absolute() and len(profile.parts)>1
            and ".." not in profile.parts and str(path)==str(profile/"AppData"/"Local"))

def _known(token,guid):
    shell=_dll("shell32"); com=_dll("ole32")
    known=_fn(shell,"SHGetKnownFolderPath",C.c_int32,_P,_D,_H,C.POINTER(_P))
    free=_fn(com,"CoTaskMemFree",None,_P)
    buf=(C.c_ubyte*16).from_buffer_copy(uuid.UUID(guid).bytes_le)
    out=_P()
    try:
        # DONT_VERIFY: resolve only. Never ask Shell to create or follow a folder.
        _ok(known(C.byref(buf),0x4000,token,C.byref(out))==0 and out.value,"known_folder_unavailable")
        return Path(C.wstring_at(out))
    finally:
        if out.value:free(out)

def _facts(w,token):
    def info(which):
        size=_D()
        w.tinfo(token,which,None,0,C.byref(size))
        _ok(0<size.value<=65536,"unsupported_token")
        buf=C.create_string_buffer(size.value)
        w.ok(w.tinfo(token,which,buf,len(buf),C.byref(size)),"token details")
        return buf
    def number(which):
        raw=info(which).raw
        _ok(len(raw)==4,"unsupported_token")
        return int.from_bytes(raw,"little")
    _ok(number(8)==1 and number(20)==0 and number(29)==0,"unsupported_token")
    session=number(12)
    stats=info(10).raw # TOKEN_STATISTICS: TokenId, AuthenticationId (two LUIDs).
    _ok(session>0 and len(stats)>=16 and any(stats[8:16]),"noninteractive_token")
    user=info(1);p=W.LPWSTR()
    w.ok(w.sidtext(C.cast(user,C.POINTER(_P))[0],C.byref(p)),"token SID")
    try:sid=p.value
    finally:w.free(C.cast(p,_H))
    _ok(H._USER.fullmatch(sid) is not None,"unsupported_user")
    return sid,session,stats[8:16].hex()

@contextmanager
def _authority(w):
    # No thread impersonation. Compare against the actual interactive shell's
    # primary token AND logon session, not just a user name/environment string.
    k=_dll("kernel32");a=_dll("advapi32");u=_dll("user32")
    thread=_fn(a,"OpenThreadToken",W.BOOL,_H,_D,W.BOOL,C.POINTER(_H))
    shell=_fn(u,"GetShellWindow",_H)
    getpid=_fn(u,"GetWindowThreadProcessId",_D,_H,C.POINTER(_D))
    proc=_fn(k,"OpenProcess",_H,_D,W.BOOL,_D)
    with ExitStack() as stack:
        t=_H()
        if thread(_H(-2),8,True,C.byref(t)):
            w.close(t);raise H.Unavailable("impersonating_thread")
        _ok(C.get_last_error()==1008,"thread_token_unverified")
        hwnd=shell();pid=_D()
        _ok(hwnd and getpid(hwnd,C.byref(pid)) and pid.value,"no_interactive_shell")
        ph=proc(0x1000,False,pid);_ok(ph,"shell_unavailable");stack.callback(w.close,ph)
        def tok(h,access):
            value=_H()
            w.ok(w.tk(h,access,C.byref(value)),"process token")
            stack.callback(w.close,value)
            return value
        this=tok(_H(-1),8|4) # TokenQuery | TokenImpersonate for SHGetKnownFolderPath
        original=tok(ph,8)
        f=_facts(w,this)
        _ok(f==_facts(w,original),"not_original_interactive_user")
        profile=_known(this,_PROFILE);home=_known(this,H.LOCAL_APP_DATA)
        _ok(_direct_home(profile,home),"redirected_profile")
        yield _Scope(f[0],str(f[1])+":"+f[2],home)

def _open_path(w,path,stack,ctl):
    # Only called with the token-proven Known Folder, never a UI path. Every
    # component is opened relative to its retained parent and denies DELETE.
    _ok(path.is_absolute() and re.fullmatch(r"[A-Za-z]:",path.drive)
        and 1<len(path.parts)<=48 and w.drive(path.anchor)==3,"not_a_fixed_local_volume")
    query=_fn(_dll("kernel32"),"QueryDosDeviceW",_D,W.LPCWSTR,W.LPWSTR,_D)
    mapping=C.create_unicode_buffer(1024)
    _ok(query(path.drive,mapping,len(mapping))
        and re.fullmatch(r"\\Device\\HarddiskVolume[0-9]+",mapping.value,re.I),"mapped_volume")
    h=w.create(path.anchor,nt._DIR,7,None,3,0x02200000,None)
    _ok(h not in (None,_INVALID),"volume_unavailable")
    stack.callback(w.close,h)
    fs=C.create_unicode_buffer(32)
    _ok(w.volume(h,None,0,None,None,None,fs,len(fs)) and fs.value=="NTFS"
        and not w.get(h,9,nt._Tag()).attrs&0x400,"not_plain_ntfs")
    for part in path.parts[1:]:
        ctl.check()
        h=w.relative(h,part,kind="dir",access=nt._DIR,share=3)
        stack.callback(w.close,h)
    return h

def _handle_id(w,h):
    ident=w.get(h,18,nt._Id())
    return ident.volume,int.from_bytes(bytes(ident.file),"little")

def _policy(sddl,sid,private):
    # Deliberately strict grammar: unknown/conditional/object ACEs do not get
    # approximated. Untrusted readers also disqualify an app-private object.
    m=re.fullmatch(r"O:([^:()]+)G:[^:()]+D:([A-Z]*)(.*)",sddl)
    _ok(m and m[1]==sid,"wrong_owner")
    ctl=re.fullmatch(r"(P)?(AR)?(AI)?",m[2])
    _ok(ctl is not None and (not private or ctl[1]),"unprotected_acl")
    aces=re.findall(r"\([^()]*\)",m[3])
    _ok(0<len(aces)<=128 and "".join(aces)==m[3],"unrecognized_dacl")
    for ace in aces:
        parts=ace[1:-1].split(";")
        _ok(len(parts)==6,"unsupported_ace")
        kind,flags,rights,object_guid,inherited_guid,trustee=parts
        _ok(kind in ("A","D") and re.fullmatch(r"(?:CI|OI|ID|IO|NP)*",flags)
            and not object_guid and not inherited_guid,"unsupported_ace")
        if kind=="D" or trustee in (sid,"SY","BA","S-1-5-18","S-1-5-32-544"):
            continue
        _ok(not private,"nonprivate_reader")
        readonly=(re.fullmatch(r"(?:FR|FX|GR|GX|RC)+",rights)
                  or (re.fullmatch(r"0x[0-9a-fA-F]{1,8}",rights)
                      and not int(rights,16)&~0xa01200a9))
        _ok(readonly,"untrusted_writer")
    # Conservative superset: only these principals can mutate admitted objects.
    return frozenset((sid,"S-1-5-18","S-1-5-32-544")),bool(ctl[1])

def _node(w,h,path,kind,parent,scope,private):
    basic=w.get(h,0,nt._Basic());st=w.get(h,1,nt._Standard());tag=w.get(h,9,nt._Tag())
    _ok(not st.pending and bool(st.directory)==(kind=="directory") and not tag.tag
        and not basic.attrs & 0x400,"changed_node")
    acl,aclhash=w.descriptor(h);writers,protected=_policy(acl,scope.sid,private)
    if kind=="file":
        # Reuse PI-07's unambiguous default stream and regular-file checks.
        _ok(st.links==1 and 0<st.size<=H.MAX_IMAGE,"unsupported_index")
        w._facts(h)
    node=H.Node(path,_handle_id(w,h),parent,kind,scope.sid,writers,True,True,True,
                protected,st.links,st.size if kind=="file" else 0,(basic.created,basic.written))
    return node,(aclhash,basic.changed,basic.attrs)

class _Watch:
    """Sticky nonrecursive namespace/metadata change signal; never reset."""
    def __init__(self,held_dir,stack):
        k=_dll("kernel32")
        begin=_fn(k,"FindFirstChangeNotificationW",_H,W.LPCWSTR,W.BOOL,_D)
        end=_fn(k,"FindCloseChangeNotification",W.BOOL,_H)
        self.wait=_fn(k,"WaitForSingleObject",_D,_H,_D)
        # Do not resolve a DOS drive letter again. Get the normalized physical
        # volume-GUID spelling of the already pinned directory, not a caller path.
        final=_fn(k,"GetFinalPathNameByHandleW",_D,_H,W.LPWSTR,_D,_D)
        buf=C.create_unicode_buffer(32768)
        size=final(held_dir,buf,len(buf),1) # VOLUME_NAME_GUID, FILE_NAME_NORMALIZED
        prefix=chr(92)*2+"?"+chr(92)+"Volume{"
        _ok(0<size<len(buf) and buf.value.startswith(prefix),"unverified_watch_anchor")
        self.h=begin(buf.value,False,0x11f)
        _ok(self.h not in (None,_INVALID),"unobservable_directory")
        stack.callback(end,self.h)
    def clean(self):return self.wait(self.h,0)==258

def _maybe(w,stack,parent,name,kind):
    h=w.relative(parent,name,kind=kind,access=nt._DIR if kind=="dir" else nt._READ,
                 share=3 if kind=="dir" else 1,missing=True)
    if h is not None:stack.callback(w.close,h)
    return h

def _absent(w,parent,name,kind="file"):
    with ExitStack() as stack:return _maybe(w,stack,parent,name,kind) is None

class _Lease:
    def __init__(self,w,scope,home,role,stack,ctl):
        self.w=w;self.ctl=ctl;self.open=True;self.scope=scope
        self.nodes=[]
        # Home is pinned before the first path-based watch; every ancestor is
        # retained and aliases/reparse were rejected by _open_path.
        self.home=home;self.name=H.NAMES[role]
        def admit(h,path,kind,parent=(),private=False):
            args=(h,path,kind,parent,scope,private)
            value=_node(w,*args);self.nodes.append((args,value))
            return value[0]
        hv=admit(home,scope.path,"directory")
        self.app=_maybe(w,stack,home,H.APP_DIR,"dir")
        self.journal=None  # optional stable, closed TRUNCATE sidecar of this admitted DB
        app_path=scope.path/H.APP_DIR
        if self.app is None:
            self.watch=_Watch(home,stack)
            _ok(_absent(w,home,H.APP_DIR,"dir"),"app_directory_changed")
            av=dv=self.db=None
        else:
            av=admit(self.app,app_path,"directory",hv.identity,True)
            self.watch=_Watch(self.app,stack)
            self.db=_maybe(w,stack,self.app,self.name,"file")
            dv=admit(self.db,app_path/self.name,"file",av.identity,True) if self.db is not None else None
            if role in ("legacy","receipts") and self.db is not None:
                self.journal=_maybe(w,stack,self.app,self.name+"-journal","file")
                if self.journal is not None:
                    _ok(self._clean_journal(),"unverified_history_journal")
        self.evidence=H.Evidence(role,H.User(scope.sid,scope.sid,scope.logon,False,False,
            H.LOCAL_APP_DATA,scope.path,hv.identity),hv,av,dv,True,True,None,None,None)

    def _clean_journal(self):
        # The READ-only sharing on this exact handle excludes an active SQLite
        # writer or replacement for the life of this read. Never replay a journal.
        if self.journal is None:return False
        facts=self.w._facts(self.journal)
        return bool(facts[0]==0 and self.w.security_matches(facts[6],self.scope.sid))

    def unchanged(self,expected):
        if not self.open or expected is not self.evidence:return False
        self.ctl.check()
        with _authority(self.w) as current:
            if current!=self.scope:return False
        if not self.watch.clean():return False
        if any(_node(self.w,*args)!=value for args,value in self.nodes):return False
        if self.app is None:
            clear=_absent(self.w,self.home,H.APP_DIR,"dir")
        else:
            clear=(self.db is not None or _absent(self.w,self.app,self.name))
            clear=clear and all(_absent(self.w,self.app,self.name+suffix)
                                for suffix in ("-wal","-shm"))
            clear=clear and (self._clean_journal() if self.journal is not None else
                             _absent(self.w,self.app,self.name+"-journal"))
        return clear and self.watch.clean()

    def db_bytes(self,limit):
        _ok(self.open and self.db is not None and self.unchanged(self.evidence),"unavailable_index")
        n=self.evidence.database.size
        _ok(type(limit) is int and 0<n<=limit<=H.MAX_IMAGE,"read_limit")
        self.w.ok(self.w.seek(self.db,0,None,0),"rewind")
        out=bytearray();buf=C.create_string_buffer(64*1024);got=_D()
        while len(out)<n:
            self.ctl.check();want=min(len(buf),n-len(out))
            self.w.ok(self.w.read(self.db,buf,want,C.byref(got),None),"read index")
            _ok(got.value==want,"short_read");out.extend(buf.raw[:want])
        _ok(self.unchanged(self.evidence),"index_changed")
        return bytes(out)

    def source_file(self):raise H.Unavailable("native_import_not_connected")
    def publish_legacy(self,*_):raise H.Unavailable("native_import_not_connected")

class _NativeReadPort:
    @contextmanager
    def pin(self,kind,slot,control):
        _ok(type(kind) is str and kind in ("legacy","receipts") and slot is None,
            "native_import_not_connected")
        control.check()
        w=nt._Windows()
        with ExitStack() as stack:
            scope=stack.enter_context(_authority(w))
            home=_open_path(w,scope.path,stack,control)
            lease=_Lease(w,scope,home,kind,stack,control)
            try:
                _ok(lease.unchanged(lease.evidence),"scope_or_index_changed")
                yield lease
            finally:lease.open=False

def current_user_history():
    """Lazy native read port; no file/registry/known-folder access at construction."""
    return H.UserHistory(_NativeReadPort())
