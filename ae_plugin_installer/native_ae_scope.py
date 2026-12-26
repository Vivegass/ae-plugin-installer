"""W0c: explicit, read-only Windows admission for saved AE preferences (26.3.x).

The UI supplies an internal inventory snapshot and opaque row/host selectors, not
paths to open. Only 64-bit HKLM registration, process-token Known Folders, and
pinned local NTFS objects supply paths/identity. No scanning other profiles, no
LoadLibrary on Adobe code, no mutation and no automatic start-up/monitor.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass
from pathlib import Path
import re
import struct
import threading
from uuid import UUID

from . import ae_effect_display as d, ae_effect_reader as e1, inventory as inv
from . import native_ae_read as r
from .ui_preview import subject_id
from .win_targets import _Windows, _Standard, _Tag, NativeUnavailable, TargetConflict


@dataclass(frozen=True)
class Admission:
    port: object | None
    reason: str
    skipped: tuple[tuple[str, str], ...] = ()
    prefs_status: str = "not_requested"


@dataclass(frozen=True)
class _Known:
    profile: Path
    roaming: Path
    program: Path


@dataclass(frozen=True)
class _Registration:
    host: Path
    local: Path | None | bool   # False denotes a present but invalid value.
    shared: Path | None | bool


class _Refusal(Exception):
    pass


def _need(condition, reason):
    if not condition:
        raise _Refusal(reason)


def registered_host_id(host):
    """For an existing host in InventorySnapshot.ae_hosts. Never grants access."""
    return "host-"+r._digest("registered-ae-v1", str(host).casefold())


def _plain(raw):
    """Registry/Shell string to a strict local absolute Windows path, no expansion."""
    if type(raw) is not str or len(raw)>1024:
        return None
    raw=raw.rstrip("\\")
    if not re.fullmatch(r"[a-zA-Z]:\\.+",raw):
        return None
    p=Path(raw)
    if str(p)!=raw or len(p.parts)>32 or not all(r._component(c) for c in p.parts[1:]):
        return None
    return p


def _fn(dll,name,restype,*argtypes):
    f=getattr(dll,name)
    f.argtypes=list(argtypes)
    f.restype=restype
    return f


def _known_context(w):
    # Process token is also checked against the effective thread by r._token().
    r._token(w)
    shell=C.WinDLL("shell32",use_last_error=True,winmode=0x800)
    userenv=C.WinDLL("userenv",use_last_error=True,winmode=0x800)
    ole=C.WinDLL("ole32",winmode=0x800)
    known=_fn(shell,"SHGetKnownFolderPath",C.c_int32,C.c_void_p,W.DWORD,W.HANDLE,C.POINTER(W.LPWSTR))
    release=_fn(ole,"CoTaskMemFree",None,C.c_void_p)
    profile_dir=_fn(userenv,"GetUserProfileDirectoryW",W.BOOL,W.HANDLE,W.LPWSTR,C.POINTER(W.DWORD))
    token=W.HANDLE()
    w.ok(w.tk(W.HANDLE(-1),0x0a,C.byref(token)),"current profile token")
    try:
        def folder(guid):
            ident=C.create_string_buffer(UUID(guid).bytes_le)
            value=W.LPWSTR()
            try:
                # DONT_VERIFY: request the location but don't create, probe or
                # follow it. Independent handle traversal performs validation.
                _need(known(ident,0x4000,token,C.byref(value))==0 and value,"unverified_profile")
                p=_plain(value.value)
                _need(p is not None,"unverified_profile")
                return p
            finally:
                if value: release(C.cast(value,C.c_void_p))
        profile=folder("5E6C858F-0E22-4760-9AFE-EA3317B67173")
        roaming=folder("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D")
        pf=folder("6D809377-6AF0-444B-8957-A3773F02200E")
        buf=C.create_unicode_buffer(32768);n=W.DWORD(len(buf))
        _need(profile_dir(token,buf,C.byref(n)) and str(profile)==buf.value,"unverified_profile")
        _need(str(roaming)==str(profile/"AppData"/"Roaming"),"unverified_profile")
        return _Known(profile,roaming,pf)
    finally:
        w.close(token)


def _machine_records():
    """Only native HKLM; missing/malformed version keys never confer authority.

    Adobe SDK: SOFTWARE/Adobe/After Effects/[version]/{PluginInstallPath,
    CommonPluginInstallPath}. App Paths default value may register the exe alone.
    No HKCU, environment expansion, shell commands or arbitrary subkey enumeration.
    """
    import winreg as reg
    flags=reg.KEY_READ|reg.KEY_WOW64_64KEY
    def val(h,key):
        try: raw,kind=reg.QueryValueEx(h,key)
        except FileNotFoundError: return None
        if kind!=reg.REG_SZ: return False
        return _plain(raw) or False
    items=[]
    try:
        with reg.OpenKey(reg.HKEY_LOCAL_MACHINE,r"SOFTWARE\Adobe\After Effects",0,flags) as parent:
            count=reg.QueryInfoKey(parent)[0]
            _need(count<=128,"ambiguous_registration")
            for idx in range(count):
                key=reg.EnumKey(parent,idx)
                if not re.fullmatch(r"26(?:\.[0-9]{1,4}){0,3}",key):
                    continue
                try:
                    with reg.OpenKey(parent,key,0,flags) as child:
                        local=val(child,"PluginInstallPath")
                        shared=val(child,"CommonPluginInstallPath")
                        install=val(child,"InstallPath")
                except FileNotFoundError:continue
                host=None
                if isinstance(local,Path) and local.parts[-2:]==("Support Files","Plug-ins"):
                    host=local.parent.parent
                if isinstance(install,Path):
                    install=install.parent if install.name=="Support Files" else install
                    if host is not None and host!=install:
                        # Two host assertions disagree; never pick a winner.
                        items.extend((_Registration(host,False,False),_Registration(install,False,False)))
                        continue
                    host=install
                if host:
                    items.append(_Registration(host,local,shared))
    except FileNotFoundError:pass
    try:
        with reg.OpenKey(reg.HKEY_LOCAL_MACHINE,
                         r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\AfterFX.exe",0,flags) as k:
            exe=val(k,"")
            if isinstance(exe,Path) and exe.parts[-2:]==("Support Files","AfterFX.exe"):
                items.append(_Registration(exe.parent.parent,None,None))
    except FileNotFoundError:pass
    return tuple(items)


def _version(w,h):
    """Read VS_FIXEDFILEINFO from the pinned EXE itself. No image entry point."""
    _need(0<w.get(h,1,_Standard()).size<=512*1024*1024,"unverified_host_version")
    try:
        dll=C.WinDLL("version",use_last_error=True,winmode=0x800)
        byhandle=_fn(dll,"GetFileVersionInfoByHandle",W.BOOL,W.DWORD,W.HANDLE,
                     C.POINTER(C.c_void_p),C.POINTER(W.DWORD))
        query=_fn(dll,"VerQueryValueW",W.BOOL,C.c_void_p,W.LPCWSTR,C.POINTER(C.c_void_p),C.POINTER(W.UINT))
    except (AttributeError,OSError) as exc:raise _Refusal("unverified_host_version") from exc
    p=C.c_void_p();n=W.DWORD()
    try:
        _need(byhandle(2,h,C.byref(p),C.byref(n)) and p.value and 52<=n.value<=4*1024*1024,
              "unverified_host_version")
        ptr=C.c_void_p();size=W.UINT()
        _need(query(p,"\\",C.byref(ptr),C.byref(size)) and size.value==52 and ptr.value and
              p.value<=ptr.value<=p.value+n.value-52,"unverified_host_version")
        fields=struct.unpack("<13I",C.string_at(ptr,52))
        _need(fields[0]==0xfeef04bd and fields[1]==0x10000 and fields[9]==1,"unverified_host_version")
        ms,ls=fields[2:4]
        version=(ms>>16,ms&65535,ls>>16,ls&65535)
        _need(version[:2]==(26,3),"unsupported_host_build")
        return ".".join(map(str,version))
    finally:
        if p.value: w.free(p)


class _Pins:
    """Retained handle chain from the verified NT device root, not Path.resolve()."""
    def __init__(self,w,stack):
        self.w=w;self.stack=stack;self.cache={};self.devices={};self.closed=False
        kernel=C.WinDLL("kernel32",use_last_error=True,winmode=0x800)
        self._dos=_fn(kernel,"QueryDosDeviceW",W.DWORD,W.LPCWSTR,W.LPWSTR,W.DWORD)
        self._final=_fn(kernel,"GetFinalPathNameByHandleW",W.DWORD,W.HANDLE,W.LPWSTR,W.DWORD,W.DWORD)
    def _device(self,drive):
        b=C.create_unicode_buffer(2048)
        return b.value if self._dos(drive,b,len(b)) else None
    def _check(self):
        r._ok(not self.closed and all(self._device(k)==v for k,v in self.devices.items()))
    def dir(self,path):
        _need(type(path) is type(Path()) and _plain(str(path))==path,"unverified_local_path")
        key=str(path)
        if key in self.cache:return self.cache[key]
        anchor=path.anchor;w=self.w
        if anchor not in self.cache:
            dev=self._device(path.drive)
            _need(dev is not None and re.fullmatch(r"\\Device\\HarddiskVolume[0-9]+",dev,re.I)
                  and w.drive(anchor)==3,"unverified_local_volume")
            root=w.create(anchor,0x1000a0,7,None,3,0x02200000,None)
            _need(root not in (None,W.HANDLE(-1).value),"unverified_local_volume")
            self.stack.callback(w.close,root)
            b=C.create_unicode_buffer(1024)
            count=self._final(root,b,len(b),2)  # VOLUME_NAME_NT
            _need(0<count<len(b) and b.value.rstrip("\\")==dev and self._device(path.drive)==dev,
                  "unverified_local_volume")
            fs=C.create_unicode_buffer(32)
            _need(w.volume(root,None,0,None,None,None,fs,len(fs)) and fs.value=="NTFS"
                  and not w.get(root,9,_Tag()).attrs&0x400,"unverified_local_volume")
            self.devices[path.drive]=dev
            self.cache[anchor]=root
        here=Path(anchor);h=self.cache[anchor]
        for c in path.parts[1:]:
            here=here/c;key=str(here)
            if key not in self.cache:self.cache[key]=self.stack.enter_context(r._child(w,h,c,directory=True))
            h=self.cache[key]
        return h


@contextmanager
def _none():
    yield None


class _Session(r._DisplaySession):
    def _current_record(self,subject):
        if subject is not None:return super()._current_record(subject)
        bound=self.port._bound_prefs
        r._ok(bound is not None)
        current=super()._current_record(None)
        r._ok(current==bound)
        return current

    def is_current(self,scope,prefs_stamp):
        # Recheck OS namespace/registration at batch publication, not per 64KiB
        # range. No previous session can grant access after profile/host changes.
        if not self.port._authority_current():
            return False
        if self.port._bound_prefs is not None and self._prefs is None:
            try: self._current_record(None)
            except (NativeUnavailable,TargetConflict,OSError): return False
        return super().is_current(scope,prefs_stamp)

    def open_candidate(self,subject_id):
        # Non-AEX, disappeared, ambiguous and unregistered subjects are
        # display-only UNKNOWN. Never map them to the prefs route or a raw path.
        if type(subject_id) is not str or subject_id not in self.port._subjects:return _none()
        return super().open_candidate(subject_id)


class _View:
    def __init__(self,p): self.__p=p
    @contextmanager
    def begin(self,request):
        p=self.__p
        session=None
        if request is p.selected and not p.closed and p._authority_current():
            try:
                p._active();session=_Session(p,request,d)
            except (NativeUnavailable,TargetConflict,OSError):pass
        if session is None:yield None;return
        try:yield session
        finally:session.closed=True


def _prepare(snapshot,req,stack):
    _need(type(snapshot) is inv.InventorySnapshot and not snapshot.cancelled and
          d._valid_request(req) and req.inventory_revision==snapshot.revision and
          len(req.subject_ids)<=512 and len(snapshot.entries)<=65536 and len(snapshot.resources)<=65536 and
          len(snapshot.ae_hosts)<=128,"invalid_request")
    hosts=[h for h in snapshot.ae_hosts if registered_host_id(h)==req.host_id]
    _need(len(hosts)==1,"unrecognized_host")
    host=hosts[0]
    _need(_plain(str(host))==host,"unrecognized_host")
    w=_Windows();actor=r._token(w)
    known=_known_context(w)
    _need(str(known.roaming)==str(known.profile/"AppData"/"Roaming"),"unverified_profile")
    # Only the standard AE 2026 distribution has an established _PREF namespace.
    # A registered Beta or a parallel renamed install can share both the same
    # AfterFX FileVersion and MediaCore AEX. Neither proves which prefs it uses.
    _need(str(host.parent)==str(known.program/"Adobe"),"unsupported_install_location")
    _need(host.name=="Adobe After Effects 2026","unsupported_host_edition")
    def registered():
        return tuple(sorted({(str(x.host),str(x.local),str(x.shared)) for x in _machine_records() if str(x.host)==str(host)}))
    registrations=[item for item in _machine_records() if str(item.host)==str(host)]
    _need(registrations,"unregistered_host")
    _need(not any(rec.local is False and rec.shared is False for rec in registrations),"ambiguous_registration")
    baseline=tuple(sorted({(str(x.host),str(x.local),str(x.shared)) for x in registrations}))
    def authority_current():
        try:
            return (threading.get_ident()==p._thread and r._token(w)==actor and
                    _known_context(w)==known and registered()==baseline)
        except (NativeUnavailable,TargetConflict,OSError,_Refusal):
            return False
    pins=_Pins(w,stack)
    stack.callback(setattr,pins,"closed",True)
    p=r._Port();p._volume=pins;p._thread=threading.get_ident();p._w=w;p.closed=False;p.actor=actor
    p._authority_current=authority_current
    stack.callback(setattr,p,"closed",True)
    p.host=host
    try:
        sf=pins.dir(host/"Support Files")
        p._exe=stack.enter_context(r._child(w,sf,"AfterFX.exe",data=True))
        r._stream_ok(w,p._exe)
        p.host_state=p._host_state()
        build=_version(w,p._exe)
        _need(p._host_state()==p.host_state,"unverified_host_version")
    except (NativeUnavailable,TargetConflict,OSError) as exc:raise _Refusal("unverified_host") from exc
    try:
        prof=pins.dir(known.profile);roaming=pins.dir(known.roaming)
    except (NativeUnavailable,TargetConflict,OSError,_Refusal) as exc:raise _Refusal("unverified_profile") from exc
    local=host/"Support Files"/"Plug-ins"
    common=known.program/"Adobe"/"Common"/"Plug-ins"/"7.0"/"MediaCore"
    p._roots={"prefs":(known.roaming,roaming)}
    p.inventory=snapshot;p.display_host=req.host_id;p.selected=req
    p._subjects={};p.entries={};p.prefs_path=known.roaming.joinpath(*r._PREF)
    p.ctx=e1.LocalContext(host,build,p.host_state[0].key,r._digest(*p.host_state,build),actor[0],actor[0],
                          known.profile,known.roaming,r._ids(w,prof)[0].key,
                          r._digest(r._ids(w,prof)[0],r._ids(w,roaming)[0],actor),common)
    # Scope membership starts from exact *registered* roots only. A bad or
    # unavailable shared root does not revoke metadata observations in AE-local.
    for area,path,field in (("ae_plugins",local,"local"),("mediacore",common,"shared")):
        if any(getattr(ref,field) is not None and str(getattr(ref,field))!=str(path) for ref in registrations):
            continue
        try:p._roots[area]=(path,pins.dir(path))
        except (NativeUnavailable,TargetConflict,OSError,_Refusal):pass
    p._anchors=tuple((h,r._ids(w,h)[0]) for h in pins.cache.values())
    p._active()
    wanted=frozenset(req.subject_ids)
    rows={}; duplicates=set()
    for entry in snapshot.entries:
        if entry.kind!="aex":continue
        token=subject_id(entry)
        if token not in wanted:continue
        if token in rows:duplicates.add(token)
        rows[token]=entry
    resources={}
    for res in snapshot.resources:
        if res.id in resources: resources[res.id]=None
        else: resources[res.id]=res
    skipped=[]
    for token in req.subject_ids:
        entry=rows.get(token)
        reason="unverified_inventory_row"
        if entry is not None and token not in duplicates and entry.kind=="aex" and entry.identity_kind=="file_id":
            root=entry.root;area=root.kind;rel=entry.relative;res=resources.get(entry.physical_id)
            if area not in p._roots or area=="prefs":reason="unverified_plugin_root"
            elif (str(root.path)==str(p._roots[area][0]) and
                  (root.host is None if area=="mediacore" else str(root.host)==str(host)) and
                  not rel.anchor and 0<len(rel.parts)<=17 and all(r._component(c) for c in rel.parts)
                  and rel.suffix.lower()==".aex" and res is not None and res.identity_kind=="file_id"
                  and len(res.locations)==1 and str(res.locations[0])==str(entry.location)):
                try:
                    with p._open(area,rel.parts) as (row,_):
                        r._ok(row.witness.physical_id==entry.physical_id)
                    p._subjects[token]=row;p.entries[str(row.witness.path)]=row
                    continue
                except (NativeUnavailable,TargetConflict,OSError):
                    reason="changed_or_unavailable_candidate"
        skipped.append((token,reason))
    if not p._subjects:return Admission(None,"no_verified_candidates",tuple(skipped))
    # Pin the exact prefs leaf + its directory chain for this refresh, *after*
    # at least one AEX has passed metadata binding. No data-capable prefs handle
    # until inspect_selected; a missing/locked file cannot be silently replaced
    # by a newly discovered one. Other admitted rows still get static identities.
    p._bound_prefs=None
    try:
        chain=[r._ids(w,roaming)[0]];here=known.roaming;parent=roaming
        for c in r._PREF[:-1]:
            here=here/c;parent=pins.dir(here);chain.append(r._ids(w,parent)[0])
        held=stack.enter_context(r._child(w,parent,r._PREF[-1]))
        record=r._record(w,held,known.roaming,"prefs",r._PREF,tuple(chain))
        if 0<record.witness.size<=r._PREFMAX:p._bound_prefs=record
    except (NativeUnavailable,TargetConflict,OSError,_Refusal):pass
    p._active()
    _need(authority_current(),"changed_registration_or_profile")
    return Admission(_View(p),"partial" if skipped or p._bound_prefs is None else "ready",
                     tuple(skipped),"pinned" if p._bound_prefs else "prefs_unavailable")


@contextmanager
def open_registered_display(snapshot, request):
    """One explicit refresh, used and closed on the same worker thread.

    The port exists only for this exact DisplayRequest and scope. No prefs/AEX
    content is read by admission. Call display.inspect_selected inside the with.
    A failed/nonmatching row is UNKNOWN, no stale saved flags and no write access.
    """
    with ExitStack() as stack:
        try:result=_prepare(snapshot,request,stack)
        except _Refusal as exc:result=Admission(None,exc.args[0])
        except (NativeUnavailable,TargetConflict,OSError):result=Admission(None,"native_scope_unavailable")
        if result.port is None:stack.close()
        yield result
