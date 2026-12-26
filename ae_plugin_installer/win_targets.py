"""PI-07: disposable non-elevated Windows x64 fixture volume. NO production factory.

The only accepted names are minted by this allocator inside freshly created directories.
No arbitrary root/path constructor, network volume, unpickling, AE discovery, or UAC.
"""
from __future__ import annotations

from contextlib import contextmanager
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass
import hashlib
import io
import os
from pathlib import Path
from contextlib import ExitStack
import re
import uuid
import unicodedata

from .receipts import FileProof


class NativeUnavailable(RuntimeError):
    """No supported handle-based operation. Never retry by pathname."""


class TargetConflict(RuntimeError):
    pass


def _check(test, reason):
    if not test:
        raise TargetConflict(reason)


class _Local:
    def __reduce__(self):
        raise TypeError("an in-process fixture capability cannot be serialized")


class FixtureFile(_Local):
    """Identity-based capability. A look-alike never belongs to the allocator."""


class _Unicode(C.Structure):
    _fields_ = [('size', W.USHORT), ('max', W.USHORT), ('buffer', W.LPWSTR)]


class _Attrs(C.Structure):
    _fields_ = [('size', W.ULONG), ('root', W.HANDLE), ('name', C.POINTER(_Unicode)),
                ('flags', W.ULONG), ('sd', C.c_void_p), ('quality', C.c_void_p)]


class _IO(C.Structure):
    _fields_ = [('status', C.c_void_p), ('information', C.c_size_t)]


class _Rename(C.Structure):
    _fields_ = [('replace', W.DWORD), ('parent', W.HANDLE), ('size', W.DWORD), ('name', W.WCHAR * 1)]


class _Basic(C.Structure):
    _fields_ = [(k, C.c_int64) for k in ('created','accessed','written','changed')] + [('attrs',W.DWORD)]


class _Standard(C.Structure):
    _fields_ = [('allocated',C.c_int64),('size',C.c_int64),('links',W.DWORD),
                ('pending',C.c_ubyte),('directory',C.c_ubyte)]


class _Id(C.Structure):
    _fields_ = [('volume', C.c_uint64),('file', C.c_ubyte*16)]


class _Tag(C.Structure):
    _fields_ = [('attrs', W.DWORD), ('tag', W.DWORD)]


@dataclass(frozen=True)
class NativeState:
    proof: FileProof
    security: str
    created: int
    written: int
    attrs: int
    descriptor: str  # canonical SDDL owner/group/DACL; never includes unqueried SACL


_READ = 0x1 | 0x80 | 0x20000 | 0x100000
_EDIT = _READ | 0x10000 | 0x2 | 0x100
_DIR = 0x20 | 0x80 | 0x100000 | 0x20000  # traverse/read attributes/synchronize; no DELETE
_LIMIT = 256 * 1024 * 1024  # per ordinary AEX; never a whole-file allocation
_PARSER_LIMIT = 64 * 1024 * 1024  # independent hard ceiling; callers may impose a lower bound
_CHUNK = 256 * 1024
_RESERVE = 32 * 1024 * 1024  # leave headroom for journals; quota checked on bound volume
_POLICIES = ('owner','owner-system-read')


def _basename(name):
    """Conservative one-component subset; refuse aliases rather than normalize them."""
    _check(isinstance(name,str) and bool(name) and name[0] not in ' .' and name[-1] not in ' .'
           and unicodedata.normalize('NFKC',name)==name
           and all(c in ' ._+-()[]' or unicodedata.category(c)[0] in 'LNM' for c in name),
           'unsupported Windows basename')
    raw=name.encode('utf-16-le')
    _check(0<len(raw)<=510 and not re.fullmatch(r'CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|CLOCK\$|COM[0-9]|LPT[0-9]',
           name.split('.')[0].rstrip(' ').upper()),'reserved or oversized Windows basename')
    return raw


class _FullSize(C.Structure):
    _fields_=[('total',C.c_int64),('caller',C.c_int64),('actual',C.c_int64),('sectors',W.DWORD),('sector',W.DWORD)]


class _Windows:
    def __init__(self):
        if os.name != 'nt' or C.sizeof(C.c_void_p)!=8:
            raise NativeUnavailable("fixture requires 64-bit Windows")
        k=C.WinDLL('kernel32',use_last_error=True)
        a=C.WinDLL('advapi32',use_last_error=True)
        n=C.WinDLL('ntdll',use_last_error=True)
        def fn(d,name,result,*args):
            f=getattr(d,name); f.restype=result; f.argtypes=list(args); return f
        h=W.HANDLE; d=W.DWORD; p=C.c_void_p; b=W.BOOL
        self.close=fn(k,'CloseHandle',b,h)
        self.create=fn(k,'CreateFileW',h,W.LPCWSTR,d,d,p,d,d,h)
        self.drive=fn(k,'GetDriveTypeW',W.UINT,W.LPCWSTR)
        self.volume=fn(k,'GetVolumeInformationByHandleW',b,h,W.LPWSTR,d,p,p,p,W.LPWSTR,d)
        self.ntopen=fn(n,'NtCreateFile',C.c_int32,C.POINTER(h),d,C.POINTER(_Attrs),C.POINTER(_IO),
                       p,d,d,d,d,p,d)
        self.ntset=fn(n,'NtSetInformationFile',C.c_int32,h,C.POINTER(_IO),p,d,C.c_int)
        self.ntvolume=fn(n,'NtQueryVolumeInformationFile',C.c_int32,h,C.POINTER(_IO),p,d,C.c_int)
        self.make_sd=fn(a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',b,W.LPCWSTR,d,C.POINTER(p),p)
        self.to_sddl=fn(a,'ConvertSecurityDescriptorToStringSecurityDescriptorW',b,p,d,d,C.POINTER(W.LPWSTR),p)
        self.info=fn(k,'GetFileInformationByHandleEx',b,h,C.c_int,p,d)
        self.setinfo=fn(k,'SetFileInformationByHandle',b,h,C.c_int,p,d)
        self.flush=fn(k,'FlushFileBuffers',b,h)
        self.read=fn(k,'ReadFile',b,h,p,d,C.POINTER(d),p)
        self.write=fn(k,'WriteFile',b,h,p,d,C.POINTER(d),p)
        self.seek=fn(k,'SetFilePointerEx',b,h,C.c_int64,p,d)
        self.eof=fn(k,'SetEndOfFile',b,h)
        self.times=fn(k,'SetFileTime',b,h,p,p,p)
        self.sec=fn(a,'GetKernelObjectSecurity',b,h,d,p,d,C.POINTER(d))
        self.tk=fn(a,'OpenProcessToken',b,h,d,C.POINTER(h))
        self.tinfo=fn(a,'GetTokenInformation',b,h,C.c_int,p,d,C.POINTER(d))
        self.sidtext=fn(a,'ConvertSidToStringSidW',b,p,C.POINTER(W.LPWSTR))
        self.free=fn(k,'LocalFree',h,h)

    def ok(self,success,what):
        if not success:
            raise NativeUnavailable(f"{what}: WinError {C.get_last_error()}")

    def principal(self):
        token=W.HANDLE(); self.ok(self.tk(W.HANDLE(-1),8,C.byref(token)),'process token')
        try:
            n=W.DWORD(); elev=W.DWORD()
            self.ok(self.tinfo(token,20,C.byref(elev),4,C.byref(n)),'token elevation')
            _check(not elev.value,'elevated process refused')
            self.tinfo(token,1,None,0,C.byref(n))
            _check(0<n.value<=65536,'unexpected token info size')
            buf=C.create_string_buffer(n.value)
            self.ok(self.tinfo(token,1,buf,n,C.byref(n)),'token user')
            text=W.LPWSTR(); self.ok(self.sidtext(C.cast(buf,C.POINTER(C.c_void_p))[0],C.byref(text)),'SID')
            try: return text.value
            finally: self.free(C.cast(text,W.HANDLE))
        finally: self.close(token)

    def _dacl(self,sid,*,directory=False,policy='owner'):
        _check(policy in _POLICIES,'unsupported source security/audit policy')
        return 'D:P(A;'+('OICI' if directory else '')+';FA;;;'+sid+')'+(
            '(A;;FR;;;SY)' if policy=='owner-system-read' else '')

    def descriptor(self,h):
        n=W.DWORD(); self.sec(h,7,None,0,C.byref(n))
        _check(0<n.value<=65536,'unavailable owner/group/DACL')
        sd=C.create_string_buffer(n.value)
        self.ok(self.sec(h,7,sd,len(sd),C.byref(n)),'owner/group/DACL')
        text=W.LPWSTR()
        self.ok(self.to_sddl(sd,1,7,C.byref(text),None),'convert bounded owner/group/DACL')
        try: return text.value,hashlib.sha256(sd.raw[:n.value]).hexdigest()
        finally: self.free(C.cast(text,W.HANDLE))

    def security_matches(self,sddl,sid,*,directory=False,policy='owner'):
        # Synthetic sources are minted only with these two exact allowlists.
        # SYSTEM may READ a specimen; no second writer survives its quarantine.
        prefix,sep,actual=sddl.partition('D:')
        return bool(sep and prefix.startswith('O:'+sid+'G:') and prefix.partition('G:')[2]
                    and 'D:'+actual==self._dacl(sid,directory=directory,policy=policy))

    def available(self,h):
        out=_FullSize(); ios=_IO()
        status=self.ntvolume(h,C.byref(ios),C.byref(out),C.sizeof(out),7)
        _check(status==0 and ios.information==C.sizeof(out) and 0<=out.caller<=out.total
               and 0<=out.actual<=out.total and 0<out.sectors<=65536 and 0<out.sector<=65536,
               'unavailable or inconsistent native quota/free space')
        return min(out.caller,out.actual)*out.sectors*out.sector

    def relative(self,parent,name,*,kind='file',create=False,access=_READ,share=7,missing=False,policy='owner'):
        raw=_basename(name); data=C.create_string_buffer(raw+b'\0\0')
        u=_Unicode(len(raw),len(raw)+2,C.cast(data,W.LPWSTR))
        sd=C.c_void_p()
        if create:
            sid=self.principal()
            self.ok(self.make_sd('O:'+sid+self._dacl(sid,directory=kind=='dir',policy=policy),
                    1,C.byref(sd),None),'create private fixture descriptor')
        # Open case-insensitively to reject create collisions, then require EXACT
        # on-disk spelling. Never ask the filesystem to normalize caller input.
        at=_Attrs(C.sizeof(_Attrs),parent,C.pointer(u),0x40,sd,None)
        io=_IO(); out=W.HANDLE()
        opts=(1 if create and kind=='dir' else 0x200000) | 0x20
        try:
            status=self.ntopen(C.byref(out),access,C.byref(at),C.byref(io),None,0,
                               share,2 if create else 1,opts,None,0)
        finally:
            if sd: self.free(sd)
        if status<0:
            code=status & 0xffffffff
            if missing and code==0xc0000034: return None
            if code in (0xc0000035,0xc0000043,0xc0000056):
                raise TargetConflict(f'fixture open conflict: {code:08x}')
            raise NativeUnavailable(f'NtCreateFile: {code:08x}')
        try:
            st=self.get(out,1,_Standard()); tag=self.get(out,9,_Tag())
            _check(not tag.attrs&0x400 and not tag.tag and not st.pending and
                   bool(st.directory)==(kind=='dir') and (kind=='dir' or st.links==1),
                   'reparse, hardlink, pending deletion or wrong type')
            buffer=C.create_string_buffer(65540)
            self.ok(self.info(out,2,buffer,len(buffer)),'exact open name')
            n=int.from_bytes(buffer.raw[:4],'little')
            _check(0<n<=len(buffer)-4 and n%2==0 and buffer.raw[4:4+n].decode('utf-16-le').rsplit(chr(92),1)[-1]==name,
                   'case, alias or namespace mismatch')
            if kind=='dir':
                flags=W.DWORD()
                self.ok(self.info(out,23,C.byref(flags),4),'directory case policy')
                _check(flags.value==0,'case-sensitive or unsupported fixture directory')
            if create:
                _check(self.security_matches(self.descriptor(out)[0],sid,directory=kind=='dir',policy=policy),
                       'new fixture descriptor differs from the intended protected DACL')
            return out
        except BaseException:
            self.close(out); raise

    def get(self,h,typ,obj):
        self.ok(self.info(h,typ,C.byref(obj),C.sizeof(obj)),f'handle info {typ}')
        return obj

    def identity(self,h):
        fid=self.get(h,18,_Id())
        _check(any(fid.file) and fid.volume,'empty physical identity')
        return f'win:{fid.volume:x}:{bytes(fid.file).hex()}'

    def _facts(self,h):
        st=self.get(h,1,_Standard()); basic=self.get(h,0,_Basic()); tag=self.get(h,9,_Tag())
        _check(not st.directory and not st.pending and st.links==1 and 0<=st.size<=_LIMIT and
               not tag.tag and not basic.attrs & ~(0x20|0x80), 'unsupported fixture file/attributes')
        streams=C.create_string_buffer(4096)
        self.ok(self.info(h,7,streams,len(streams)),'stream enumeration')
        raw=streams.raw
        length=int.from_bytes(raw[4:8],'little')
        _check(raw[:4]==bytes(4) and length==14 and raw[24:38].decode('utf-16-le')=='::$DATA',
               'alternate or unconfirmed streams')
        sddl,sd_hash=self.descriptor(h)
        return st.size,self.identity(h),sd_hash,basic.created,basic.written,basic.attrs,sddl

    def _stream(self,h,size,dst=None,*,capture=None):
        self.ok(self.seek(h,0,None,0),'seek source')
        if dst:
            _check(self.available(dst)>=size+_RESERVE,'insufficient free space beyond reserve')
            self.ok(self.seek(dst,0,None,0),'seek independent copy')
        buf=C.create_string_buffer(_CHUNK); got=W.DWORD(); wrote=W.DWORD()
        digest=hashlib.sha256(); remaining=size
        while remaining:
            ask=min(_CHUNK,remaining)
            self.ok(self.read(h,buf,ask,C.byref(got),None),'read bounded source block')
            _check(got.value==ask,'short source block')
            block=memoryview(buf).cast('B')[:ask]
            digest.update(block)
            if capture is not None: capture.write(block)
            if dst:
                _check(self.available(dst)>=ask+_RESERVE,'free space fell below reserve')
                self.ok(self.write(dst,buf,ask,C.byref(wrote),None),'write bounded independent block')
                _check(wrote.value==ask,'incomplete backup block')
            remaining-=ask
        self.ok(self.read(h,buf,1,C.byref(got),None),'confirm file end')
        _check(got.value==0,'source grew during read')
        if dst:
            self.ok(self.eof(dst),'copy end'); self.ok(self.flush(dst),'flush complete copy')
        return digest.hexdigest()

    def file_state(self,h):
        facts=self._facts(h); size,ident,sd,created,written,attrs,sddl=facts
        digest=self._stream(h,size)
        _check(self._facts(h)==facts,'physical metadata changed during read')
        return NativeState(FileProof(digest,size,ident),sd,created,written,attrs,sddl),None

    def read_verified_bytes(self,h,expected_state,max_bytes):
        """Read a complete small parser input on the caller's existing pinned handle.
        It is not a prefix reader/identity authority. Projection stays streaming.
        Oversize, different identity, changed metadata or digest: return no bytes.
        """
        _check(type(expected_state) is NativeState and type(max_bytes) is int and
               0<=max_bytes<=_PARSER_LIMIT,'unsupported parser read budget')
        st=expected_state
        _check(0<=st.proof.size<=max_bytes,'file exceeds parser read budget')
        expected=(st.proof.size,st.proof.identity,st.security,st.created,st.written,st.attrs,st.descriptor)
        _check(self._facts(h)==expected,'source changed before parser read')
        with io.BytesIO() as data:
            digest=self._stream(h,st.proof.size,capture=data)
            _check(digest==st.proof.sha256 and self._facts(h)==expected and data.tell()==st.proof.size,
                   'parser byte/metadata evidence changed')
            return data.getvalue()

    def put(self,h,data):
        """Seed/edit a synthetic file from caller bytes. No whole-file ctypes copy."""
        _check(isinstance(data,bytes) and len(data)<=_LIMIT,'bounded fixture data only')
        _check(self.available(h)>=len(data)+_RESERVE,'insufficient free space for fixture')
        self.ok(self.seek(h,0,None,0),'seek'); count=W.DWORD()
        for start in range(0,len(data),_CHUNK):
            chunk=data[start:start+_CHUNK]
            self.ok(self.write(h,chunk,len(chunk),C.byref(count),None),'write fixture block')
            _check(count.value==len(chunk),'incomplete fixture write')
        self.ok(self.eof(h),'fixture length'); self.ok(self.flush(h),'flush fixture')

    def rename_no_replace(self,h,target,name):
        encoded=_basename(name)
        _check(name.lower().endswith('.aex'),'fixture AEX destination required')
        buf=C.create_string_buffer(max(C.sizeof(_Rename),_Rename.name.offset+len(encoded)+2))
        hdr=_Rename.from_buffer(buf); hdr.replace=0; hdr.parent=target; hdr.size=len(encoded)
        C.memmove(C.addressof(buf)+_Rename.name.offset,encoded,len(encoded))
        # Windows SDK/WDK FILE_RENAME_INFORMATION: class 10 on synchronous
        # NtSetInformationFile; RootDirectory is the retained destination directory.
        # This is the single native implementation, NOT a retry by path.
        ios=_IO(); status=self.ntset(h,C.byref(ios),buf,len(buf),10)
        if status != 0:
            code=status & 0xffffffff
            if code in (0xc0000035,0xc0000043): raise TargetConflict(f'destination occupied/busy: {code:08x}')
            raise NativeUnavailable(f'handle-relative native no-replace: {code:08x}')


class FixtureVolume(_Local):
    """Issued only for a new empty allocator-owned NTFS directory. No path argument."""
    def __init__(self):
        self._w=w=_Windows(); self.sid=w.principal()
        self._caps={}; self._dirs={}; self._pinned={}; self._known={}; self._closed=False
        self._slots={}; self._plans={}; self._receipts={}; self._instances={}; self._policies={}
        # Only the OS current-user LocalAppData/Temp on a fixed NTFS volume;
        # environment variables, redirected ancestors or another root cannot select it.
        shell=C.WinDLL('shell32',use_last_error=True); ole=C.WinDLL('ole32')
        known=shell.SHGetKnownFolderPath; known.restype=C.c_int32
        known.argtypes=[C.c_void_p,W.DWORD,W.HANDLE,C.POINTER(W.LPWSTR)]
        release=ole.CoTaskMemFree; release.argtypes=[C.c_void_p]; release.restype=None
        guid=C.create_string_buffer(uuid.UUID('F1B32785-6FBA-4FCF-9D55-7B8E7F157091').bytes_le)
        path=W.LPWSTR()
        _check(known(guid,0,None,C.byref(path))==0 and path,'current-user local appdata unknown')
        try: approved=Path(path.value)/'Temp'
        finally: release(C.cast(path,C.c_void_p))
        parent=approved
        # Do not call tempfile.gettempdir(): its initial memoization probes the
        # writable directory by creating a file, before this allowlist would run.
        _check(all(Path(os.environ[k])==approved for k in ('TEMP','TMP') if k in os.environ),
               'redirected temp not supported by this fixture')
        _check(parent.is_absolute() and re.fullmatch(r'[A-Za-z]:',parent.drive)
               and parent!=Path(parent.anchor) and w.drive(parent.anchor)==3,'OS local temp required')
        self._chain=ExitStack()
        ph=w.create(parent.anchor,_DIR,7,None,3,0x02200000,None)
        w.ok(ph not in (None,W.HANDLE(-1).value),'open local volume root')
        self._chain.callback(w.close,ph)
        try:
            n=C.create_unicode_buffer(32)
            w.ok(w.volume(ph,None,0,None,None,None,n,len(n)),'fixture filesystem')
            _check(n.value.upper()=='NTFS' and not w.get(ph,9,_Tag()).attrs & 0x400,'verified plain NTFS root required')
            for component in parent.parts[1:]:
                ph=w.relative(ph,component,kind='dir',access=_DIR,share=3)
                self._chain.callback(w.close,ph)
            name='pi07-'+uuid.uuid4().hex; self._path=parent/name
            top=w.relative(ph,name,kind='dir',create=True,access=_DIR,share=3)
            self._dirs['base']=top
            for key in ('live','vault','copies'):
                self._dirs[key]=w.relative(top,key,kind='dir',create=True,access=_DIR,share=3)
            self._pinned={k:w.identity(h) for k,h in self._dirs.items()}
        except BaseException:
            self.close(); raise
        else:
            self._temp_parent=ph; self._root_name=name

    def __enter__(self): return self
    def __exit__(self,*_): self.close()

    def _check(self):
        _check(not self._closed and self._w.principal()==self.sid,'closed or different principal')
        _check(all(self._w.identity(h)==self._pinned[k] and not self._w.get(h,9,_Tag()).attrs & 0x400
                   and not self._w.get(h,1,_Standard()).pending
                   and self._w.security_matches(self._w.descriptor(h)[0],self.sid,directory=True)
                   for k,h in self._dirs.items()),
               'pinned fixture directory changed')

    def _source_security(self,cap,state):
        _check(self._w.security_matches(state.descriptor,self.sid,policy=self._policies.get(cap)),
               'source descriptor no longer matches minted policy; ACL restoration unsupported')

    def _capacity(self,size):
        _check(0<=size<=_LIMIT and self._w.available(self._dirs['copies'])>=size+_RESERVE,
               'backup exceeds capacity or storage reserve')

    def _name(self,cap):
        self._check()
        _check(type(cap) is FixtureFile and cap in self._caps,'foreign or unissued fixture capability')
        return self._caps[cap]

    @contextmanager
    def _open(self,area,name,*,create=False,edit=False,move=False,missing=False,pin=False,policy='owner'):
        self._check()
        h=self._w.relative(self._dirs[area],name,create=create,access=_EDIT if edit else _READ|0x10000 if move else _READ,
                           share=1 if edit or move or pin else 7,missing=missing,policy=policy)
        try: yield h
        finally:
            if h: self._w.close(h)

    def seed(self,data,*,name=None,source_policy='owner'):
        # Realistic names are for newly created stand-ins only, never for adopting
        # an existing path. Non-elevated fixture does NOT read or restore SACL.
        _check(source_policy in _POLICIES,'unknown policy or SACL authority required')
        _check(isinstance(data,bytes) and len(data)<=_LIMIT,'oversized synthetic file')
        self._capacity(len(data))
        cap=FixtureFile(); name=uuid.uuid4().hex+'.aex' if name is None else name
        _basename(name)
        _check(name.lower().endswith('.aex') and all(x.casefold()!=name.casefold() for x in self._caps.values()),
               'ambiguous or unsupported plugin name')
        with self._open('live',name,create=True,edit=True,policy=source_policy) as h:
            self._w.put(h,data)
            self._known['live',name]=self._w.identity(h)
        self._caps[cap]=name; self._instances[cap]=uuid.uuid4().hex; self._policies[cap]=source_policy
        return cap

    def observe(self,cap):
        n=self._name(cap)
        with self._open('live',n,missing=True) as h:
            return self._w.file_state(h)[0].proof if h else None

    def write_fixture(self,cap,data):
        n=self._name(cap)
        with self._open('live',n,edit=True) as h:
            _check(self._known.get(('live',n))==self._w.identity(h),'not the minted file')
            self._w.put(h,data)

    def repair_fixture(self,cap,data):
        n=self._name(cap)
        with self._open('live',n,create=True,edit=True) as h:
            self._w.put(h,data)
            self._known['live',n]=self._w.identity(h)
            return self._w.file_state(h)[0].proof

    @contextmanager
    def _checked_copy(self, cap, slot, before, *, create=False, area='live', on_mint=None):
        name=self._name(cap)
        _check(re.fullmatch(r'[a-f0-9]{32}[.]aex',slot),'unknown backup slot')
        _check(area in ('live','vault'),'unexpected source area')
        with self._open(area,name,move=True) as src:
            state,_=self._w.file_state(src)
            self._source_security(cap,state)
            _check(state==before and self._known.get((area,name))==state.proof.identity,
                   'source generation changed')
            with self._open('copies',slot,create=create,edit=create,pin=True) as dst:
                if create:
                    self._known['copies',slot]=self._w.identity(dst)
                    if on_mint is not None: on_mint(self._known['copies',slot])
                    _check(self._w._stream(src,state.proof.size,dst)==state.proof.sha256,'copied bytes differ')
                    created=C.c_int64(state.created); written=C.c_int64(state.written)
                    self._w.ok(self._w.times(dst,C.byref(created),None,C.byref(written)),'copy basic times')
                    self._w.ok(self._w.flush(dst),'flush backup')
                copy,_=self._w.file_state(dst)
                _check(copy.proof.identity==self._known.get(('copies',slot)) and
                       copy.proof.identity!=state.proof.identity and
                       self._w.security_matches(copy.descriptor,self.sid) and
                       (copy.proof.size,copy.proof.sha256,copy.created,copy.written,copy.attrs)==
                       (state.proof.size,state.proof.sha256,state.created,state.written,state.attrs),
                       'invalid independent backup or metadata')
                with self._open('copies',slot) as independently_opened:
                    _check(self._w.file_state(independently_opened)[0]==copy,'backup independent read-back failed')
                yield state,copy,src
                _check(self._w.file_state(src)[0]==state and self._w.file_state(dst)[0]==copy,
                       'source or backup changed during operation')

    @contextmanager
    def _db_path(self,name,*,create=False):
        self._check()
        _check(name in ('fixture.sqlite','ledger.sqlite','fence.sqlite'),'unexpected fixture database')
        if create:
            with self._open('base',name,create=True,edit=True) as h:
                self._known['base',name]=self._w.identity(h)
        # Keep an original handle open sharing read/write, no delete sharing.
        # Paths are minted inside this newly created non-elevated fixture. SQLite
        # and its transient sidecars are not a trusted elevated storage design.
        h=self._w.relative(self._dirs['base'],name,access=_READ,share=3)
        try:
            _check(self._w.identity(h)==self._known.get(('base',name)), 'fixture database changed')
            yield self._path/name
        finally: self._w.close(h)

    def native_round_trip_probe(self):
        """Separate capability test only, never falls back to the model or a path."""
        c=self.seed(b'PI07 native round-trip probe')
        name=self._name(c)
        with self._open('live',name,edit=True) as h:
            state,data=self._w.file_state(h)
        slot=uuid.uuid4().hex+'.aex'
        with self._checked_copy(c,slot,state,create=True):
            pass
        for area,dest in (('live','vault'),('vault','live')):
            with self._open(area,name,edit=True) as h:
                _check(self._w.file_state(h)[0]==state,'stale probe')
                self._w.rename_no_replace(h,self._dirs[dest],name)
                self._known[dest,name]=self._known.pop((area,name))
                _check(self._w.file_state(h)[0]==state,'moved object changed')
                with self._open(dest,name) as independent:
                    _check(self._w.file_state(independent)[0]==state,'namespace read-back failed')
                with self._open(area,name,missing=True) as old:
                    _check(old is None,'unexpected remaining name')
        return state.proof
    def close(self):
        if self._closed: return
        self._closed=True
        # Only known minted IDs can be marked for deletion. Never walk or erase
        # an unknown replacement; a nonempty directory is intentionally retained.
        for (area,name),identity in list(self._known.items()):
            h=None
            try:
                h=self._w.relative(self._dirs[area],name,access=_EDIT,share=7,missing=True)
                if h and self._w.identity(h)==identity:
                    yes=C.c_ubyte(1); self._w.setinfo(h,4,C.byref(yes),1)
            except (NativeUnavailable,TargetConflict): pass
            finally:
                if h: self._w.close(h)
        for k,h in reversed(tuple(self._dirs.items())):
            self._w.close(h)
            parent=getattr(self,'_temp_parent',None) if k=='base' else self._dirs['base']
            name=getattr(self,'_root_name',None) if k=='base' else k
            if not parent or not name: continue
            cleanup=None
            try:
                cleanup=self._w.relative(parent,name,kind='dir',access=_DIR|0x10000,share=7,missing=True)
                if cleanup and self._w.identity(cleanup)==self._pinned.get(k):
                    yes=C.c_ubyte(1); self._w.setinfo(cleanup,4,C.byref(yes),1)
            except (NativeUnavailable,TargetConflict): pass
            finally:
                if cleanup: self._w.close(cleanup)
        if getattr(self,'_chain',None): self._chain.close()
