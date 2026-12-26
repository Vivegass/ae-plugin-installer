"""W1c: local Windows NT named pipe for a non-elevated, read-only preview fixture.

No service/entry point, arbitrary pipe path, dispatch, token impersonation or
mutation grant. This is NOT a machine broker. Each endpoint compares the
OS-reported peer PID with a live independently retained *process handle*.
Its primary token does not attest a thread's effective impersonation token.
A real privileged deployment still needs separate W1/W2 trust and acceptance.
"""
from __future__ import annotations

from contextlib import contextmanager
import ctypes as C
from dataclasses import dataclass
from functools import lru_cache
import math
import re
import secrets
import sys
import time

from .broker_protocol import PreviewSession

P, U, BOOL = C.c_void_p, C.c_uint32, C.c_int32
INVALID = C.c_void_p(-1).value
_CLIENT_ACCESS = 0x00120183  # synchronize/read-control, read/write attrs & data, NOT create-instance
_PROC_ACCESS = 0x00101000  # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
_FRAME = 8192
_LISTENING, _CONNECTED, _NO_DATA = 536, 535, 232


class Unavailable(ValueError):
    """No wire bytes, identities, paths or OS token data in errors/logs."""


def _need(value):
    if not value:
        raise Unavailable('local preview channel unavailable')


def _name(nonce):
    _need(type(nonce) is str and re.fullmatch('[a-f0-9]{32}',nonce))
    return r'\\.\pipe\pi-preview-fixture-v1-' + nonce


def _sddl(logon):
    _need(type(logon) is str and re.fullmatch(r'S-1-5-5-[0-9]{1,10}-[0-9]{1,10}',logon))
    # No generic-write/create-additional-instance, no Everyone/remote access.
    # An OWNER RIGHTS ACE suppresses the owner's implicit WRITE_DAC permission.
    return f'D:P(A;;0x{_CLIENT_ACCESS:08x};;;{logon})(A;;RC;;;OW)'


class _SA(C.Structure):
    _fields_ = [('size',U),('security',P),('inherit',BOOL)]


class _SidAttrs(C.Structure):
    _fields_ = [('sid',P),('attrs',U)]


class _Groups(C.Structure):
    _fields_ = [('count',U),('group',_SidAttrs)]


@lru_cache(maxsize=1)
def _api():
    _need(sys.platform=='win32')
    k=C.WinDLL('kernel32',winmode=0x800,use_last_error=True)
    a=C.WinDLL('advapi32',winmode=0x800,use_last_error=True)
    pp=C.POINTER(P); up=C.POINTER(U); W=C.c_wchar_p
    def declare(d,name,r,*args):
        f=getattr(d,name); f.argtypes,f.restype=args,r
        return f
    class Api: pass
    n=Api()
    for dest,d,name,r,args in (
        ('close',k,'CloseHandle',BOOL,[P]), ('free',k,'LocalFree',P,[P]),
        ('pid',k,'GetProcessId',U,[P]), ('selfpid',k,'GetCurrentProcessId',U,[]),
        ('open_proc',k,'OpenProcess',P,[U,BOOL,U]), ('wait',k,'WaitForSingleObject',U,[P,U]),
        ('times',k,'GetProcessTimes',BOOL,[P,P,P,P,P]),
        ('dup',k,'DuplicateHandle',BOOL,[P,P,P,pp,U,BOOL,U]),
        ('token',a,'OpenProcessToken',BOOL,[P,U,pp]),
        ('token_info',a,'GetTokenInformation',BOOL,[P,U,P,U,up]),
        ('sid_text',a,'ConvertSidToStringSidW',BOOL,[P,pp]),
        ('sddl',a,'ConvertStringSecurityDescriptorToSecurityDescriptorW',BOOL,[W,U,pp,up]),
        ('create',k,'CreateNamedPipeW',P,[W,U,U,U,U,U,U,C.POINTER(_SA)]),
        ('connect',k,'ConnectNamedPipe',BOOL,[P,P]),
        ('client_pid',k,'GetNamedPipeClientProcessId',BOOL,[P,up]),
        ('server_pid',k,'GetNamedPipeServerProcessId',BOOL,[P,up]),
        ('open_file',k,'CreateFileW',P,[W,U,U,P,U,U,P]),
        ('mode',k,'SetNamedPipeHandleState',BOOL,[P,up,up,up]),
        ('write',k,'WriteFile',BOOL,[P,P,U,up,P]),('read',k,'ReadFile',BOOL,[P,P,U,up,P]),
    ):
        setattr(n,dest,declare(d,name,r,*args))
    return n


@contextmanager
def held_self():
    """Narrow local process handle. For child rendezvous only this handle may be inherited."""
    a=_api(); h=a.open_proc(_PROC_ACCESS,False,a.selfpid()); _need(h)
    try: yield h
    finally: a.close(h)


def _keep_process(handle):
    a=_api()
    _need(type(handle) is int and 0 < handle < INVALID)
    out=P()
    _need(a.dup(INVALID,handle,INVALID,C.byref(out),_PROC_ACCESS,False,0))
    return out.value


@dataclass(frozen=True)
class Stamp:
    pid: int
    created: int
    user: str
    logon: str
    session: int
    auth: int
    elevated: bool


def _info(token, kind):
    a=_api(); n=U()
    _need(not a.token_info(token,kind,None,0,C.byref(n)) and C.get_last_error()==122 and 0<n.value<=65536)
    buf=C.create_string_buffer(n.value)
    _need(a.token_info(token,kind,buf,len(buf),C.byref(n)) and 0<n.value<=len(buf))
    return buf


def _sid(buffer, ptr):
    a=_api(); addr=C.addressof(buffer)
    _need(ptr and addr <= ptr <= addr+len(buffer)-8)
    hdr=C.string_at(ptr,8)
    _need(hdr[0]==1 and hdr[1]<=15 and ptr+8+4*hdr[1]<=addr+len(buffer))
    out=P(); _need(a.sid_text(ptr,C.byref(out)))
    try: return C.wstring_at(out)
    finally: a.free(out)


def _stamp(h):
    a=_api(); _need(a.wait(h,0)==258)
    pid=a.pid(h); _need(pid)
    times=[C.c_uint64() for _ in range(4)]
    _need(a.times(h,*(C.byref(t) for t in times)) and times[0].value)
    tok=P(); _need(a.token(h,8,C.byref(tok)))  # TOKEN_QUERY only
    try:
        user=_info(tok,1); groups=_info(tok,28); stats=_info(tok,10)
        _need(len(user)>=C.sizeof(_SidAttrs) and len(groups)>=C.sizeof(_Groups) and len(stats)>=16)
        u=_sid(user,_SidAttrs.from_buffer(user).sid)
        g=_Groups.from_buffer(groups)
        _need(g.count==1 and g.group.attrs & 0xC0000000==0xC0000000)
        logon=_sid(groups,g.group.sid); _sddl(logon)
        ses,elev,n=U(),U(),U()
        for kind, field in ((12,ses),(20,elev)):
            _need(a.token_info(tok,kind,C.byref(field),4,C.byref(n)) and n.value==4)
        session,elevation=ses.value,elev.value
        _need(session and elevation==0 and a.wait(h,0)==258)
        return Stamp(pid,times[0].value,u,logon,session,int.from_bytes(stats.raw[8:16],'little'),False)
    finally: a.close(tok)


def _matches(ours, expected, actual_pid, fresh):
    return (not ours.elevated and not expected.elevated and fresh==expected and actual_pid==expected.pid
            and (ours.user,ours.logon,ours.session,ours.auth)==
                (fresh.user,fresh.logon,fresh.session,fresh.auth))


def _self_stamp():
    with held_self() as proc: return _stamp(proc)


def _create(nonce):
    a=_api(); name=_name(nonce); desc=P()
    _need(a.sddl(_sddl(_self_stamp().logon),1,C.byref(desc),None))
    try:
        sa=_SA(C.sizeof(_SA),desc,0)
        # One exclusively created first instance; message boundaries, nonblocking I/O,
        # reject remote clients. No fallback path/pipe and no second instance.
        h=a.create(name,3|0x80000,4|2|1|8,1,16384,16384,0,C.byref(sa))
        _need(h and h!=INVALID)
        return h
    finally: a.free(desc)


class _Budget:
    def __init__(self,timeout,cancel=None):
        _need(type(timeout) in (float,int) and 0<timeout<=10 and math.isfinite(timeout))
        self.end=time.monotonic()+timeout
        self.cancel=cancel

    def check(self):
        _need(time.monotonic()<self.end and not (self.cancel and self.cancel.is_set()))

    def pause(self):
        self.check()
        delay=max(0,min(.005,self.end-time.monotonic()))
        if self.cancel: self.cancel.wait(delay)
        else: time.sleep(delay)


class _Endpoint:
    def _init(self):
        self._h=self._peer=None
        self._ours=_self_stamp()

    def _bind(self,handle):
        _need(self._peer is None)
        h=_keep_process(handle)
        try:
            expected=_stamp(h)
            _need(_matches(self._ours,expected,expected.pid,expected))
            self._expected,self._peer=expected,h
        except BaseException:
            _api().close(h)
            raise

    def _check(self,query):
        _need(self._h and self._peer)
        pid=U()
        _need(query(self._h,C.byref(pid)))
        _need(_matches(self._ours,self._expected,pid.value,_stamp(self._peer)))

    def close(self):
        for attr in ('_h','_peer'):
            h=getattr(self,attr)
            if h:
                setattr(self,attr,None)
                _api().close(h)

    def __enter__(self): return self
    def __exit__(self,*args): self.close()


class PreviewServer(_Endpoint):
    """Single-peer fixture; construct explicitly in a non-elevated interactive session.

    Call methods serially on one owner thread. Cancellation may be signalled by
    another thread; don't close a handle while an operation is in progress.
    """
    def __init__(self):
        self._init(); self.nonce=secrets.token_hex(16)
        self._preview=PreviewSession(); self.channel=self._preview.channel
        self._connected=False; self._h=_create(self.nonce)

    def bind_client(self,known_process_handle):
        # Trusted launch return value, never a PID/handle decoded from pipe bytes.
        self._bind(known_process_handle)

    def receive(self,timeout=2,cancel=None):
        _need(self._h and self._peer)
        a=_api(); budget=_Budget(timeout,cancel)
        try:
            while not self._connected:
                budget.check()
                connected=a.connect(self._h,None)
                error=0 if connected else C.get_last_error()
                # With PIPE_NOWAIT, initial success can mean "now listening", NOT
                # an accepted peer. Only ERROR_PIPE_CONNECTED proves that state.
                if error==_CONNECTED:
                    self._check(a.client_pid); self._connected=True; break
                if error not in (0,_LISTENING): raise Unavailable('local peer disconnected')
                budget.pause()
            buf=C.create_string_buffer(_FRAME+1); n=U()
            while True:
                budget.check()
                self._check(a.client_pid)
                if a.read(self._h,buf,len(buf),C.byref(n),None):
                    _need(0<n.value<=_FRAME)
                    self._check(a.client_pid); budget.check()
                    return self._preview.receive(buf.raw[:n.value])
                _need(C.get_last_error()==_NO_DATA)
                budget.pause()
        except BaseException:
            self.close()
            raise


class PreviewClient(_Endpoint):
    """Only a local random fixture name + independently held server process handle."""
    def __init__(self,nonce,known_process_handle):
        self._init(); a=_api()
        try:
            self._bind(known_process_handle)
            # SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS. No impersonation token.
            h=a.open_file(_name(nonce),_CLIENT_ACCESS,0,None,3,0x100000,None)
            _need(h and h!=INVALID)
            self._h=h
            mode=U(1|2)  # NOWAIT | message read mode
            _need(a.mode(h,C.byref(mode),None,None))
            self._check(a.server_pid)
        except BaseException:
            self.close()
            raise

    def send(self,frame,timeout=2,cancel=None):
        _need(type(frame) is bytes and 0<len(frame)<=_FRAME)
        a=_api(); budget=_Budget(timeout,cancel); n=U()
        try:
            while True:
                budget.check(); self._check(a.server_pid)
                ok=a.write(self._h,frame,len(frame),C.byref(n),None)
                _need(ok)  # a nonblocking message write is whole, or zero when full
                if n.value:
                    _need(n.value==len(frame)); return
                budget.pause()
        except BaseException:
            self.close()
            raise

