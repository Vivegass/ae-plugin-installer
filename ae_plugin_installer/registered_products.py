"""Read-only, on-demand registration discovery and explicit whole-product preview.

Public API: discover() returns bounded vendor rows and a catalog stamp. preview()
accepts an opaque *registration* ID from that catalog, never a UI family label,
raw command or GUID. A file/group never identifies a registered product.
No launch/elevation/worker, licensing, leftover scan or registry writes.
"""
from __future__ import annotations

import ctypes as C
from ctypes import wintypes as W
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import re
from . import vendor as v
from . import native_ae_read as ae
from .uninstall import Intent, Revisions, Selection
from .win_targets import NativeUnavailable, TargetConflict, _Windows

_GUID = re.compile(r'\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}', re.ASCII)
_PREFIX = r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
_CONTEXT = {'machine':4, 'managed':1, 'unmanaged':2}
# Discovery filters only! These values never identify a file or authorize a route.
_NAMES = {
    # Separate display classification. Never attribute a third-party build to Boris FX.
    'third_party': (('team v.r',), ('borisfx continuum ae',)),
    'maxon': (('maxon', 'maxon computer gmbh', 'red giant', 'red giant llc'),
              ('red giant', 'maxon red giant', 'red giant universe', 'universe')),
    'boris': (('boris fx', 'boris fx, inc.', 'boris fx inc.', 'boris fx, inc', 'boris fx inc', 'boris fx, inc'),
              ('sapphire', 'boris fx sapphire', 'continuum', 'boris fx continuum', 'borisfx continuum ae', 'boris continuum complete', 'sapphire plug-ins', 'boris fx sapphire plug-ins', 'continuum plug-ins')),
}
_MAX_KEYS, _MAX_PRODUCTS = 2048, 64
_PROPERTIES = ('State', 'InstalledProductName', 'Publisher', 'VersionString', 'InstallLocation')
_REJECT = (OSError, ValueError, NativeUnavailable, TargetConflict)


class Refused(ValueError):
    pass


def _need(b):
    if not b:
        raise Refused('incomplete or conflicting Windows observation')


def _text(x,n):
    return type(x) is str and 0<len(x)<=n and x.isprintable() and x==x.strip() and not any(c in x for c in '<>&')


def _group(pub,name):
    if not _text(pub,128) or not _text(name,256):
        return None
    for group,(publishers,names) in _NAMES.items():
        if pub.casefold() in publishers and any(
                re.fullmatch(re.escape(k)+r'(?: [0-9]{1,4}(?:[.][0-9]{1,4}){0,3})?(?: (?:for |[-] )?(?:adobe|adobe after effects|ofx|avid|adobe and ofx))?',
                             name.casefold(),re.ASCII) for k in names):
            return group
    return None


def _hash(*x):
    return sha256(json.dumps(x,separators=(',',':'),ensure_ascii=True).encode('ascii')).hexdigest()


@dataclass(frozen=True)
class Registration:
    """Raw ARP observations. install_location is display-only, never opened."""
    hive: str
    sid: str | None
    view: str
    subkey: str
    publisher: str
    name: str
    version: str
    install_location: str
    msi: bool

    @property
    def id(self):
        return 'reg-'+_hash(*self.__dict__.values())


@dataclass(frozen=True)
class Catalog:
    stamp: str
    rows: tuple[Registration,...]
    complete: bool


@dataclass(frozen=True)
class Preview:
    route: str
    reason: str
    registration: Registration | None=None
    identity: v.MsiInstance | None=None
    file_binding: str='unknown'
    members: tuple[str,...]=()
    hosts: tuple[str,...]=()

    @property
    def can_execute(self):
        return False


def _catalog(reader):
    who=reader.actor()
    _need(type(who) is tuple and len(who)==2 and v._sid(who[0]))
    rows=[]
    for hive in ('HKLM','HKCU'):
        for view in ('32','64'):
            for r in reader.rows(hive,view,who[0]):
                _need(type(r) is Registration and r.hive==hive and r.view==view and
                      r.sid==(who[0] if hive=='HKCU' else None) and
                      _text(r.subkey,255) and not any(c in r.subkey for c in '\\/') and
                      _group(r.publisher,r.name) and _text(r.version,128) and
                      (r.install_location=='' or _text(r.install_location,1024)) and
                      type(r.msi) is bool)
                rows.append(r); _need(len(rows)<=_MAX_PRODUCTS)
    _need(reader.actor()==who)
    rows=tuple(sorted(rows,key=lambda r:r.id))
    _need(len({(r.hive,r.view,r.subkey.casefold()) for r in rows})==len(rows))
    return Catalog(_hash(who,tuple(r.id for r in rows)),rows,True)


def discover(*,_reader=None):
    """Explicit browsing only. Missing native support/denied/overflow is not an empty success."""
    try:
        return _catalog(_reader or _Native())
    except _REJECT:
        return Catalog('',(),False)


def _models(r,key,stamp,actor):
    # No vendor-verified complete package membership/host manifest is shipped.
    # ARP and MSI identity alone do not describe package membership or hosts.
    record=v.ProductRecord(r.id,key,r.name,r.version,'installed',frozenset(),frozenset(),False,
                           'maxon' if _group(r.publisher,r.name)=='maxon' else None)
    rev=Revisions(stamp,stamp,stamp,stamp)
    arp=v.ArpRow('HKU' if r.hive=='HKCU' else 'HKLM',r.sid,r.view,r.subkey,key)
    snap=v.Snapshot(0,'discovery',rev,actor,True,(record,),(arp,),(),frozenset({r.id}))
    sel=Selection(rev,(Intent('product',r.id),),snap.visible)
    return v.prepare(sel,v.Choice(frozenset(),frozenset()),snap,actor_sid=actor)


def preview(shown,product_id,*,inventory=None,subject=None,_reader=None):
    """Select a separately listed whole Windows product. No automatic family -> product.

    When an existing picker also supplies an AEX, its opaque subject is only
    a request to check for a link. No supported, product-scoped source of that
    link is present. Never read the inventory or claim a relationship. Neither
    registry paths nor file/family names can substitute for ownership evidence.
    """
    def blocked(why):
        return Preview('blocked',why)
    try:
        if (type(shown) is not Catalog or not shown.complete or type(product_id) is not str
                or not re.fullmatch(r'reg-[0-9a-f]{64}',product_id) or
                ((subject is None)!=(inventory is None)) or
                (subject is not None and (type(subject) is not str or
                                          not re.fullmatch(r'entry-[0-9a-f]{64}',subject)))):
            return blocked('explicit_registered_product_required')
        reader=_reader or _Native()
        now=_catalog(reader)
        if now!=shown:
            return blocked('catalog_changed')
        hits=[r for r in now.rows if r.id==product_id]
        if len(hits)!=1:
            return blocked('unknown_registration')
        row=hits[0]
        if not row.msi or not _GUID.fullmatch(row.subkey):
            reason=('selected_file_not_linked_to_registration' if subject is not None
                    else 'not_verified_msi')
            return Preview('windows_apps',reason,row)
        siblings=[r for r in now.rows if r.subkey.casefold()==row.subkey.casefold()]
        if any((r.hive,r.sid,r.subkey.upper(),r.publisher,r.name,r.version,r.install_location,r.msi)!=
               (row.hive,row.sid,row.subkey.upper(),row.publisher,row.name,row.version,row.install_location,row.msi)
               for r in siblings):
            return Preview('windows_apps','conflicting_registration',row)
        who=reader.actor(); code=row.subkey.upper()
        def verify():
            _need(reader.locations(code)==frozenset((r.hive,r.view) for r in siblings))
            keys=reader.instances(code)
            _need(len(keys)==1)
            key=keys[0]
            _need(isinstance(key,v.MsiInstance) and key.code==code and
                  (('HKLM',None) if key.context=='machine' else ('HKCU',key.sid))==(row.hive,row.sid))
            # Structured locator only; UninstallString is never read, parsed, or launched.
            got=tuple(reader.prop(key,k) for k in _PROPERTIES)
            _need(got==('5',row.name,row.publisher,row.version,row.install_location))
            return key
        key=verify()
        _need(_catalog(reader)==now and key==verify() and reader.actor()==who)
        plan=_models(row,key,now.stamp,who[0])
        reason=('selected_file_not_linked_to_registration' if subject is not None
                else 'whole_registered_scope_unverified')
        return Preview(plan.route.value,reason,row,key)
    except _REJECT:
        return blocked('unverified_or_changed')


@dataclass(frozen=True)
class ManualOffer:
    """One exact read-only registration observation; not an uninstall ticket."""
    catalog: Catalog
    registration: Registration
    identity: v.MsiInstance | None
    route: str
    actor: tuple[str, str]
    locations: frozenset[tuple[str, str]]


@dataclass(frozen=True)
class ManualObservation:
    registration_id: str
    status: str
    msi_checked: bool
    # Registration absence NEVER proves complete product removal.


class _ManualReader:
    """Preserve the supplied reader, even if it is falsey; no native fallback."""
    def __init__(self, source):
        self._source = source

    def __bool__(self):
        return True

    def __getattr__(self, name):
        return getattr(self._source, name)


def _manual_code(row):
    # Literal single key name already present in the exact admitted catalog.
    # No path or GUID from an external command line is accepted here.
    _need(type(row) is Registration and _text(row.subkey,255)
          and row.subkey not in (".","..") and not any(c in row.subkey for c in "\\/"))
    return row.subkey.upper() if row.msi and _GUID.fullmatch(row.subkey) else row.subkey


def _manual_locations(reader,row):
    locations=reader.locations(_manual_code(row))
    _need(type(locations) is frozenset and locations <= frozenset(
        (h,t) for h in ("HKLM","HKCU") for t in ("32","64")))
    return locations


def _manual_review(reader,shown,product_id):
    actor=reader.actor()
    _need(type(shown) is Catalog and shown.complete is True
          and type(product_id) is str and re.fullmatch(r"reg-[0-9a-f]{64}",product_id))
    _need(_catalog(reader)==shown)
    candidates=tuple(row for row in shown.rows if row.id==product_id)
    _need(len(candidates)==1)
    row=candidates[0]
    # The Windows Settings page isn't an MSI-specific chooser. Two visually
    # identical registrations cannot be distinguished reliably by our handoff.
    display=(row.name.casefold(),row.publisher.casefold(),row.version.casefold())
    _need(sum((x.name.casefold(),x.publisher.casefold(),x.version.casefold())==display
              for x in shown.rows)==1)
    result=preview(shown,product_id,_reader=reader)
    _need(type(result) is Preview and result.registration==row and result.can_execute is False
          and result.file_binding=="unknown" and result.members==() and result.hosts==())
    if result.reason=="not_verified_msi":
        _need(result.route=="windows_apps" and result.identity is None)
    else:
        _need(result.reason=="whole_registered_scope_unverified" and result.route in ("windows_apps","official_manager")
              and row.msi and type(result.identity) is v.MsiInstance
              and result.identity.code==row.subkey.upper()
              and (result.identity.context=="machine")==(row.hive=="HKLM")
              and result.identity.sid==row.sid)
    locations=_manual_locations(reader,row)
    # Keep the existing conservative mirror/ambiguous-display policy.
    _need(locations==frozenset({(row.hive,row.view)}))
    _need(preview(shown,product_id,_reader=reader)==result
          and _manual_locations(reader,row)==locations and reader.actor()==actor)
    return ManualOffer(shown,row,result.identity,result.route,actor,locations)


def _manual_sample(reader,offer):
    row=offer.registration
    _need(reader.actor()==offer.actor)
    now=_catalog(reader)
    locations=_manual_locations(reader,row)
    code=_manual_code(row)
    rows=tuple(r for r in now.rows if r.subkey.casefold()==code.casefold())
    _need(frozenset((r.hive,r.view) for r in rows) <= locations)
    keys=()
    props=None
    if offer.identity is not None:
        # Only the pre-confirmed GUID and same current-user/machine scope.
        # This reader distinguishes a successful empty enumeration from an
        # access failure or an ambiguous/partial query.
        keys=reader.postcheck_instances(code)
        _need(type(keys) is tuple and len(keys)<=16 and
              all(type(k) is v.MsiInstance and k.code==code for k in keys)
              and len(set(keys))==len(keys))
        if offer.identity in keys:
            props=tuple(reader.prop(offer.identity,k) for k in _PROPERTIES)
            _need(all(type(value) is str for value in props))
    _need(reader.actor()==offer.actor)
    return (now,locations,rows,keys,props)


class ManualProductSession:
    """Read-only select/recheck/observe flow for a human-operated official UI.

    No executable path, uninstall string, native dispatcher or exit code.
    The offer is local to this session; confirmation only permits a fresh
    observation and the caller's separate official UI handoff.
    """
    def __init__(self,*,_reader=None):
        self._reader=_ManualReader(_Native() if _reader is None else _reader)
        self._offer=None
        self._ready=None

    def prepare(self,product_id):
        self._offer=self._ready=None
        shown=_catalog(self._reader)
        self._offer=_manual_review(self._reader,shown,product_id)
        return self._offer

    def recheck(self,offer):
        old,self._offer=self._offer,None
        self._ready=None
        if old is not offer or type(offer) is not ManualOffer:
            return False
        try:
            fresh=_manual_review(self._reader,offer.catalog,offer.registration.id)
            if fresh!=offer:
                return False
        except _REJECT:
            return False
        self._ready=offer
        return True

    def observe(self,offer):
        old,self._ready=self._ready,None
        if old is not offer or type(offer) is not ManualOffer:
            return ManualObservation("","not_verified",False)
        ident=offer.registration.id
        try:
            first=_manual_sample(self._reader,offer)
            _need(first==_manual_sample(self._reader,offer))
            _,locations,rows,keys,props=first
            has_msi=offer.identity is not None
            if not locations and not rows and not keys:
                return ManualObservation(ident,"registration_absent",has_msi)
            row=offer.registration
            exact=(locations==offer.locations and rows==(row,))
            if has_msi:
                exact=exact and keys==(offer.identity,) and props==(
                    "5",row.name,row.publisher,row.version,row.install_location)
            return ManualObservation(ident,"registration_present" if exact else "registration_changed",has_msi)
        except _REJECT:
            return ManualObservation(ident,"not_verified",False)


class _Native:
    """Read exact product identities for this user/machine, native x64 only.
    Discovery has no filesystem or component-enumeration port.
    """
    def __init__(self):
        self.w=_Windows()
        self.msi=C.WinDLL('msi.dll',use_last_error=True,winmode=0x800)
        self.adv=C.WinDLL('advapi32.dll',use_last_error=True,winmode=0x800)
        self.kernel=C.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
        u=W.DWORD;p=C.POINTER(u);s=W.LPCWSTR;b=W.LPWSTR
        def fn(d,n,result,*args):
            f=getattr(d,n);f.argtypes=list(args);f.restype=result;return f
        wow=fn(self.kernel,'IsWow64Process2',W.BOOL,W.HANDLE,C.POINTER(W.WORD),C.POINTER(W.WORD))
        proc,arch=W.WORD(),W.WORD()
        _need(wow(W.HANDLE(-1),C.byref(proc),C.byref(arch)) and proc.value==0 and arch.value==0x8664)
        self.enum=fn(self.msi,'MsiEnumProductsExW',u,s,s,u,u,b,p,b,p)
        self.info=fn(self.msi,'MsiGetProductInfoExW',u,s,s,u,s,b,p)
        self.query=fn(self.adv,'RegQueryValueExW',W.LONG,W.HANDLE,s,C.c_void_p,p,C.c_void_p,p)
        self.openreg=fn(self.adv,'RegOpenKeyExW',W.LONG,W.HANDLE,s,u,u,C.POINTER(W.HANDLE))

    def actor(self):
        return ae._token(self.w)

    def _value(self,key,name,bound):
        # Never allocate based on registry data. REG_EXPAND_SZ is not expanded.
        n=W.DWORD(bound);kind=W.DWORD();buf=C.create_string_buffer(bound)
        rc=self.query(int(key),name,None,C.byref(kind),buf,C.byref(n))
        if rc==2:return None
        if rc==234:return (-1,None)
        _need(rc==0 and n.value<=bound)
        raw=buf.raw[:n.value]
        if kind.value==1 and raw.endswith(b'\0\0') and len(raw)%2==0:
            try: value=raw[:-2].decode('utf-16le')
            except UnicodeError:return (-1,None)
            return (1,value) if '\0' not in value else (-1,None)
        if kind.value==4 and len(raw)==4:return (4,int.from_bytes(raw,'little'))
        return (kind.value,None)

    def _open(self,hive,view,held,tail=()):
        import winreg as reg
        mask=reg.KEY_READ | (reg.KEY_WOW64_32KEY if view=='32' else reg.KEY_WOW64_64KEY)
        def sub(parent,name,stack):
            h=W.HANDLE()
            # Open each component itself; never follow registry symbolic links.
            rc=self.openreg(int(parent),name,8,mask,C.byref(h))
            if rc==2:raise FileNotFoundError(name)
            _need(rc==0)
            stack.callback(reg.CloseKey,h.value)
            _need(self._value(h.value,'SymbolicLinkValue',8) is None)
            return h.value
        home=reg.HKEY_LOCAL_MACHINE if hive=='HKLM' else reg.HKEY_CURRENT_USER
        for part in (*_PREFIX.split('\\'), *tail):
            home=sub(home,part,held)
        return home,sub

    def locations(self,code):
        found=set()
        for hive in ('HKLM','HKCU'):
            for view in ('32','64'):
                with ExitStack() as held:
                    try:self._open(hive,view,held,(code,))
                    except FileNotFoundError:continue
                    found.add((hive,view))
        return frozenset(found)

    def rows(self,hive,view,sid):
        import winreg as reg
        with ExitStack() as held:
            try:home,sub=self._open(hive,view,held)
            except FileNotFoundError:return
            before=reg.QueryInfoKey(home)
            _need(before[0]<=_MAX_KEYS)
            for i in range(before[0]):
                name=reg.EnumKey(home,i)
                _need(type(name) is str and 0<len(name)<=255 and '\\' not in name)
                with ExitStack() as row:
                    item=sub(home,name,row)
                    def string(k,n):
                        val=self._value(item,k,2*(n+1))
                        return '' if val is None else val[1] if val[0]==1 else None
                    pub=string('Publisher',128)
                    if not any((pub or '').casefold() in a for a,_ in _NAMES.values()):
                        continue
                    title=string('DisplayName',256)
                    if not _group(pub,title):continue
                    yield Registration(hive,sid if hive=='HKCU' else None,view,name,pub,title,
                                       string('DisplayVersion',128),string('InstallLocation',1024),
                                       self._value(item,'WindowsInstaller',8)==(4,1))
            _need(reg.QueryInfoKey(home)==before)

    def _identities(self,fn,code):
        out=[]
        for i in range(17):
            buf=C.create_unicode_buffer(39);sid=C.create_unicode_buffer(192)
            n=W.DWORD(len(sid));ctx=W.DWORD()
            rc=fn(code,None,7,i,buf,C.byref(ctx),sid,C.byref(n))
            if rc==259:return tuple(out)
            _need(rc==0 and i<16 and ctx.value in (1,2,4))
            context={1:'managed',2:'unmanaged',4:'machine'}[ctx.value]
            out.append(v.MsiInstance(buf.value,context,sid.value or None))
        raise Refused()

    def instances(self,code):
        _need(type(code) is str and _GUID.fullmatch(code))
        return self._identities(self.enum,code)

    def postcheck_instances(self,code):
        """Read-only exact selected MSI observation, no installation action.

        For a specific product code Microsoft documents 1605 as not installed
        in the requested context. Accept it only at the first (empty) index
        here, not in the existing identity/preflight path. Any later 1605 or
        other status remains a refusal. The caller also checks raw ARP absence
        and repeats the whole observation under the same actor.
        """
        _need(type(code) is str and _GUID.fullmatch(code))
        def observed(*args):
            rc=self.enum(*args)
            return 259 if rc==1605 and args[3]==0 else rc
        return self._identities(observed,code)

    def prop(self,key,name):
        _need(isinstance(key,v.MsiInstance) and name in _PROPERTIES)
        b=C.create_unicode_buffer(1025);n=W.DWORD(len(b))
        rc=self.info(key.code,key.sid,_CONTEXT[key.context],name,b,C.byref(n))
        _need(rc==0 and len(b.value)==n.value)
        return b.value

