"""PI-08: pure read model for a *single* registered product, never an executor.

Snapshot/Binding/Leaf are internal, bounded observations, not IPC payloads.
A Ticket records modeled consent to a prospective product route. It is not a
worker capability: no launch, registry access, deletion, restore or automatic
second pass exists here. A later worker must implement session-bound one-shot
consent and independently reacquire the facts at the native gate.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re
from .uninstall import Revisions, Selection

_GUID = re.compile(r'\{[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}', re.I | re.ASCII)
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
_SID = re.compile(r'S-1-(?:0|[1-9][0-9]{0,14})(?:-(?:0|[1-9][0-9]{0,9})){1,15}')
_KINDS = frozenset({'aex','prm','blaceplugin','ffx','jsx','jsxbin','ofx_leaf','cep_leaf'})
_ORIGINS = frozenset({'receipt','official_manifest','msi_file_keypath'})

def _id(x):
    return type(x) is str and _ID.fullmatch(x) is not None

def _sid(x):
    if type(x) is not str or len(x)>184 or _SID.fullmatch(x) is None:
        return False
    parts=x.split('-')[2:]
    return int(parts[0])<2**48 and all(int(v)<2**32 for v in parts[1:])

def _ids(xs):
    return type(xs) is frozenset and bool(xs) and all(_id(x) for x in xs)

def _label(x):
    return type(x) is str and 0<len(x)<=256 and bool(x.strip()) and x.isprintable()

class Route(str,Enum):
    BLOCKED='blocked'
    SETTINGS='windows_apps'
    MANAGER='official_manager'
    MSI='review_msi_product'  # Proposed route, not a command.

class Status(str,Enum):
    CANCELLED='cancelled'
    ERROR='error'
    REBOOT_PENDING='reboot_pending'
    NOT_VERIFIED='not_verified'
    REMOVED='removed'

@dataclass(frozen=True)
class MsiInstance:
    code: str
    context: str
    sid: str | None

    def __post_init__(self):
        if (type(self.code) is not str or not _GUID.fullmatch(self.code)
                or self.code.upper()=='{00000000-0000-0000-0000-000000000000}'
                or self.context not in ('machine','managed','unmanaged')
                or (self.sid is not None if self.context=='machine' else not _sid(self.sid))):
            raise ValueError('invalid MSI instance')
        object.__setattr__(self,'code',self.code.upper())

@dataclass(frozen=True)
class ProductRecord:
    """Distinct registered product, not an ARP row or a presentation group."""
    id: str
    identity: MsiInstance | None
    name: str
    version: str
    state: str
    members: frozenset[str]
    hosts: frozenset[str]
    complete: bool
    manager: str | None=None  # Known local UI manual, never a path.

@dataclass(frozen=True)
class ArpRow:
    hive: str
    sid: str | None
    view: str  # "native" is a diagnostic unknown, not an independent/third registry view.
    subkey: str
    identity: MsiInstance | None  # Verified by the provider, never inferred from subkey.

    def __post_init__(self):
        if (self.hive not in ('HKLM','HKU') or self.view not in ('32','64','native')
                or not _label(self.subkey) or any(c in self.subkey for c in '\\/\x00')
                or (self.sid is not None if self.hive=='HKLM' else not _sid(self.sid))
                or (self.identity is not None and not isinstance(self.identity,MsiInstance))):
            raise ValueError('invalid ARP observation')

    @property
    def location(self):
        return self.hive,self.sid,self.view,self.subkey.casefold()

@dataclass(frozen=True)
class Mark:
    """Opaque inventory subject and independently observed file identity/content generation."""
    id: str
    physical: str
    generation: str

    def __post_init__(self):
        if not all(_id(x) for x in (self.id,self.physical,self.generation)):
            raise ValueError('invalid leaf identity')

@dataclass(frozen=True)
class Leaf:
    mark: Mark
    kind: str
    role: str
    source: str
    owners: frozenset[MsiInstance]
    version: str  # Verified owner version, not copied from the user's choice.

@dataclass(frozen=True)
class Binding:
    """Optional exact origin of a separate whole-product choice made from a file."""
    mark: Mark
    identity: MsiInstance
    version: str

@dataclass(frozen=True)
class Choice:
    """Whole product membership/hosts the operator actually reviewed, not a product guess."""
    members: frozenset[str]
    hosts: frozenset[str]
    from_file: Binding | None=None

@dataclass(frozen=True)
class Snapshot:
    # Provider sequence is monotonic within a durable adapter epoch; neither is a clock.
    seq: int
    epoch: str
    revisions: Revisions
    actor_sid: str
    complete: bool  # All relevant worker contexts and BOTH applicable ARP views checked.
    products: tuple[ProductRecord,...]
    arp: tuple[ArpRow,...]
    leaves: tuple[Leaf,...]
    visible: frozenset[str]
    boot: str | None=None  # Optional independently observed system boot generation.

@dataclass(frozen=True)
class Plan:
    route: Route
    reason: str
    identity: MsiInstance | None=None
    product: ProductRecord | None=None
    before: Snapshot | None=None
    choice: Choice | None=None

@dataclass(frozen=True)
class Ticket:
    """For fixture-level outcome reconciliation only. Not a transferable grant."""
    product: ProductRecord
    before: Snapshot
    selection: Selection
    choice: Choice

    @property
    def actor_sid(self):
        return self.before.actor_sid

    @property
    def identity(self):
        return self.product.identity

def _catalog_ok(s):
    return (isinstance(s,Snapshot) and type(s.seq) is int and s.seq>=0 and _id(s.epoch)
            and _sid(s.actor_sid) and isinstance(s.revisions,Revisions)
            and all(_id(x) for x in (s.revisions.inventory,s.revisions.receipts,
                                     s.revisions.selection,s.revisions.evidence))
            and all(type(xs) is tuple for xs in (s.products,s.arp,s.leaves))
            and type(s.visible) is frozenset and all(_id(x) for x in s.visible)
            and all(isinstance(p,ProductRecord) and _id(p.id)
                    and (p.identity is None or isinstance(p.identity,MsiInstance)) for p in s.products)
            and all(isinstance(a,ArpRow) for a in s.arp)
            and all(isinstance(l,Leaf) and isinstance(l.mark,Mark) for l in s.leaves))

def _coverage_complete(s):
    # A provider must attest the actual observed view, including on 32-bit Windows.
    # A process-default ("native") label aliases an unknown concrete view. It is
    # never proof of a separate location, irrespective of snapshot.complete.
    return s.complete is True and all(r.view in ('32','64') for r in s.arp)

def _leaf_index(s):
    # A second item with the same logical OR physical key makes that key ambiguous.
    logical,physical={},{}
    for item in s.leaves:
        for index,key in ((logical,item.mark.id),(physical,item.mark.physical)):
            index[key]=item if key not in index else None
    return logical,physical

def _unique_leaf(index,mark):
    leaf=index[0].get(mark.id)
    return leaf if leaf is not None and leaf.mark==mark and index[1].get(mark.physical) is leaf else None

def _owned(l,key,version):
    return (l is not None and l.version==version and l.role=='payload'
            and l.kind in _KINDS and l.source in _ORIGINS
            and type(l.owners) is frozenset and l.owners==frozenset({key}))

def _ambiguous_arp(s,key):
    locations={r.location for r in s.arp if r.identity==key}
    for r in s.arp:
        if r.identity is not None and r.identity.code==key.code and r.identity!=key:
            return True
        if r.location in locations and (r.identity!=key or
                (r.hive,r.sid) != (('HKLM',None) if key.context=='machine' else ('HKU',key.sid))):
            return True
    return False

def prepare(selection,choice,snapshot,*,actor_sid):
    """Pure preview. Fallback routes have no addressable MSI identity."""
    s=snapshot
    if (not _catalog_ok(s) or s.actor_sid!=actor_sid or not isinstance(selection,Selection)
            or selection.revisions!=s.revisions or len(selection.intents)!=1):
        return Plan(Route.BLOCKED,'stale_or_wrong_actor')
    i=selection.intents[0]
    if i.kind!='product' or i.subject not in selection.visible or i.subject not in s.visible:
        return Plan(Route.BLOCKED,'explicit_visible_whole_product_required')
    rows=[p for p in s.products if p.id==i.subject]
    if not rows:
        return Plan(Route.BLOCKED,'unknown_product')
    p=rows[0]
    if any(row!=p for row in rows):
        return Plan(Route.SETTINGS,'conflicting_product_records')
    manual=Route.MANAGER if p.manager=='maxon' else Route.SETTINGS
    key=p.identity
    if (not _coverage_complete(s) or key is None or p.state!='installed' or p.complete is not True
            or not _label(p.name) or not _label(p.version) or not _ids(p.members) or not _ids(p.hosts)
            or (key.context!='machine' and key.sid!=actor_sid)):
        return Plan(manual,'incomplete_or_unaddressable_product')
    if (any(other!=p for other in s.products if other.identity is not None
            and other.identity.code==key.code) or _ambiguous_arp(s,key)):
        return Plan(manual,'conflicting_instance')
    if (not isinstance(choice,Choice) or not _ids(choice.members) or not _ids(choice.hosts)
            or choice.members!=p.members or choice.hosts!=p.hosts):
        return Plan(manual,'whole_registered_scope_not_selected')
    b=choice.from_file
    if b is not None and (not isinstance(b,Binding) or not isinstance(b.mark,Mark) or b.identity!=key
            or b.version!=p.version or not _owned(_unique_leaf(_leaf_index(s),b.mark),key,p.version)):
        return Plan(manual,'unverified_file_to_product')
    return Plan(Route.MSI,'separate_confirmation_required',key,p,s,choice)

def authorize(shown,selection,choice,current,*,actor_sid,confirmed):
    """Model the second explicit choice. Native anti-replay is a separate PI-07 gate."""
    if confirmed is not True:
        return None
    fresh=prepare(selection,choice,current,actor_sid=actor_sid)
    if fresh.route!=Route.MSI or fresh!=shown:
        return None
    return Ticket(fresh.product,current,selection,choice)

def _fresh(a,s):
    return (isinstance(a,Ticket) and _catalog_ok(s) and _coverage_complete(s)
            and s.actor_sid==a.actor_sid and s.epoch==a.before.epoch and s.seq>a.before.seq
            and s.revisions.inventory!=a.before.revisions.inventory
            and s.revisions.evidence!=a.before.revisions.evidence)

def _absent(a,s):
    if not _fresh(a,s):
        return False
    key=a.identity
    if any(p.id==a.product.id or p.identity is not None and p.identity.code==key.code for p in s.products):
        return False
    locs={r.location for r in a.before.arp if r.identity==key}
    return not any(r.location in locs or r.identity is not None and r.identity.code==key.code for r in s.arp)

def reconcile(ticket,exit_code,after):
    """MSI return codes only. No observation from opening Settings is an MSI completion."""
    if not isinstance(ticket,Ticket) or not _catalog_ok(ticket.before):
        return Status.NOT_VERIFIED
    original=prepare(ticket.selection,ticket.choice,ticket.before,actor_sid=ticket.before.actor_sid)
    if original.route!=Route.MSI or original.product!=ticket.product:
        return Status.NOT_VERIFIED
    if type(exit_code) is not int:
        return Status.NOT_VERIFIED
    if exit_code==1602:
        return Status.CANCELLED
    if exit_code in (1641,3010):
        if (_absent(ticket,after) and _id(ticket.before.boot) and _id(after.boot)
                and ticket.before.boot!=after.boot):
            return Status.REMOVED
        return Status.REBOOT_PENDING
    if exit_code==1605:
        return Status.NOT_VERIFIED
    if exit_code!=0:
        return Status.ERROR
    return Status.REMOVED if _absent(ticket,after) else Status.NOT_VERIFIED

def preview_remainders(ticket,exit_code,after):
    """Read-only candidates for an independent PI-06 preview. No target paths or actions.

    Only identical, exclusively attributable leaves witnessed both before and after;
    no discovery by family/name, no reference to prior quarantines. More files may
    remain: lack of evidence excludes them rather than guessing ownership.
    """
    if reconcile(ticket,exit_code,after)!=Status.REMOVED:
        return ()
    key=ticket.identity
    preindex,postindex=_leaf_index(ticket.before),_leaf_index(after)
    result=[]
    for before in ticket.before.leaves:
        m=before.mark
        post=_unique_leaf(postindex,m)
        if (_unique_leaf(preindex,m) is before and _owned(before,key,ticket.product.version)
                and _owned(post,key,ticket.product.version) and before.kind==post.kind):
            result.append(m)
    return tuple(sorted(result,key=lambda m:m.id))

