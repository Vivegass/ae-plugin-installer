"""K6: Qt generalized catalog adapter, fixture-only until native detail bridge is provisioned.
No process launcher, trust issuer, file hash scan, registry, or installed-plugin write.
"""
from __future__ import annotations
from dataclasses import dataclass
from enum import IntEnum, Enum, auto
import struct
import re
import ctypes as C
from functools import lru_cache
from time import monotonic
from PySide6.QtCore import QObject, QTimer, Signal, Qt
from . import inventory as I, ui_preview, ui_artifact_gate as W

MAGIC = 0x50364B01
LIMIT = 2
TTL = 30.
_RESULT = struct.Struct("<II16s16sI")
_ITEM = struct.Struct("<I16s32sHH240s80sI")
_STAMP = struct.Struct("<Q16sQ16sQqqI64s")

class Verb(IntEnum):
    CATALOG=1; PUT=2; RESTORE=3; RECEIPTS=4; DESCRIBE=5

class State(IntEnum):
    AVAILABLE=1; ACTIVE=2

def _need(x):
    if not x:
        raise ValueError("invalid or incomplete catalog evidence")

def _nonzero(x,n):
    return type(x) is bytes and len(x)==n and any(x)

@lru_cache(maxsize=1)
def _unicode_functions():
    # Exact Windows WCHAR predicates from native valid_detail/plain.
    # Loading these DLLs never executes a vendor plugin or accesses the registry.
    category=C.WinDLL("kernel32.dll",winmode=0x800,use_last_error=True).GetStringTypeW
    category.argtypes=(C.c_uint32,C.c_wchar_p,C.c_int,C.POINTER(C.c_ushort))
    category.restype=C.c_int
    normalized=C.WinDLL("Normaliz.dll",winmode=0x800,use_last_error=True).IsNormalizedString
    normalized.argtypes=(C.c_int,C.c_wchar_p,C.c_int);normalized.restype=C.c_int
    return category,normalized

def _text(x,n):
    _need(type(x) is str and 0<len(x)<=n and x==x.strip(" "))
    _need(all(0<ord(c)<=0xffff and not 0xd800<=ord(c)<=0xdfff for c in x))
    try:
        category,normalized=_unicode_functions()
        _need(bool(normalized(1,x,len(x))))
        for c in x:
            flags=C.c_ushort()
            _need(bool(category(1,c,1,C.byref(flags))) and (bool(flags.value&0x0104) or c in " .+_-()"))
    except (AttributeError,OSError) as exc:raise ValueError("Windows text predicate unavailable") from exc
    return x

def _u16(count, raw, n):
    _need(0<count<=n and not any(raw[count*2:]))
    return _text(raw[:count*2].decode("utf-16-le"),n)

@dataclass(frozen=True)
class Item:
    state: State
    key: bytes
    label: str
    group: str
    count: int

@dataclass(frozen=True)
class Detail:
    """Projection of a single protected Target under the same native list challenge.
    Not a source of authority on its own. The shipping broker must independently
    build it from that exact selected policy/receipt; fixture objects are not proofs.
    """
    state: State
    key: bytes
    original: bytes        # exact h::Stamp, 140 bytes
    policy: bytes          # exact protected version digest
    source_record: bytes   # exact protected source digest
    effects: tuple[str,...]
    @property
    def physical(self):
        return W.stamp(b"PI_ARTIFACT_PREVIEW_V1 "+self.original.hex().encode()+b"\n").physical

@dataclass(frozen=True)
class Reply:
    # Supplied from the independently observed fresh native greeting for THIS
    # one-shot request. Never derive it from Result/Detail. Fixture-only here;
    # each catalog, describe, receipt listing and mutation needs its own native session.
    challenge: bytes
    result: bytes
    items: tuple[bytes,...]=()
    detail: bytes|None=None

@dataclass(frozen=True)
class Entry:
    item: Item
    detail: Detail|None

def decode(verb, reply, requested=b""):
    """Read K6 magic + unchanged packed K4 Result/Item frames."""
    _need(type(reply)is Reply and type(verb)is Verb and _nonzero(reply.challenge,16))
    _need(type(reply.result)is bytes and len(reply.result)==_RESULT.size and type(reply.items)is tuple and reply.detail is None)
    magic,v,challenge,answer,count=_RESULT.unpack(reply.result)
    _need(magic==MAGIC and v==verb and challenge==reply.challenge)
    if verb in (Verb.PUT,Verb.RESTORE):
        _need(_nonzero(answer,16) and not count and not reply.items and reply.detail is None)
        _need(verb!=Verb.RESTORE or answer==requested)
        return answer
    _need(not any(answer) and count==len(reply.items)<=LIMIT and reply.detail is None)
    rows={}
    for raw in reply.items:
        _need(type(raw)is bytes and len(raw)==_ITEM.size)
        t,q,k,n,g,l,group,c=_ITEM.unpack(raw)
        state=State(t)
        if state is State.AVAILABLE:
            _need(verb is Verb.CATALOG and not any(q) and _nonzero(k,32));key=k
        else:
            _need(not any(k) and _nonzero(q,16));key=q
        _need(1<=c<=4 and (state,key) not in rows)
        label=_u16(n,l,120)
        _need(label.lower().endswith(".aex") and len(label)>4)
        rows[state,key]=Entry(Item(state,key,label,_u16(g,group,40),c),None)
    _need(verb in (Verb.CATALOG,Verb.RECEIPTS))
    return tuple(rows.values())

def describe(item,reply):
    """K6 read-only describe(5): Result44 + Detail608, challenge and exact opaque key."""
    _need(type(item)is Item and type(reply)is Reply and _nonzero(reply.challenge,16))
    _need(type(reply.result)is bytes and len(reply.result)==44 and type(reply.items)is tuple and len(reply.items)==0 and type(reply.detail)is bytes and len(reply.detail)==608)
    magic,v,challenge,receipt,count=_RESULT.unpack(reply.result)
    _need(magic==MAGIC and v==Verb.DESCRIBE and challenge==reply.challenge and count==1)
    raw=reply.detail
    m,state,challenge,q,k,policy,source=struct.unpack_from("<II16s16s32s32s32s",raw)
    _need(m==MAGIC and state==item.state and challenge==reply.challenge)
    if item.state is State.AVAILABLE:
        _need(not any(q) and not any(receipt) and k==item.key and _nonzero(k,32))
    else:
        _need(not any(k) and receipt==q==item.key and _nonzero(q,16))
    _need(_nonzero(policy,32) and _nonzero(source,32))
    count,=struct.unpack_from("<I",raw,276)
    _need(count==item.count and 1<=count<=4)
    names=[]
    for i in range(4):
        pos=280+82*i; n,=struct.unpack_from("<H",raw,pos); words=raw[pos+2:pos+82]
        if i<count:names.append(_u16(n,words,40))
        else:_need(not n and not any(words))
    _need(len(set(names))==len(names))
    d=Detail(item.state,item.key,raw[136:276],policy,source,tuple(names))
    _need(bool(d.physical))
    return d

@dataclass(frozen=True)
class Selection:
    rev: str
    epoch: int
    subject: str
    root: str
    physical: str
    label: str
    display_path: str

def selected(snapshot,*,active,checked,visible,epoch,scope_root):
    if (type(snapshot)is not I.InventorySnapshot or not snapshot.complete or len(snapshot.entries)>4096
        or type(active)is not str or type(checked)is not tuple or checked!=(active,) or visible is not True
        or type(epoch)is not int or epoch<0):
        return None
    matches=[row for row in snapshot.entries if ui_preview.subject_id(row)==active]
    if len(matches)!=1:
        return None
    r=matches[0]
    if (r.kind!="aex" or r.root.kind!="mediacore" or str(r.root.path)!=scope_root
        or r.source!="filesystem" or r.identity_kind!="file_id" or r.physical_presence!="present"
        or not re.fullmatch(r"fs:[0-9a-f]{1,16}:[0-9a-f]{1,32}",r.physical_id)
        or sum(x.physical_id==r.physical_id for x in snapshot.entries)!=1
        or sum(x.root==r.root and x.status=="scanned" for x in snapshot.root_reports)!=1):
        return None
    return Selection(snapshot.revision,epoch,active,scope_root,r.physical_id,r.relative.name,str(r.location))

class PaneContext(W.PaneSelection):
    """Reuse the actual G4/G6b window/tab/host/tree generation, not file-name ownership."""
    def context(self):
        p=self.p
        if not self.w.isVisible() or self.w.isMinimized() or getattr(self.w,"session",None) is not None:
            return None
        return p._view_epoch,self.serial,self.tabs.currentIndex()
    def __call__(self):
        p=self.p
        if self.context() is None or self.tabs.currentWidget() is not p or not p._snapshot_stamp or p._active is None or p._selected!={p._active}:
            return None
        pair=p._leaves.get(p._active)
        if not pair:return None
        item=pair[0];visible=item.treeWidget() is p.tree and not item.isHidden()
        anc=item.parent()
        while visible and anc is not None:
            visible=not anc.isHidden() and anc.isExpanded();anc=anc.parent()
        if visible!=self.was_visible:
            self.invalidate();self.was_visible=visible
        i,j=p._view_epoch,self.serial
        return selected(p._saved_snapshot,active=p._subjects.get(p._active),checked=(p._subjects.get(p._active),),
                        visible=visible,epoch=(i+j)*(i+j+1)//2+j,scope_root=self.root)

class Phase(Enum):
    BLOCKED=auto(); IDLE=auto(); READING=auto(); INSPECTED=auto(); REVIEW=auto()
    SENT=auto(); UNCERTAIN=auto(); DONE=auto(); CLOSED=auto()

@dataclass(frozen=True)
class Offer:
    action: Verb
    entry: Entry
    selection: Selection|None
    context: tuple
    generation: int
    expires: float
    known_receipts: tuple[bytes,...]
    @property
    def effects(self): return self.entry.detail.effects
    @property
    def digest(self): return _STAMP.unpack(self.entry.detail.original)[-1].decode("ascii")

def _same_object(a,b):
    # Compare immutable facts, not state-specific receipt/selection keys.
    return (a.original,a.policy,a.source_record,a.effects)==(b.original,b.policy,b.source_record,b.effects)

class Ledger(QObject):
    """One local fixture session; not persistent authorization or a recovery journal."""
    advanced=Signal()
    def __init__(self):
        super().__init__();self._generation=0;self.pending=None;self.uncertain=False
    @property
    def generation(self):return self._generation
    def may_restore(self,entry):
        if self.pending is None:return True
        if not self.uncertain or not _same_object(self.pending.entry.detail,entry.detail):return False
        if self.pending.action is Verb.PUT:
            # A receipt already present before the attempted PUT cannot be
            # its new recovery receipt, even if a corrupt view rebinds its facts.
            return entry.item.key not in self.pending.known_receipts
        return self.pending.entry.item.key==entry.item.key
    def begin(self,o):
        if self.generation!=o.generation:return False
        if o.action is Verb.PUT and self.pending is not None:return False
        if o.action is Verb.RESTORE and not self.may_restore(o.entry):return False
        self._generation+=1;self.pending=o;self.uncertain=False
        return True
    def owns(self,o):return self.pending is o and self.generation==o.generation+1

class FixturePort:
    """Scripted synthetic responses only; no external processes, path or command input."""
    def __init__(self,ledger):
        if type(ledger)is not Ledger:raise TypeError("fixture only")
        self.ledger=ledger;self.calls=[];self.answers=[]
    def exchange(self,verb,key):
        if type(verb)is not Verb or not ((verb in (Verb.RECEIPTS,Verb.CATALOG) and key==b"")
            or (verb is Verb.DESCRIBE and (_nonzero(key,32) or _nonzero(key,16))) or (verb is Verb.PUT and _nonzero(key,32)) or (verb is Verb.RESTORE and _nonzero(key,16))):
            raise ValueError("invalid fixture intent")
        self.calls.append((verb,key))
        if not self.answers:raise RuntimeError("no response")
        answer=self.answers.pop(0)
        if isinstance(answer,Exception):raise answer
        return answer

class Controller(QObject):
    changed=Signal();refreshNeeded=Signal()
    def __init__(self,current,fixture=None,parent=None):
        super().__init__(parent)
        if fixture is not None and type(fixture)is not FixturePort:raise TypeError("no production transport")
        self.current=current;self.port=fixture;self.offer=None;self.rows=()
        self._serial=0;self._consent=False;self._readgen=None;self._inspect=None
        self.phase=Phase.BLOCKED if fixture is None else Phase.UNCERTAIN if fixture.ledger.pending else Phase.IDLE
        self.message="No trusted broker detail provider" if fixture is None else "Inspect before acting"
        if fixture:fixture.ledger.advanced.connect(self._peer_advanced)
    @property
    def ledger(self):return self.port.ledger
    def _set(self,phase,message):
        self.phase=phase;self.message=message;self.changed.emit()
    def _clear(self):
        self._serial+=1;self.offer=None;self._consent=False;self.rows=();self._inspect=None;self._readgen=None
    def _readcontext(self):
        if self.phase in (Phase.CLOSED,Phase.BLOCKED):return None
        try:return self.current.context()
        except Exception:return None
    def _select(self):
        if self.phase in (Phase.CLOSED,Phase.BLOCKED):return None
        try:return self.current()
        except Exception:return None
    def _readable(self):
        return self.port is not None and self.phase in (Phase.IDLE,Phase.UNCERTAIN,Phase.INSPECTED,Phase.DONE)
    def _idle(self):
        return Phase.UNCERTAIN if self.ledger.pending else Phase.IDLE
    def _peer_advanced(self):
        if self.phase in (Phase.REVIEW,Phase.READING,Phase.INSPECTED):
            self._clear();self._set(self._idle(),"Another window advanced the ledger; inspect again")
    def cancel(self):
        if self.phase is Phase.SENT:self._unknown();return
        if self.phase in (Phase.REVIEW,Phase.READING,Phase.INSPECTED):
            self._clear();self._set(self._idle(),"Preview cancelled")
    def close(self):
        if self.phase is Phase.SENT:self._unknown()
        if self.phase is not Phase.CLOSED:
            self._clear();self._set(Phase.CLOSED,"Closed")
    def _read(self,verb,selection=None):
        if not self._readable():return False
        phase=self.phase;before=self._serial;ledger=self.ledger;g=ledger.generation
        context=self._readcontext()
        if (context is None or self.phase is not phase or self._serial!=before or not self._readable()
            or ledger.generation!=g):return False
        if ledger.pending is not None and (verb is not Verb.RECEIPTS or not ledger.uncertain):return False
        self._clear();serial=self._serial;self._readgen=g;expires=monotonic()+TTL
        self._set(Phase.READING,"Reading protected catalog" if verb is Verb.CATALOG else "Inspecting active receipts")
        def same():return self.phase is Phase.READING and self._serial==serial and ledger.generation==g
        def fresh():
            if not same():return False
            if verb is Verb.CATALOG and (self._select()!=selection or not same()):return False
            return same() and self._readcontext()==context and same() and monotonic()<expires
        if not same():return False
        def finish():
            if not same():return
            try:
                _need(fresh())
                rows=decode(verb,self.port.exchange(verb,b""))
                projected=[];seen=set()
                for e in rows:
                    _need(fresh())
                    # Exact opaque detail, not filename/path lookup. No reply means read-only.
                    try:
                        evidence=self.port.exchange(Verb.DESCRIBE,e.item.key)
                    except Exception:
                        projected.append(e);continue
                    d=describe(e.item,evidence)
                    _need(d.physical not in seen);seen.add(d.physical)
                    projected.append(Entry(e.item,d))
                rows=tuple(projected)
                _need(fresh())
                if verb is Verb.CATALOG:
                    _need(all(e.detail is not None for e in rows))
                    matches=[e for e in rows if e.item.state is State.AVAILABLE and e.detail is not None
                        and e.detail.physical==selection.physical and e.item.label==selection.label]
                    _need(len(matches)==1)
                    self.rows=rows
                    self.offer=Offer(Verb.PUT,matches[0],selection,context,g,expires,
                        tuple(e.item.key for e in rows if e.item.state is State.ACTIVE))
                    self._set(Phase.REVIEW,"Confirm whole file and all declared effects")
                else:
                    self.rows=rows;self._inspect=(context,g,expires)
                    self._set(Phase.INSPECTED,"Active receipts; explicitly choose a file to restore")
            except Exception:
                if same():self.cancel()
        QTimer.singleShot(0,self,finish)
        return True
    def preview(self):
        if not self._readable() or self.ledger.pending is not None:return False
        phase=self.phase;serial=self._serial;g=self.ledger.generation
        selection=self._select()
        return (type(selection)is Selection and self.phase is phase and self._serial==serial
                and self.ledger.generation==g and self._read(Verb.CATALOG,selection))
    def inspect_receipts(self):
        return self._read(Verb.RECEIPTS)
    def preview_restore(self,entry):
        if self.phase is not Phase.INSPECTED or self._inspect is None or not any(e is entry for e in self.rows) or entry.detail is None:return False
        inspected=self._inspect
        ctx,g,expires=inspected
        if (self._readcontext()!=ctx or self.phase is not Phase.INSPECTED or self._inspect is not inspected
            or not any(e is entry for e in self.rows) or not all(e.detail is not None for e in self.rows)
            or self.ledger.generation!=g or monotonic()>=expires or not self.ledger.may_restore(entry)):return False
        self._consent=False;self.offer=Offer(Verb.RESTORE,entry,None,ctx,g,expires,tuple(e.item.key for e in self.rows))
        self._set(Phase.REVIEW,"Confirm restoring exact active receipt")
        return True
    def consent(self,o,checked):
        if self.phase is Phase.REVIEW and o is self.offer:self._consent=checked is True
    def submit(self,o):
        if self.phase is not Phase.REVIEW or o is not self.offer or not self._consent:return False
        match=(o.action is Verb.RESTORE or self._select()==o.selection) and self._readcontext()==o.context
        if self.phase is not Phase.REVIEW or o is not self.offer:return False
        l=self.ledger
        if not match or not self._consent or monotonic()>=o.expires or not l.begin(o):
            self.cancel();return False
        serial=self._serial;self._consent=False
        self._set(Phase.SENT,"One request; await durable receipt")
        l.advanced.emit()
        def owns():return self.phase is Phase.SENT and self._serial==serial and l.owns(o)
        def finish():
            if not owns():return
            match=(o.action is Verb.RESTORE or self._select()==o.selection) and self._readcontext()==o.context
            if not owns():return
            if not match or monotonic()>=o.expires:self._unknown();return
            try:
                receipt=decode(o.action,self.port.exchange(o.action,o.entry.item.key),o.entry.item.key)
                _need(o.action is Verb.RESTORE or receipt not in o.known_receipts)
            except Exception:
                if owns():self._unknown()
                return
            if not owns():return
            l.pending=None;l.uncertain=False
            self._clear();self._set(Phase.DONE,"Receipt returned; rescan and inspect actual state")
            self.refreshNeeded.emit()
        QTimer.singleShot(0,self,finish)
        return True
    def _unknown(self):
        if self.phase is not Phase.SENT:return
        self.ledger.uncertain=True;self._clear()
        self._set(Phase.UNCERTAIN,"No confirmed result. Inspect native receipts; never retry automatically.")
        self.refreshNeeded.emit()


# Optional side-details integration seam. Existing MainWindow decides where to dock it.
# The list and checked consent are projections of the exact current offer object.
from PySide6.QtWidgets import QWidget,QVBoxLayout,QHBoxLayout,QLabel,QListWidget,QCheckBox,QPushButton,QSizePolicy

class ReviewPanel(QWidget):
    def __init__(self,controller,parent=None):
        super().__init__(parent);self.ctrl=controller;self._bound=None;self._listed=()
        layout=QVBoxLayout(self);layout.setContentsMargins(8,8,8,8);layout.setSpacing(6)
        self.title=QLabel("Сведения о файле");layout.addWidget(self.title)
        self.body=QLabel();self.body.setWordWrap(True);self.body.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred);self.body.setTextFormat(Qt.TextFormat.PlainText);layout.addWidget(self.body)
        self.path=QLabel();self.path.setWordWrap(True);self.path.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
        self.path.setTextFormat(Qt.TextFormat.PlainText);self.path.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse);layout.addWidget(self.path)
        self.roster=QLabel();layout.addWidget(self.roster)
        self.effects=QListWidget();self.effects.setMinimumWidth(0);self.effects.setMaximumHeight(108);self.effects.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred);layout.addWidget(self.effects);layout.addStretch(1)
        self.check=QCheckBox("Подтверждаю весь файл");layout.addWidget(self.check)
        row=QHBoxLayout();self.inspect=QPushButton("Квитанции");self.execute=QPushButton("Проверить");row.addWidget(self.inspect);row.addWidget(self.execute);layout.addLayout(row)
        self.check.toggled.connect(self._checked);self.execute.clicked.connect(self._execute)
        self.inspect.clicked.connect(controller.inspect_receipts);self.effects.currentRowChanged.connect(self._row_changed)
        controller.changed.connect(self.render);self.render()
    def _checked(self,checked):
        self.ctrl.consent(self._bound,checked);self._row_changed()
    def _row_changed(self,*_):
        self.execute.setEnabled((self.ctrl.phase is Phase.REVIEW and self._bound is self.ctrl.offer and self.check.isChecked())
                                or (self.ctrl.phase is Phase.INSPECTED and 0<=self.effects.currentRow()<len(self._listed)
                                    and self._listed[self.effects.currentRow()].detail is not None
                                    and all(e.detail is not None for e in self._listed) and self.ctrl.ledger.may_restore(self._listed[self.effects.currentRow()]))
                                or self.ctrl.phase in (Phase.IDLE,Phase.DONE))
    def _execute(self):
        if self.ctrl.phase is Phase.REVIEW:
            self.ctrl.submit(self._bound)
        elif self.ctrl.phase is Phase.INSPECTED and 0<=self.effects.currentRow()<len(self._listed):
            self.ctrl.preview_restore(self._listed[self.effects.currentRow()])
        elif self.ctrl.phase in (Phase.IDLE,Phase.DONE):
            self.ctrl.preview()
    def render(self):
        o=self.ctrl.offer if self.ctrl.phase is Phase.REVIEW else None
        self._bound=o;self._listed=self.ctrl.rows if self.ctrl.phase is Phase.INSPECTED else ()
        self.check.blockSignals(True);self.check.setChecked(False);self.check.blockSignals(False)
        selected_path=o.selection.display_path if o is not None and o.selection is not None else ""
        self.path.setVisible(bool(selected_path));self.path.setToolTip(selected_path)
        self.path.setText("\u041f\u0443\u0442\u044c:\n"+"\n".join(selected_path[i:i+28] for i in range(0,len(selected_path),28)) if selected_path else "")
        self.check.setEnabled(o is not None);self.effects.clear();self.roster.setText('');self.roster.setVisible(o is not None or bool(self._listed));self.effects.setVisible(o is not None or bool(self._listed))
        if o is not None:
            action="Карантин" if o.action is Verb.PUT else "Восстановление"
            self.body.setText(f"{action}: {o.entry.item.label}\n{o.entry.item.group}\nID: {o.entry.detail.physical}\nSHA-256:\n{o.digest[:32]}\n{o.digest[32:]}");self.body.setToolTip(o.digest)
            self.roster.setText(f'\u0412\u0441\u0435 \u044d\u0444\u0444\u0435\u043a\u0442\u044b ({len(o.effects)})');self.effects.addItems(list(o.effects))
            self.execute.setText("Подтвердить")
        elif self._listed:
            self.roster.setText(f'{len(self._listed)} \u0444\u0430\u0439\u043b\u0430');self.body.setText("Активные квитанции")
            for e in self._listed:self.effects.addItem(f"{e.item.label} · {e.item.group} · {e.item.count}")
            self.execute.setText("Проверить возврат")
        else:
            labels={Phase.BLOCKED:"Нет доверенного провайдера",Phase.IDLE:"Выберите один файл",Phase.READING:"Чтение сведений",
                    Phase.SENT:"Ожидается результат",Phase.UNCERTAIN:"Исход неизвестен. Проверьте квитанции.",
                    Phase.DONE:"Получена квитанция. Обновите список.",Phase.INSPECTED:"Активных квитанций нет",Phase.CLOSED:"Закрыто"}
            self.body.setText(labels.get(self.ctrl.phase,""))
            self.execute.setText("Проверить")
        self.inspect.setEnabled(self.ctrl.phase in (Phase.IDLE,Phase.UNCERTAIN,Phase.INSPECTED,Phase.DONE))
        self._row_changed()
