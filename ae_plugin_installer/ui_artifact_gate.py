"""Fixture-only W1J UI adapter. Never launches binaries or supplies a production authority."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
import re
import struct
from time import monotonic
from uuid import uuid4

from PySide6.QtCore import QObject, QTimer, Signal, QEvent
from ae_plugin_installer import inventory as I, ui_preview

# Mirrors packed x64 h::Stamp: parent vol/ID, file vol/ID, size, created/written,
# attributes and ASCII digest. No paths or plugin names are accepted on the wire.
_WIRE = struct.Struct("<Q16sQ16sQqqI64s")
_PARTS = ("BorisFX", "Continuum", "Borders.aex")
_NONE = "Не подключено: для Borders.aex не подтверждена доверенная установка клиента и брокера."
_ID = re.compile(rb"[0-9a-f]{32}")
_TTL = 30.0


@dataclass(frozen=True)
class Selection:
    rev: str
    epoch: int
    subject: str
    root: str
    physical: str


def selected(snapshot, *, active, checked, visible, epoch, scope_root):
    """Call from G4's structural epoch + current tab/host, never from a saved QAction."""
    if (type(snapshot) is not I.InventorySnapshot or snapshot.cancelled or not snapshot.complete
        or type(epoch) is not int or epoch < 0 or type(active) is not str
        or len(snapshot.entries)>4096 or type(checked) is not tuple or checked != (active,) or visible is not True):
        return None
    matches = [r for r in snapshot.entries if ui_preview.subject_id(r) == active]
    if len(matches) != 1:
        return None
    r = matches[0]
    if (r.kind != "aex" or r.root.kind != "mediacore" or str(r.root.path) != scope_root
        or r.relative.parts != _PARTS or r.source != "filesystem" or r.identity_kind != "file_id"
        or r.physical_presence != "present" or sum(e.physical_id == r.physical_id for e in snapshot.entries) != 1
        or not re.fullmatch(r"fs:[0-9a-f]{1,16}:[0-9a-f]{1,32}", r.physical_id)
        or sum(x.root == r.root and x.status == "scanned" for x in snapshot.root_reports) != 1):
        return None
    return Selection(snapshot.revision,epoch,active,scope_root,r.physical_id)


@dataclass(frozen=True)
class Stamp:
    wire: bytes
    physical: str
    size: int


@dataclass(frozen=True)
class Receipt:
    id: bytes

    def __post_init__(self):
        if type(self.id) is not bytes or not _ID.fullmatch(self.id) or self.id==b"0"*32:
            raise ValueError("invalid operation id")


def _line(out, tag, digits):
    if type(out) is not bytes or len(out) > len(tag) + digits + 3:
        raise ValueError("invalid bounded reply")
    m = re.fullmatch(tag + rb" ([0-9a-f]{" + str(digits).encode() + rb"})\r?\n",out)
    if not m:
        raise ValueError("invalid exact protocol reply")
    return m[1]


def stamp(out):
    wire = _line(out, b"PI_ARTIFACT_PREVIEW_V1", _WIRE.size*2)
    pv, pid, vol, fid, size, _, _, _, sha = _WIRE.unpack(bytes.fromhex(wire.decode("ascii")))
    if (pv == 0 or pv != vol or not any(pid) or not any(fid) or fid == pid
        or not 0 < size <= 128*1024*1024 or not re.fullmatch(rb"[0-9a-f]{64}",sha)):
        raise ValueError("invalid stamp")
    return Stamp(wire, f"fs:{vol:x}:{int.from_bytes(fid,'little'):x}", size)


def receipt(out):
    val = _line(out,b"PI_ARTIFACT_RECEIPT_V1",32)
    if val == b"0"*32:
        raise ValueError("invalid receipt")
    return Receipt(val)


class Phase(Enum):
    BLOCKED=auto(); IDLE=auto(); READING=auto(); REVIEW=auto()
    SENT=auto(); CHECK_JOURNAL=auto(); RECEIPTED=auto(); CLOSED=auto()


@dataclass(frozen=True)
class Offer:
    action: str
    nonce: str
    selection: Selection|None
    stamp: Stamp|None
    previous: Receipt|None
    expires: float
    ledger_generation: int


class PaneSelection(QObject):
    """G4 v2 read-only projection; no production signal/action is installed by import."""
    def __init__(self,window,pane,tabs,host,scope_root):
        super().__init__(window)
        self.w,self.p,self.tabs,self.root = window,pane,tabs,scope_root
        self.serial=0
        self.was_visible=None
        for signal in (tabs.currentChanged,host.currentIndexChanged,pane.tree.itemExpanded,
                       pane.tree.itemCollapsed,pane.tree.bulk_structure_changed):
            signal.connect(self.invalidate)
        window.installEventFilter(self)

    def invalidate(self,*_):
        self.serial+=1

    def eventFilter(self,obj,ev):
        if obj is self.w and ev.type() in (QEvent.Type.Close,QEvent.Type.Hide,QEvent.Type.WindowStateChange):
            self.invalidate()
        return False

    def __call__(self):
        p=self.p
        if not self.w.isVisible() or self.w.isMinimized() or self.tabs.currentWidget() is not p:
            return None
        if getattr(self.w,"session",None) is not None or not p._snapshot_stamp or p._active is None or p._selected!={p._active}:
            return None
        pair=p._leaves.get(p._active)
        if not pair:return None
        item=pair[0];visible=item.treeWidget() is p.tree and not item.isHidden()
        anc=item.parent()
        while visible and anc is not None:
            visible=not anc.isHidden() and anc.isExpanded()
            anc=anc.parent()
        if visible!=self.was_visible:
            self.invalidate();self.was_visible=visible
        # Injective combination of G4's view epoch and the adapter's window/visibility epoch.
        i,j=p._view_epoch,self.serial
        epoch=(i+j)*(i+j+1)//2+j
        subject=p._subjects.get(p._active)
        return selected(p._saved_snapshot,active=subject,checked=(subject,),visible=visible,
                        epoch=epoch,scope_root=self.root)


class FixtureLedger(QObject):
    """One GUI-thread fixture session. Neither persistent authority nor recovery API."""
    advanced = Signal()

    def __init__(self):
        super().__init__()
        self.pending = None
        self.active = None
        self._generation = 0

    @property
    def generation(self):
        return self._generation

    def begin(self, offer):
        # No callbacks between compare and claim on the GUI thread. Active alone
        # can repeat after a complete put/restore, as can a fixture receipt ID.
        if (self._generation != offer.ledger_generation or self.pending is not None
                or self.active != offer.previous):
            return False
        self._generation += 1
        self.pending = offer.nonce
        return True

    def owns(self, offer):
        return self._generation == offer.ledger_generation + 1 and self.pending == offer.nonce


class FixturePort:
    """No OS calls. Fakes prepared replies only; cannot become a production runner."""
    def __init__(self, ledger, scope_root, preview):
        if type(ledger) is not FixtureLedger:
            raise TypeError("fixture only")
        self.ledger, self.scope_root, self.preview = ledger, scope_root, preview
        self.fault = False
        self.calls = []
        self.put_id = b"a"*32

    def read(self):
        self.calls.append(("--artifact-preview",))
        return 0,self.preview

    def send(self,offer):
        if offer.action == "put":
            self.calls.append(("--artifact-put",offer.stamp.wire))
            code, out = 0, b"PI_ARTIFACT_RECEIPT_V1 " + self.put_id + b"\n"
        else:
            self.calls.append(("--artifact-restore",offer.previous.id))
            code, out = 0, b"PI_ARTIFACT_RECEIPT_V1 " + offer.previous.id + b"\n"
        return (78,b"") if self.fault else (code,out)


class ArtifactController(QObject):
    changed = Signal()
    refreshNeeded = Signal()

    def __init__(self,current,fixture=None,parent=None):
        super().__init__(parent)
        if fixture is not None and type(fixture) is not FixturePort:
            raise TypeError("no native provider is admitted")
        self._current, self._port = current, fixture
        self._gen = 0
        self._reading_version = None
        if fixture is not None:
            fixture.ledger.advanced.connect(self._peer_advanced)
        self._offer = None
        self._consent = False
        self._deadline = None
        self.phase = Phase.BLOCKED if fixture is None else (
            Phase.CHECK_JOURNAL if fixture.ledger.pending else Phase.IDLE)
        self.message = _NONE if fixture is None else "Тестовый режим. Файлы не изменяются."

    @property
    def offer(self): return self._offer

    def _set(self,phase,msg):
        self.phase,self.message=phase,msg
        self.changed.emit()

    def _clear(self):
        self._gen += 1
        self._offer = None
        self._consent = False
        self._deadline = None

    def _peer_advanced(self):
        current = self._port.ledger.generation
        if ((self.phase is Phase.READING and self._reading_version != current)
                or (self.phase is Phase.REVIEW and self._offer.ledger_generation != current)):
            self.cancel()

    def _selection(self):
        try:
            return self._current()
        except Exception:
            return None

    def _available(self):
        return (self._port is not None and self.phase in (Phase.IDLE,Phase.RECEIPTED)
                and self._port.ledger.pending is None)

    def preview(self):
        if not self._available() or self._port.ledger.active is not None:
            return False
        ledger=self._port.ledger
        version=ledger.generation
        s=self._selection()
        if (type(s) is not Selection or s.root != self._port.scope_root
                or ledger.generation != version or ledger.active is not None
                or not self._available()):
            return False
        self._clear();gen=self._gen;self._reading_version=version
        self._deadline = monotonic()+_TTL
        self._set(Phase.READING,"Проверяется выбранный файл.")
        def read():
            def reading():
                return (self.phase is Phase.READING and self._gen == gen
                        and ledger.generation == version)
            if not reading(): return
            try:
                code,out=self._port.read()
                if type(code) is not int or code != 0: raise ValueError()
                st=stamp(out)
                if (self._selection()!=s or not reading() or s.physical!=st.physical or monotonic()>=self._deadline
                    or self._port.ledger.pending is not None or self._port.ledger.active is not None):
                    raise ValueError()
            except Exception:
                # A nested Qt loop may already have started a NEW preview.
                if self.phase is Phase.READING and self._gen == gen: self.cancel()
                return
            self._offer=Offer("put",uuid4().hex,s,st,None,self._deadline,version)
            self._set(Phase.REVIEW,"Borders.aex: будет перемещён весь файл, включая все эффекты внутри. Папка общая для приложений Adobe.")
        QTimer.singleShot(0,self,read);return True

    def preview_restore(self):
        if not self._available() or type(self._port.ledger.active) is not Receipt:
            return False
        self._clear()
        self._offer=Offer("restore",uuid4().hex,None,None,self._port.ledger.active,monotonic()+_TTL,self._port.ledger.generation)
        self._set(Phase.REVIEW,"Вернуть файл по квитанции? Существующий файл не заменяется.")
        return True

    def consent(self,offer,checked):
        if self.phase is Phase.REVIEW and offer is self._offer:
            self._consent=checked is True

    def _valid(self,o):
        l=self._port.ledger
        return (monotonic()<o.expires and l.pending is None and l.generation==o.ledger_generation and
            ((o.action=="put" and l.active is None and self._selection()==o.selection)
             or (o.action=="restore" and o.previous==l.active)))

    def submit(self,offer):
        if self.phase is not Phase.REVIEW or offer is not self._offer or not self._consent:
            return False
        valid=self._valid(offer)
        # Selection is injected and may process Qt events. Never consume a
        # replacement offer/consent or claim a ledger changed by those events.
        if self.phase is not Phase.REVIEW or offer is not self._offer:
            return False
        l=self._port.ledger
        if not valid or not self._consent or monotonic()>=offer.expires or not l.begin(offer):
            self.cancel();return False
        gen=self._gen
        self._consent=False
        self._set(Phase.SENT,"Ожидание результата. Повторный запуск запрещён.")
        # Signal handlers may close/cancel; they must never dispatch after cancellation.
        l.advanced.emit()
        def owns():
            return self.phase is Phase.SENT and self._gen==gen and l.owns(offer)
        def finish():
            if not owns(): return
            match=offer.action!="put" or self._selection()==offer.selection
            if not owns(): return
            if not match or monotonic()>=offer.expires:
                self._uncertain();return
            try:
                code,out=self._port.send(offer)
                if type(code) is not int or code!=0: raise ValueError()
                got=receipt(out)
                if offer.action=="restore" and got!=offer.previous:raise ValueError()
            except Exception:
                if owns(): self._uncertain()
                return
            if not owns(): return
            l.pending=None;l.active=got if offer.action=="put" else None
            self._clear()
            self._set(Phase.RECEIPTED,"Получена квитанция. Выполните новое сканирование для проверки текущего состояния.")
            self.refreshNeeded.emit()
        QTimer.singleShot(0,self,finish)
        return True

    def _uncertain(self):
        self._clear()
        self._set(Phase.CHECK_JOURNAL,"Нет подтверждённого результата. Нужна проверка защищённого журнала. Не повторяйте операцию.")
        self.refreshNeeded.emit()

    def cancel(self):
        if self.phase is Phase.SENT:self._uncertain();return
        if self.phase in (Phase.REVIEW,Phase.READING):
            self._clear()
            self._set(Phase.IDLE,"Предпросмотр отменён.")

    def close(self):
        if self.phase is Phase.SENT:self._uncertain()
        if self.phase is not Phase.CLOSED:
            self._clear();self._set(Phase.CLOSED,"Закрыто.")
