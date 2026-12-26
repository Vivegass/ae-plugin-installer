"""PI-08/F09 reusable typed product-review UI seam; native dispatch NOT wired.

The only accepted adapter is an explicitly supplied synthetic QA port. The
ordinary picker does not import this module until that private injection is
used. No fixture executable, SQLite, OS/registry API or shell command here.
A future trusted native port requires a separately reviewed integration.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from queue import Queue, Empty
from threading import Thread
import re
import secrets
from typing import Protocol, Callable

from PySide6.QtCore import Qt, QObject, Signal, QTimer
from PySide6.QtWidgets import QFrame,QLabel,QHBoxLayout,QVBoxLayout,QPushButton,QCheckBox,QPlainTextEdit

from . import registered_products as rp, vendor as v


_HEX32=re.compile("[0-9a-f]{32}",re.ASCII)
_HEX64=re.compile("[0-9a-f]{64}",re.ASCII)
_REG=re.compile("reg-[0-9a-f]{64}",re.ASCII)
_MAX_LABELS=64
def _hex(value,rx):
    return type(value) is str and rx.fullmatch(value) is not None

def _labels(value):
    return (type(value) is tuple and 0<len(value)<=_MAX_LABELS and
            all(rp._text(x,128) for x in value) and len(set(value))==len(value))


@dataclass(frozen=True)
class ScopeKey:
    registration_id:str
    catalog_stamp:str
    instance:v.MsiInstance

@dataclass(frozen=True)
class Offer:
    """Provider-issued immutable scope. Complete authority is a provider duty.
    digest is the opaque policy/manifest identity, not proof invented by UI.
    """
    key:ScopeKey
    review_id:str
    scope_digest:str
    members:tuple[str,...]
    hosts:tuple[str,...]

@dataclass(frozen=True)
class Consent:
    key:ScopeKey
    review_id:str
    scope_digest:str
    attempt_id:str

class Gate(Enum):
    READY="ready"
    BLOCKED="blocked"

class Phase(Enum):
    WAITING="waiting"
    NOT_DISPATCHED="not_dispatched"
    UNKNOWN="started_or_unknown"
    CHILD_EXITED="child_exited"

@dataclass(frozen=True)
class AttemptReply:
    key:ScopeKey
    attempt_id:str
    phase:Phase
    rc:int|None

@dataclass(frozen=True)
class ReconcileReply:
    key:ScopeKey
    attempt_id:str
    status:v.Status

@dataclass(frozen=True)
class LeftoversReply:
    key:ScopeKey
    attempt_id:str
    status:v.Status
    candidates:tuple[v.Mark,...]

class Session(Protocol):
    """Owned by one worker thread; provider validates all authority itself.
    review: exact scope by key, no file/group inference.
    submit: independently reacquire registration, context, full scope and
    receipt nonce at native gate, consume consent once, durably record start.
    reconcile/leftovers: fresh bounded read only, exact original attempt.
    A response without the exact attempt ID is never evidence for this UI.
    """
    def gate(self)->Gate:...
    def review(self,key:ScopeKey)->Offer|None:...
    def submit(self,consent:Consent)->AttemptReply:...
    def reconcile(self,key:ScopeKey,attempt_id:str)->ReconcileReply:...
    def leftovers(self,key:ScopeKey,attempt_id:str)->LeftoversReply:...
    def close(self)->None:...

@dataclass(frozen=True)
class SyntheticPort:
    """Explicit test-only adapter; not a production feature flag or plugin API.
    Candidate IDs only allow displaying a review button, not scope or consent.
    No port is created by the application's normal MainWindow entry point.
    """
    candidate_ids:frozenset[str]
    open_session:Callable[[],Session]
    def __post_init__(self):
        if (type(self.candidate_ids) is not frozenset or not 1<=len(self.candidate_ids)<=64
                or not all(_hex(x,_REG) for x in self.candidate_ids) or not callable(self.open_session)):
            raise ValueError("invalid QA port")

@dataclass(frozen=True)
class ReviewView:
    catalog:rp.Catalog
    row:rp.Registration
    offer:Offer

@dataclass(frozen=True)
class Receipt:
    # Provider reply must bind this exact attempt ID and key. Selection changes
    # cannot transfer this receipt to a different registration.
    attempt_id:str
    row:rp.Registration
    key:ScopeKey
    phase:Phase
    rc:int|None=None
    status:v.Status=v.Status.NOT_VERIFIED
    candidates:tuple[v.Mark,...]=()
    candidates_checked:bool=False

@dataclass(frozen=True)
class _Pending:
    kind:str
    seq:int
    selection_epoch:int|None=None
    attempt_id:str|None=None


def _candidate(cat,key,port,old):
    if (type(port) is not SyntheticPort or not old._catalog_ok(cat)
            or not _hex(key,_REG) or key not in port.candidate_ids):return None
    hits=[r for r in cat.rows if r.id==key]
    if len(hits)!=1:return None
    row=hits[0]
    # Unknown Maxon/Red Giant is manual only in this stage. Never assume that
    # any named suite or a GUID proves complete membership.
    if not row.msi or not rp._GUID.fullmatch(row.subkey) or rp._group(row.publisher,row.name)=="maxon":return None
    if sum(r.subkey.casefold()==row.subkey.casefold() for r in cat.rows)!=1:return None
    return row

def _offer_ok(offer,key):
    return (type(offer) is Offer and type(offer.key) is ScopeKey and offer.key==key and
            _hex(offer.review_id,_HEX32) and _hex(offer.scope_digest,_HEX64) and
            _labels(offer.members) and _labels(offer.hosts))

def _dispatch(receipt,reply):
    if (type(reply) is AttemptReply and type(reply.key) is ScopeKey and reply.key==receipt.key
            and type(reply.attempt_id) is str and reply.attempt_id==receipt.attempt_id
            and type(reply.phase) is Phase):
        if (reply.phase is Phase.CHILD_EXITED and type(reply.rc) is int and 0<=reply.rc<=0xffffffff):
            return reply.phase,reply.rc
        if reply.phase in (Phase.UNKNOWN,Phase.NOT_DISPATCHED) and reply.rc is None:
            return reply.phase,None
    return Phase.UNKNOWN,None

def _initial_status(rc):
    if rc==1602:return v.Status.CANCELLED
    if rc in (1641,3010):return v.Status.REBOOT_PENDING
    if rc is not None and rc not in (0,1605):return v.Status.ERROR
    return v.Status.NOT_VERIFIED

def _allowed_status(rc,status):
    if type(status) is not v.Status:return False
    if rc==0:return status in (v.Status.NOT_VERIFIED,v.Status.REMOVED)
    if rc in (1641,3010):return status in (v.Status.REBOOT_PENDING,v.Status.REMOVED)
    return status is _initial_status(rc)

def _receipt_match(receipt,answer,cls):
    return (type(answer) is cls and type(answer.key) is ScopeKey and answer.key==receipt.key and
            type(answer.attempt_id) is str and answer.attempt_id==receipt.attempt_id)

def _marks(xs):
    return (type(xs) is tuple and len(xs)<=256 and all(type(x) is v.Mark for x in xs) and
            len({x.id for x in xs})==len(xs) and len({x.physical for x in xs})==len(xs))


class _Worker:
    def __init__(self,port,preview,old):
        self.port=port;self._preview=preview;self._old=old
        self.inbox=Queue();self.outbox=Queue()
        self.thread=Thread(target=self._run,daemon=True);self.thread.start()

    def _key(self,cat,chosen):
        row=_candidate(cat,chosen,self.port,self._old)
        if row is None:return None
        observed=self._preview(cat,chosen)
        if (not self._old._review_ok(row,observed) or observed.identity is None
                or observed.reason!="whole_registered_scope_unverified"):return None
        return ScopeKey(chosen,cat.stamp,observed.identity)

    def _run(self):
        session=None
        try:
            session=self.port.open_session()
            self.outbox.put(("init",0,True,session.gate()))
            pending=None
            while True:
                job=self.inbox.get()
                if job is None:break
                kind,seq,args=job
                try:
                    if kind=="review":
                        cat,chosen=args
                        pending=None;key=self._key(cat,chosen)
                        out=None
                        if key is not None:
                            offer=session.review(key)
                            if _offer_ok(offer,key) and self._key(cat,chosen)==key:
                                row=_candidate(cat,chosen,self.port,self._old)
                                pending=ReviewView(cat,row,offer);out=pending
                    elif kind=="submit":
                        view,receipt=args
                        # Provider receives no display strings, paths, or raw
                        # GUID from selection. Only exact key and issued token.
                        if (view is not pending or pending is None or type(receipt) is not Receipt
                                or receipt.row!=view.row or receipt.key!=view.offer.key
                                or not _hex(receipt.attempt_id,_HEX32)
                                or not _offer_ok(view.offer,view.offer.key)
                                or self._key(view.catalog,view.row.id)!=view.offer.key):
                            out=AttemptReply(receipt.key,receipt.attempt_id,Phase.NOT_DISPATCHED,None)
                        else:
                            consent=Consent(view.offer.key,view.offer.review_id,view.offer.scope_digest,receipt.attempt_id)
                            pending=None
                            out=session.submit(consent)
                        pending=None
                    elif kind=="rescan":
                        key,attempt_id=args;out=session.reconcile(key,attempt_id)
                    elif kind=="leftovers":
                        key,attempt_id=args;out=session.leftovers(key,attempt_id)
                    else:raise ValueError("unknown typed port operation")
                    self.outbox.put((kind,seq,True,out))
                except Exception:
                    pending=None;self.outbox.put((kind,seq,False,None))
        except Exception:self.outbox.put(("init",0,False,None))
        finally:
            if session is not None:
                try:session.close()
                except Exception:pass

    def send(self,kind,seq,*args):self.inbox.put((kind,seq,args))
    def close(self):self.inbox.put(None)


class ProductController(QObject):
    changed=Signal()

    def __init__(self,parent,*,port,preview,old):
        super().__init__(parent)
        if type(port) is not SyntheticPort:raise ValueError("only explicit synthetic QA adapter accepted")
        self._port=port;self._old=old;self._worker=_Worker(port,preview,old)
        self._ready=False;self._initialized=False;self._closed=False;self._job=None;self._epoch=0
        self._job_seq=0;self._launch_block=None
        self._selection=None;self._review=None;self._review_epoch=None;self._consent=False;self._fallback=False
        self._attempted=False;self._receipt=None
        self.note="Открываем тестовый журнал. Реальное удаление недоступно."
        self._timer=QTimer(self);self._timer.setInterval(20);self._timer.timeout.connect(self._receive);self._timer.start()

    @property
    def busy(self):return self._job is not None
    @property
    def review_view(self):return self._review
    @property
    def receipt(self):return self._receipt
    @property
    def direct_selected(self):return self._selection is not None
    @property
    def fallback_note(self):return self._fallback
    @property
    def checked(self):return self._consent
    @property
    def can_review(self):
        return bool(self._ready and not self._closed and not self.busy and not self._attempted and self._selection)
    @property
    def can_confirm(self):
        return bool(self.can_review and self._review is not None and self._review_epoch==self._epoch)
    @property
    def can_submit(self):return bool(self.can_confirm and self._consent)
    @property
    def can_rescan(self):
        r=self._receipt
        return bool(self._ready and not self._closed and not self.busy and r and r.phase is Phase.CHILD_EXITED)
    @property
    def can_preview(self):return bool(self.can_rescan and self._receipt.status is v.Status.REMOVED)

    def _invalidate(self):
        self._epoch+=1;self._review=None;self._review_epoch=None;self._consent=False

    def _enqueue(self,kind,*args,selection_epoch=None,attempt_id=None):
        self._job_seq+=1;self._job=_Pending(kind,self._job_seq,selection_epoch,attempt_id)
        self._worker.send(kind,self._job_seq,*args)

    def select(self,cat,chosen):
        if self._closed:return
        self._invalidate();self._selection=None;self._fallback=False
        if _candidate(cat,chosen,self._port,self._old) is not None:self._selection=(cat,chosen)
        if self._launch_block:self.note=self._launch_block
        elif self._attempted:
            self.note=("Отчёт прежней попытки не связан с текущей строкой. Повторный запуск запрещён."
                       if not self._selection else "Тестовая попытка уже отправлена. Повторный запуск запрещён.")
        elif not self._initialized:self.note="Проверяем журнал предыдущих попыток…"
        else:self.note=("Тестовая программа: сначала проверьте весь состав." if self._selection else
                        "Прямой маршрут недоступен. Используйте список программ Windows.")
        self.changed.emit()

    def request_review(self):
        if not self.can_review:return False
        self._invalidate();self._enqueue("review",*self._selection,selection_epoch=self._epoch)
        self.note="Проверяем зарегистрированную программу и полный состав…"
        self.changed.emit();return True

    def set_consent(self,checked):
        if self._closed:return
        self._consent=self.can_confirm and checked is True;self.changed.emit()

    def request_submit(self):
        if not self.can_submit:return False
        view=self._review;attempt_id=secrets.token_hex(16)
        self._receipt=Receipt(attempt_id,view.row,view.offer.key,Phase.WAITING)
        self._attempted=True;self._invalidate();self.note="Тестовый запрос отправлен один раз. Повторный запуск запрещён."
        self._enqueue("submit",view,self._receipt,attempt_id=attempt_id);self.changed.emit();return True

    def request_rescan(self,receipt):
        if not self.can_rescan or receipt is not self._receipt:return False
        self._receipt=replace(receipt,status=_initial_status(receipt.rc),candidates=(),candidates_checked=False)
        self._enqueue("rescan",receipt.key,receipt.attempt_id,attempt_id=receipt.attempt_id)
        self.note="Повторно сверяем регистрацию прежней попытки…";self.changed.emit();return True

    def request_leftovers(self,receipt):
        if not self.can_preview or receipt is not self._receipt:return False
        self._receipt=replace(receipt,candidates=(),candidates_checked=False)
        self._enqueue("leftovers",receipt.key,receipt.attempt_id,attempt_id=receipt.attempt_id)
        self.note="Отдельный предпросмотр остатков. Ничего не удаляем.";self.changed.emit();return True

    def _receive(self):
        if self._closed:return
        try:envelope=self._worker.outbox.get_nowait()
        except Empty:return
        if type(envelope) is not tuple or len(envelope)!=4:return
        kind,seq,ok,data=envelope
        if kind=="init":
            if self._initialized or type(seq) is not int or seq!=0:return
            self._initialized=True;self._ready=ok is True and data is Gate.READY
            if not self._ready:
                self._attempted=True;self._launch_block="Предыдущая попытка или недоступный журнал. Запуск запрещён."
                self.note=self._launch_block
            else:self.note=("Тестовая программа: сначала проверьте весь состав." if self._selection else
                            "Прямой маршрут доступен только для тестовой зарегистрированной строки.")
            self.changed.emit();return
        job=self._job
        if job is None or type(seq) is not int or job.kind!=kind or job.seq!=seq:return
        self._job=None
        if kind=="review":
            if job.selection_epoch==self._epoch:
                if (ok is True and type(data) is ReviewView and type(data.row) is rp.Registration and
                        type(data.catalog) is rp.Catalog and self._selection is not None
                        and (data.catalog,data.row.id)==self._selection and
                        data.row==_candidate(data.catalog,data.row.id,self._port,self._old)
                        and type(data.offer) is Offer and type(data.offer.key) is ScopeKey
                        and type(data.offer.key.instance) is v.MsiInstance
                        and data.offer.key.registration_id==data.row.id and
                        data.offer.key.catalog_stamp==data.catalog.stamp and
                        data.offer.key.instance.code==data.row.subkey.upper() and
                        (data.offer.key.instance.context=="machine")==(data.row.hive=="HKLM") and
                        data.offer.key.instance.sid==data.row.sid and _offer_ok(data.offer,data.offer.key)):
                    self._review=data;self._review_epoch=job.selection_epoch
                    self.note="Проверьте все компоненты и приложения. Это симуляция."
                else:
                    self._selection=None;self._fallback=True
                    self.note="Состав или регистрация не подтверждены. Используйте ручной маршрут Windows."
        else:
            r=self._receipt
            if r is not None and r.attempt_id==job.attempt_id:
                if kind=="submit":
                    phase,rc=_dispatch(r,data if ok is True else None)
                    self._receipt=replace(r,phase=phase,rc=rc,status=_initial_status(rc))
                    self.note="Результат сохранён отдельно от выбранной строки. Повторный запуск запрещён."
                elif kind=="rescan":
                    good=(ok is True and _receipt_match(r,data,ReconcileReply) and _allowed_status(r.rc,data.status))
                    status=data.status if good else _initial_status(r.rc)
                    self._receipt=replace(r,status=status)
                    self.note="Проверка результата завершена; удаления файлов нет." if good else "Ответ не подтверждён."
                elif kind=="leftovers":
                    good=(ok is True and _receipt_match(r,data,LeftoversReply) and _allowed_status(r.rc,data.status)
                          and _marks(data.candidates) and (data.status is v.Status.REMOVED or not data.candidates))
                    status=data.status if good else _initial_status(r.rc);checked=good and status is v.Status.REMOVED
                    self._receipt=replace(r,status=status,candidates=data.candidates if checked else (),candidates_checked=checked)
                    self.note=("Показаны только независимо подтверждённые кандидаты. Для удаления нужно новое согласие."
                               if checked else "Актуальность результата не подтверждена; список кандидатов недоступен.")
        self.changed.emit()

    def close(self):
        if not self._closed:
            self._closed=True;self._invalidate();self._timer.stop();self._worker.close()


_STATUS={v.Status.CANCELLED:"Отменено",v.Status.ERROR:"Ошибка",v.Status.REBOOT_PENDING:"Требуется перезагрузка",
         v.Status.NOT_VERIFIED:"Не подтверждено",v.Status.REMOVED:"Регистрация отсутствует; состав файлов проверяется отдельно"}
_PHASE={Phase.WAITING:"Ожидание результата",Phase.CHILD_EXITED:"Тестовый процесс завершён",
        Phase.UNKNOWN:"Неизвестный результат; повтор запрещён",Phase.NOT_DISPATCHED:"Не запущено"}

def _label(text,name=None):
    lab=QLabel(text);lab.setTextFormat(Qt.TextFormat.PlainText);lab.setWordWrap(True)
    if name:lab.setObjectName(name)
    return lab

class ProductPanel(QFrame):
    def __init__(self,controller,parent):
        super().__init__(parent);self.setObjectName("PickerPanel");self.c=controller
        layout=QVBoxLayout(self);layout.setContentsMargins(8,7,8,7);layout.setSpacing(6)
        self.head=_label("Тест прямого маршрута MSI (без реального удаления)","PickerHeading");layout.addWidget(self.head)
        self.note=_label("");layout.addWidget(self.note)
        self.scope=QPlainTextEdit(readOnly=True);self.scope.setMaximumHeight(100);layout.addWidget(self.scope)
        row=QHBoxLayout();self.review=QPushButton("Проверить весь состав");row.addWidget(self.review)
        self.whole=QCheckBox("Подтверждаю всю программу и все приложения");row.addWidget(self.whole)
        row.addStretch();self.submit=QPushButton("Симулировать удаление");row.addWidget(self.submit);layout.addLayout(row)
        row=QHBoxLayout();self.result=_label("Попыток нет");row.addWidget(self.result,1)
        self.scan_result=QPushButton("Сверить результат");row.addWidget(self.scan_result)
        self.leftovers=QPushButton("Предпросмотр остатков");row.addWidget(self.leftovers);layout.addLayout(row)
        self.candidates=_label("");layout.addWidget(self.candidates)
        for b in (self.review,self.submit,self.scan_result,self.leftovers):
            b.setAutoDefault(False);b.setDefault(False)
        self.review.clicked.connect(controller.request_review);self.whole.toggled.connect(controller.set_consent)
        self.submit.clicked.connect(controller.request_submit)
        self.scan_result.clicked.connect(lambda:controller.request_rescan(controller.receipt))
        self.leftovers.clicked.connect(lambda:controller.request_leftovers(controller.receipt))
        controller.changed.connect(self.refresh);self.refresh()
    def refresh(self):
        c=self.c;a=c.review_view;r=c.receipt
        self.note.setText(c.note);self.setVisible(c.direct_selected or c.fallback_note or r is not None)
        for control in (self.scope,self.review,self.whole,self.submit):control.setVisible(c.direct_selected)
        self.head.setText("Тест прямого маршрута MSI (без реального удаления)" if c.direct_selected else "Предыдущая тестовая попытка (другая строка)" if r else "Прямой маршрут недоступен")
        if a:
            k=a.offer.key.instance
            self.scope.setPlainText(f"{a.row.name} · {a.row.version}\n{k.code} · {k.context}\nСостав: {', '.join(a.offer.members)}\nПриложения: {', '.join(a.offer.hosts)}")
        else:self.scope.clear()
        self.review.setEnabled(c.can_review);self.whole.setEnabled(c.can_confirm)
        self.whole.blockSignals(True);self.whole.setChecked(c.checked);self.whole.blockSignals(False)
        self.submit.setEnabled(c.can_submit);self.scan_result.setEnabled(c.can_rescan);self.leftovers.setEnabled(c.can_preview)
        self.result.setText("Попыток нет" if r is None else f"{r.row.name} · {r.row.version}\n{r.key.instance.code}\n{_PHASE[r.phase]}; код: {r.rc if r.rc is not None else 'нет'}; {_STATUS[r.status]}")
        self.candidates.setText("" if not r or not r.candidates_checked else
            "Подтверждённые кандидаты: "+(", ".join(x.id for x in r.candidates) if r.candidates else "нет подтверждённых; это не доказывает отсутствие файлов"))


class PickerBinding(QObject):
    """Only instantiated on the explicit private synthetic QA injection."""
    def __init__(self,picker,port,preview,old):
        super().__init__(picker);self.picker=picker
        self.controller=ProductController(self,port=port,preview=preview,old=old)
        self.panel=ProductPanel(self.controller,picker);picker.layout().insertWidget(picker.layout().count()-1,self.panel)
        picker.resize(1040,780);picker.setMinimumSize(820,680)
        picker.table.itemSelectionChanged.connect(self._selection)
        picker.scan.clicked.connect(lambda:self.controller.select(None,None))
        self.controller.changed.connect(self._modes);self._modes()
    def _selection(self):
        row=self.picker._row();self.controller.select(self.picker._catalog,row.id if row else None)
    def _modes(self):
        manual=not self.controller.direct_selected
        for control in (self.picker.note,self.picker.whole,self.picker.review,self.picker.settings):control.setVisible(manual)
    def close(self):self.controller.close()
