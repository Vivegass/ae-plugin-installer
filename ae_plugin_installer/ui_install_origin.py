"""G5: read-only Qt presentation of H7b; unrelated to deletion or receipt ownership.

MainWindow supplies its existing non-sandbox/non-injected production gate and
a GUI-thread context getter for the currently accepted (snapshot, host ID).
Arm at the explicit Refresh button, accept only its completed inventory scan.
Invalidate on host/snapshot change, new scan or close. Filter changes do no I/O.
Never pass this presentation predicate as InventoryPane.pi_owned.
"""
from __future__ import annotations

from dataclasses import dataclass
from threading import Event, Lock, Thread
from time import monotonic
import sys
import sqlite3
from uuid import UUID

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QWidget

from . import install_origin as O, inventory, ui_preview
from .ui_history import ReadControl
from .user_history_store import MAX_RECORDS

SOURCE = "Из Pi (по журналу)"
TOOLTIP = ("При установке Pi наблюдал появление этого файла. При обновлении списка "
           "совпали идентификатор файла и его содержимое. Это не доказывает "
           "исключительное владение и не даёт разрешения на удаление.")
FILTER_TIP = ("Показать файлы, для которых совпали журнал установки Pi и проверка на диске. "
              "Источник не определяет, можно ли удалить файл.")
_REASONS = {"checked","partial","budget","finished","sandbox","cancelled","unavailable","stale","select_one_host"}
_NATIVE = object()
_PAGE_SECONDS = 3.
_PAUSE_SECONDS = 60.


@dataclass(frozen=True)
class View:
    phase: str
    subjects: frozenset = frozenset()
    checked: int=0
    total: int=0
    reports: int=0
    unknown: int=0
    withheld: int=0

    @property
    def unprocessed(self):return self.total-self.checked

    @property
    def complete(self):return self.phase=="done"


def _note(v,filtered):
    counters=f"Проверено AEX: {v.checked} из {v.total}"
    if v.phase=="history":return f"Чтение журнала Pi: {v.reports} записей. Список по источнику пока не готов."
    if v.phase=="files":
        return f"{counters} · из Pi по журналу: {len(v.subjects)} · осталось: {v.unprocessed}. Выдача неполная."
    if v.phase=="done" and not v.total:return "Для выбранной установки нет подходящих AEX. Другие типы плагинов не проверялись."
    if v.phase=="done":
        hits=(f"Показано по фильтру: {len(v.subjects)}" if filtered else f"Из Pi по журналу: {len(v.subjects)}")
        return f"{hits} · {counters} · без подтверждения: {v.unknown}."
    if v.phase=="budget":
        return f"{counters} · осталось: {v.unprocessed} · без подтверждения: {v.unknown} · временно скрыто: {v.withheld}. Проверка на паузе."
    if v.phase=="resuming":return f"{counters}. Продолжаем проверку; прежние совпадения пока скрыты."
    texts={
        "idle":"Источник пока не проверен. Нажмите «Обновить».",
        "disabled":"В этом режиме журнал установки Pi не читается.",
        "pending":"Ждём список установленных плагинов.",
        "stale":"Файлы, журнал или выбранная установка изменились. Обновите список.",
        "filter":"Фильтр изменён до конца проверки. Для полной выдачи нажмите «Обновить».",
        "cancelled":"Проверка источника отменена. Для новой проверки нажмите «Обновить».",
        "expired":"Пауза закончилась. Для проверки источника нажмите «Обновить».",
        "select_one_host":"Выберите одну установку After Effects и нажмите «Обновить».",
        "unavailable":"Не удалось сверить журнал с выбранной установкой After Effects. Совпадения не показаны.",
        "sandbox":"В тестовом режиме личный журнал Pi не читается.",
    }
    text=texts.get(v.phase,texts["unavailable"])
    return ("Только из Pi: " if filtered else "")+text


class _Lane:
    """One in-flight worker, one retained UI message, no Qt object on the worker."""
    def __init__(self):
        self.stop=Event();self.wake=Event();self.lock=Lock();self.mail=None
        self.done=False
    def cancel(self):
        self.stop.set();self.wake.set()
    def put(self,v):
        with self.lock:
            if not self.stop.is_set():self.mail=v
    def take(self):
        with self.lock:
            v,self.mail=self.mail,None
            return v,self.done
    def finish(self):
        with self.lock:self.done=True


def _view(p,snapshot,host,allowed):
    if (type(p) is not O.Projection or p.revision!=snapshot.revision or p.reason not in _REASONS
        or (p.host_id!=host and (p.matches or p.reason in {"checked","partial","budget"}))
        or any(type(x) is not int or x<0 for x in (p.checked,p.total,p.reports_checked,p.withheld))
        or not 0<=p.checked<=p.total<=len(snapshot.entries) or type(p.matches) is not tuple
        or p.unknown<0 or (p.progress_only and p.matches)):raise ValueError("foreign_result")
    if p.reason not in ("checked","partial","budget"):
        return View(p.reason if p.reason not in ("finished",) else "unavailable")
    if p.phase not in ("history","files","done") or (p.reason=="checked")!=p.complete:
        raise ValueError("invalid_progress")
    if ((p.reason=="checked" and (p.checked!=p.total or p.withheld)) or
        (p.reason=="partial" and (p.phase=="done" or p.withheld or p.checked==p.total)) or
        (p.phase=="history" and (p.matches or p.checked))):
        raise ValueError("inconsistent_progress")
    ids=set()
    for m in p.matches:
        if (type(m) is not O.Match or type(m.request_id) is not UUID or not m.request_id.int
                or m.subject not in allowed or m.subject in ids or m.source!="pi_report_observed"
                or m.verified_owner or m.can_remove):raise ValueError("foreign_row")
        ids.add(m.subject)
    return View("budget" if p.reason=="budget" else p.phase,frozenset(ids),
                p.checked,p.total,p.reports_checked,p.unknown,p.withheld)


def _advance_mark(previous, page):
    """Check the sequence, not just this individual page. Never retain row IDs here."""
    total, previous_phase, reports, checked = previous or (page.total, "history", 0, 0)
    order = {"history": 0, "files": 1, "done": 2}
    if (page.total != total or order[page.phase] < order[previous_phase]
            or not reports <= page.reports_checked <= MAX_RECORDS or page.checked < checked
            or (previous_phase != "history" and page.reports_checked != reports)):
        raise ValueError("changed_or_regressed_progress")
    # H7b first reads reports, then checks files. A phase transition itself
    # advances the cursor, even when the last history page has no more records.
    advanced = page.phase != previous_phase or (
        page.reports_checked > reports if page.phase == "history" else page.checked > checked)
    if page.reason == "partial" and not advanced:
        raise ValueError("nonadvancing_page")
    # A user-requested continuation can run out of time at the same checkpoint.
    return total, page.phase, page.reports_checked, page.checked


def _work(lane,snapshot,host):
    cursor=None
    mark=None
    try:
        # Keep serialization/hashing of the visible row IDs off the Qt thread too.
        if len(snapshot.entries)>32768:raise ValueError("inventory_limit")
        allowed=set()
        for row in snapshot.entries:
            if lane.stop.is_set():return
            if row.kind=="aex":allowed.add(ui_preview.subject_id(row))
        if lane.stop.is_set():return
        cursor=O.begin_projection(snapshot,host)
        while not lane.stop.is_set():
            control=ReadControl(lane.stop,monotonic()+_PAGE_SECONDS)
            p=O.advance_projection(cursor,snapshot,host,control)
            if lane.stop.is_set():break
            view=_view(p,snapshot,host,allowed)
            if p.reason in ("partial", "checked", "budget"):
                mark=_advance_mark(mark,p)
            if view.phase=="budget":
                lane.wake.clear()
                lane.put(view)
                if lane.stop.is_set():break
                if not lane.wake.wait(_PAUSE_SECONDS):
                    lane.put(View("expired"));break
            else:
                lane.put(view)
                if p.reason!="partial":break
    except Exception:lane.put(View("unavailable"))
    finally:
        try:O.close_projection(cursor)
        except Exception:lane.put(View("unavailable"))
        finally:lane.finish()


class OriginPanel(QWidget):
    """Inline status strip and controller. rowsChanged means REPLACE confirmed IDs."""
    rowsChanged=Signal()
    stateChanged=Signal()

    def __init__(self,*,context,parent=None,_gate=None):
        super().__init__(parent)
        self._enabled=(_gate is _NATIVE and sys.platform=="win32" and callable(context))
        self._context=context;self._serial=0;self._ticket=None;self._armed_host=None
        self._bound=None;self._pending=None;self._lane=None;self._active_serial=None
        self._closed=False;self._filtered=False
        self.state=View("idle" if self._enabled else "disabled")
        self.setObjectName("PiOriginStatus")
        lay=QHBoxLayout(self);lay.setContentsMargins(0,0,0,0);lay.setSpacing(6)
        self.status=QLabel(self);self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True);self.status.setAccessibleName("Проверка источника Pi")
        self.status.setToolTip(TOOLTIP);lay.addWidget(self.status,1)
        self.resume_button=QPushButton("Продолжить",self)
        self.resume_button.setToolTip("Продолжить с последней проверенной позиции.")
        self.resume_button.setAccessibleName("Продолжить проверку источника Pi")
        lay.addWidget(self.resume_button);self.resume_button.clicked.connect(self.resume)
        self._timer=QTimer(self);self._timer.setInterval(30);self._timer.timeout.connect(self._tick)
        self._lifetime=[None]
        # Capture no QWidget in the destruction callback.
        self.destroyed.connect(lambda _=None,box=self._lifetime:box[0].cancel() if box[0] else None)
        self._publish(self.state)

    @classmethod
    def for_window(cls,*,parent,context,sandbox,supplied_inventory_provider,supplied_history_sources):
        """Pass original MainWindow inputs, BEFORE substituting internal defaults."""
        supported=all(callable(getattr(sqlite3.Connection,n,None)) for n in ("serialize","deserialize","setlimit"))
        live=(sandbox is None and supplied_inventory_provider is None
              and supplied_history_sources is None and supported)
        return cls(parent=parent,context=context,_gate=_NATIVE if live else None)

    @property
    def running(self):return self._lane is not None or self._pending is not None

    def _publish(self,v):
        old=self.state;self.state=v
        self.status.setText(_note(v,self._filtered))
        self.resume_button.setVisible(v.phase=="budget" and not self._closed)
        if old.subjects!=v.subjects:self.rowsChanged.emit()
        self.stateChanged.emit()

    def _same_scope(self,snapshot,host):
        try:
            now,selected=self._context()
            return now is snapshot and selected==host
        except Exception:return False

    def invalidate(self,reason="stale"):
        self._serial+=1;self._ticket=self._armed_host=self._bound=self._pending=None
        if self._lane is not None:self._lane.cancel()
        code=reason if reason in ("idle","stale","filter","cancelled","select_one_host") else "unavailable"
        self._publish(View(code if self._enabled else "disabled"))

    def arm_refresh(self,host_id):
        """Call only for the actual Refresh action, before starting its inventory scan."""
        self.invalidate("idle")
        if self._closed or not self._enabled:return None
        if type(host_id) is not str or not 0<len(host_id)<=128:
            self._publish(View("select_one_host"));return None
        self._ticket=object();self._armed_host=host_id;self._publish(View("pending"))
        return self._ticket

    def accept_refresh(self,ticket,snapshot,host_id):
        """Accept exactly the snapshot delivered by the scan that owned this ticket."""
        if ticket is None or ticket is not self._ticket or self._closed:return False
        self._ticket=None
        if (host_id!=self._armed_host or type(snapshot) is not inventory.InventorySnapshot
             or snapshot.cancelled or not self._same_scope(snapshot,host_id)):
            self.invalidate();return False
        self._bound=(snapshot,host_id)
        self._pending=(self._serial,snapshot,host_id)
        self._publish(View("history"))
        self._start()
        return True

    def _start(self):
        if self._lane is not None or self._pending is None or self._closed:return
        serial,snap,host=self._pending;self._pending=None
        if not self._same_scope(snap,host):self.invalidate();return
        lane=self._lane=self._lifetime[0]=_Lane();self._active_serial=serial
        try:Thread(target=_work,args=(lane,snap,host),name="PiOriginReadOnly",daemon=True).start()
        except RuntimeError:
            self._lane=self._lifetime[0]=None;self._publish(View("unavailable"));return
        self._timer.start()

    def _tick(self):
        lane=self._lane
        if lane is None:self._timer.stop();return
        view,done=lane.take()
        current=self._active_serial==self._serial and self._bound is not None and not self._closed
        if current and not self._same_scope(*self._bound):
            self.invalidate();current=False
        if view is not None and current:self._publish(view)
        if done:
            self._lane=self._lifetime[0]=None;self._timer.stop();self._start()

    def resume(self):
        if self._bound is None or self.state.phase!="budget" or self._lane is None:return
        if not self._same_scope(*self._bound):self.invalidate();return
        v=self.state
        self._publish(View("resuming",checked=v.checked,total=v.total,reports=v.reports,unknown=v.unknown,withheld=v.withheld))
        self._lane.wake.set()

    def filter_changed(self,only_pi):
        """No native reads: cancel outstanding generations; filter a completed snapshot locally."""
        self._filtered=bool(only_pi)
        if self._bound is not None and not self._same_scope(*self._bound):self.invalidate();return
        if self._ticket is not None or self.state.phase in ("pending","history","files","budget","resuming"):
            self.invalidate("filter")
        else:self._publish(self.state)

    def has(self,subject):
        return (type(subject) is str and subject in self.state.subjects and self._bound is not None
                and self._same_scope(*self._bound))

    def include(self,subject,*,only_pi):
        return not only_pi or self.has(subject)

    def cell(self,subject,other_text,other_tooltip=""):
        return (SOURCE,TOOLTIP) if self.has(subject) else (other_text,other_tooltip)

    def shutdown(self):
        self._closed=True;self.invalidate("cancelled")

    def closeEvent(self,event):
        self.shutdown();super().closeEvent(event)
