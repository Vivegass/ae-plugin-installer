"""W5 Qt adapter. Nothing runs upon constructing SavedKeyActions.
G4 must provide an up-to-date cached selection, changing selection_revision on
all selection/filter/host/scan changes even when returning to the same row.
Connect the three bottom actions to open_change(True/False) and open_info().
Connect outcome to the existing journal; refreshNeeded invalidates saved values,
NOT an optimistic "on/off" event. Consult request_close before closing parent.
Stand-alone recovery inspection can be explicitly opened from History.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from queue import Empty, Queue
from threading import Event, Thread
from time import monotonic

from PySide6.QtCore import Qt, QObject, QTimer, Signal
from PySide6.QtWidgets import QCheckBox, QDialog, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout

from . import ae_effect_display as D, inventory as I, saved_effect_key_preview as E
from . import saved_effect_key_write as W

GUIDE="В After Effects: Effect → Manage Effects. Измените флажок и перезапустите AE. Pi не открывает это окно автоматически."
SCOPE=("Изменится настройка всех эффектов с этим ключом, даже если выделен один файл. "
       "Перед записью Pi проверит резервную копию. Чтобы AE применил изменение, потребуется перезапуск.")
_PHASES={
    "single_observed_bcc_case_required":"Из Pi доступны только BCC Borders, Blur Dissolve и Camera Shake в стандартном AE 26.3.x.",
    "missing_attested_exact_build":"Не подтверждена поддерживаемая сборка After Effects 26.3.x.",
    "registered_scope_unavailable":"Не удалось подтвердить зарегистрированную версию AE и её файл настроек.",
    "registered_scope_expired":"Данные установки изменились. Обновите список.",
    "registered_prefs_unavailable":"Файл сохранённых настроек недоступен.",
    "static_key_or_language_not_observed":"Ключ или версия эффекта в этом файле не совпадает с проверенным вариантом.",
    "known_ae_process_seen":"Закройте After Effects и aerender перед изменением настроек.",
    "process_snapshot_unknown":"Pi не может проверить, закрыт ли After Effects.",
}
_UNCERTAIN="Итог нужно проверить вручную. Не повторяйте действие: байт мог уже измениться. В истории Pi можно проверить запись и резервную копию."
_IDLE_SECONDS=115

@dataclass(frozen=True,eq=False)
class KeySelection:
    snapshot:I.InventorySnapshot
    request:D.DisplayRequest

    def matches(self,other):
        return type(other) is KeySelection and other.snapshot is self.snapshot and other.request==self.request

def selected_key(snapshot,host_id,selection_revision,selected_ids,visible_ids):
    """GUI projection only; not a permission, file path or a claim that a row qualifies."""
    if (type(snapshot) is not I.InventorySnapshot or snapshot.cancelled or type(selected_ids) is not tuple
            or len(selected_ids)!=1 or type(visible_ids) not in (frozenset,set,tuple,list)
            or len(visible_ids)>65536 or type(selected_ids[0]) is not str or selected_ids[0] not in visible_ids):
        return None
    r=D.DisplayRequest(host_id,snapshot.revision,selection_revision,selected_ids,selected_ids)
    return KeySelection(snapshot,r) if D._valid_request(r) else None

@dataclass(frozen=True)
class _View:
    key:str
    build:str
    before:bool
    after:bool|None
    id:str=""

def _known(v):
    return type(v.key) is str and v.key in {f"{c.match_name} {c.effect_version}" for c in E._OBSERVED.values()} and bool(
        type(v.build) is str and E._FIXED_BUILD.fullmatch(v.build)) and type(v.observed_enabled) is bool

def _worker(selection,mode,commands,events,stop):
    """One bounded job, one service and at most one consent; never captures widgets.
    W4 enforces thread affinity. All native authority stays in this worker.
    An already admitted W4 transaction is not killed mid-write.
    """
    writing=False
    def emit(kind,data=None):events.put((kind,data))
    try:
        if stop.is_set():return
        if mode=="history":
            obs=W.current_user_saved_keys().inspect_recovery()
            if len(obs)>24 or any(not re.fullmatch(r"op-[0-9a-f]{32}",o.operation) for o in obs):
                emit("blocked","Не удалось проверить журнал.");return
            rows=tuple(o.operation+"  ·  "+("Запись проверена" if o.phase=="verified_saved_recorded" else "Нужна ручная проверка")+
                       ("; копия подтверждена." if o.backup_verified else "; копия не подтверждена.") for o in obs)
            emit("history",rows);return
        if type(selection) is not KeySelection:
            emit("blocked","Выберите одну видимую строку эффекта AEX.");return
        req=selection.request;sn=selection.snapshot
        desired=mode if type(mode) is bool else False
        report=E.preview_registered_key(sn,req,enabled=desired)
        if stop.is_set():return
        if report.status not in ("no_change","projected_one_byte") or not _known(report):
            emit("blocked",next((_PHASES[k] for k in report.blockers if k in _PHASES),
                         "Сохранённый ключ не найден однозначно или исходные данные изменились."));return
        v=_View(report.key,report.build,report.observed_enabled,None)
        if mode=="info":
            emit("info",v);return
        if any(b!=E._NO_LIVE for b in report.blockers):
            emit("blocked",next((_PHASES[k] for k in report.blockers if k in _PHASES),
                         "Нельзя подтвердить условия записи."));return
        if report.status=="no_change":
            emit("same",v);return
        port=W.current_user_saved_keys()
        t=port.preview(sn,req,enabled=desired)
        if stop.is_set():return
        if (type(t) is not W.Confirmation or t.key!=v.key or t.build!=v.build or t.before is not v.before
                or t.after is not desired or t.before is t.after):
            emit("blocked","Состояние изменилось во время проверки. Откройте настройки заново.");return
        emit("preview",_View(t.key,t.build,t.before,t.after,t.id))
        until=monotonic()+_IDLE_SECONDS
        while not stop.is_set():
            left=until-monotonic()
            if left<=0:
                emit("expired");return
            try:cmd=commands.get(timeout=min(.1,left))
            except Empty:continue
            if stop.is_set() or cmd!=("explicit_user_approval",t.id):return
            writing=True
            res=port.apply(t,confirmed_id=t.id,confirmed_scope=t.scope)
            if res.status=="saved_pending_restart":
                # Reopen through a fresh public reader. Never report success based solely on a UI ticket.
                saved=W.current_user_saved_keys().inspect_recovery()
                records=[o for o in saved if o.operation==res.operation]
                if len(records)==1 and records[0].phase=="verified_saved_recorded" and records[0].backup_verified:
                    emit("done");return
            emit("refused" if res.status=="refused" else "review");return
    except Exception:
        if writing:emit("review")
        elif mode=="history":emit("blocked","Не удалось проверить журнал. Pi ничего не повторяла.")
        else:emit("blocked","Не удалось подтвердить состояние AE, файла или профиля. Запись недоступна.")

def _label(text=""):
    w=QLabel(text);w.setTextFormat(Qt.TextFormat.PlainText);w.setWordWrap(True)
    w.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse);return w

def _facts(v):
    name,_,version=v.key.rpartition(" ")
    return (f"Ключ эффекта: {name}\nВерсия ключа: {version}     ·     After Effects {v.build}\n"
            f"Сохранённый флаг: {'01 (вкл.)' if v.before else '00 (выкл.)'}\n"
            "Состояние эффекта в работающем AE: не проверено.")

class _Dialog(QDialog):
    refreshNeeded=Signal()
    outcome=Signal(str)
    def __init__(self,parent,current,sel,mode):
        super().__init__(parent)
        self.setWindowTitle("Настройка эффекта AE" if mode!="history" else "История изменений эффектов")
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setMinimumWidth(490);self.resize(570,325)
        self.current=current;self.selection=sel;self.mode=mode;self.phase="reading"
        self._stop=Event();self._results=Queue(maxsize=3);self._commands=Queue(maxsize=1)
        self._view=None;self._closing=False;self._posted=False;self._action_label=""
        box=QVBoxLayout(self);box.setContentsMargins(18,16,18,14);box.setSpacing(10)
        self.title=_label({"info":"Сведения об эффекте","history":"История настроек AE",True:"Включить после перезапуска",False:"Выключить после перезапуска"}[mode])
        self.title.setStyleSheet("font-weight:600; font-size:12pt;");box.addWidget(self.title)
        self.detail=_label();self.detail.setObjectName("SavedKeyDetail");box.addWidget(self.detail)
        self.listing=QPlainTextEdit();self.listing.setReadOnly(True);self.listing.setTabChangesFocus(True)
        self.listing.setAccessibleName("Идентификаторы и результаты операций");self.listing.setMaximumHeight(145)
        self.listing.hide();box.addWidget(self.listing)
        self.warning=_label();box.addWidget(self.warning)
        self.status=_label("Проверяем сохранённые настройки…");box.addWidget(self.status)
        self.guide=_label(GUIDE);box.addWidget(self.guide);self.guide.hide();box.addStretch(1)
        self.consent=QCheckBox("Изменить настройку для всех эффектов с этим ключом")
        self.consent.setChecked(False);self.consent.hide();box.addWidget(self.consent)
        row=QHBoxLayout();row.addStretch(1);self.cancel=QPushButton("Отмена")
        self.apply_btn=QPushButton("Сохранить изменение");self.apply_btn.setAutoDefault(False);self.apply_btn.setDefault(False)
        self.apply_btn.setEnabled(False);self.apply_btn.hide()
        self.cancel.setAutoDefault(True);self.cancel.setDefault(True)
        row.addWidget(self.cancel);row.addWidget(self.apply_btn);box.addLayout(row)
        self.cancel.clicked.connect(self.reject);self.apply_btn.clicked.connect(self.submit)
        self.consent.toggled.connect(self._buttons)
        self.timer=QTimer(self);self.timer.setInterval(30);self.timer.timeout.connect(self._poll)
        self._thread=Thread(target=_worker,args=(sel,mode,self._commands,self._results,self._stop),
                            daemon=True,name="Pi-saved-key");self._thread.start();self.timer.start()

    def _matches(self):
        if self.mode=="history":return True
        try:
            now=self.current()
            return self.selection.matches(now) if type(self.selection) is KeySelection else now is None
        except Exception:return False

    def _buttons(self,*_):
        active=self.phase=="preview" and self._view is not None
        self.consent.setVisible(active);self.apply_btn.setVisible(active)
        self.apply_btn.setEnabled(bool(active and self.consent.isChecked() and self._matches()))
        self.cancel.setEnabled(self.phase!="applying")
        self.cancel.setText("Отмена" if self.phase in ("preview","reading","applying") else "Закрыть")
        self.cancel.setDefault(True)

    def _expire(self):
        self._stop.set();self._view=None;self.phase="stale"
        self.detail.clear();self.warning.clear();self.consent.setChecked(False)
        self.status.setText("Выбор или список изменился. Откройте проверку заново.");self._buttons()

    def submit(self):
        if self.phase!="preview" or self._view is None or not self.consent.isChecked():return
        if not self._matches():self._expire();return
        token=self._view.id;self._action_label=self._view.key+" → "+("01" if self._view.after else "00")
        self._view=None;self.phase="applying"
        self.detail.clear();self.warning.clear();self.consent.setChecked(False);self._buttons()
        self.status.setText("Проверяем копию и сохраняем настройку. Дождитесь результата.")
        self._commands.put_nowait(("explicit_user_approval",token))

    def _poll(self):
        if self._closing:
            if not self._thread.is_alive():self.timer.stop();super().reject()
            return
        if self.phase in ("reading","preview","info","blocked") and not self._matches():
            self._expire()
        while True:
            try:kind,data=self._results.get_nowait()
            except Empty:break
            if self.phase=="stale":continue
            if kind in ("preview","info","same"):
                self.detail.setText(_facts(data))
                if kind=="preview":
                    self.phase="preview";self._view=data
                    self.warning.setText(SCOPE);self.status.setText("Запрошенный флаг: "+("01 (вкл.)" if data.after else "00 (выкл.)"))
                else:
                    self.phase="info";self.guide.show()
                    self.status.setText("Уже сохранено запрошенное значение. Ничего не изменено." if kind=="same" else "")
            elif kind in ("blocked","expired"):
                self.phase="blocked";self._view=None;self.detail.clear();self.warning.clear();self.guide.show()
                self.status.setText(data or "Время подтверждения истекло. Откройте проверку заново.")
            elif kind=="history":
                self.phase="history";self.status.setText("Только чтение. Операции не повторяются.")
                count=len(data);review=sum("ручная" in s for s in data);ok=count-review
                self.listing.setPlainText("\n".join(data));self.listing.setVisible(bool(data))
                self.detail.setText(f"Всего записей: {count}. Подтверждено: {ok}. Для ручной проверки: {review}."
                    +(f"\nКопия подтверждена для {sum('; копия подтверждена.' in s for s in data)} из {count} записей." if count else ""))
            else:
                self.phase=kind;self._view=None;self.detail.clear();self.warning.clear()
                msg={"done":"Сохранено в настройках. Нужен перезапуск After Effects; состояние в AE не проверено.",
                     "review":_UNCERTAIN,
                     "refused":"Pi отказалась от изменения. Список, файл, срок подтверждения или условия работы могли измениться."}[kind]
                self.status.setText(msg);self.guide.setVisible(kind!="done")
            self._buttons()
            if kind in ("refused","done","review") and not self._posted:
                self._posted=True;self.outcome.emit(self._action_label+": "+self.status.text());self.refreshNeeded.emit()
        if self.phase=="applying" and not self._thread.is_alive() and self._results.empty() and not self._posted:
            # Grant could expire on the worker just as the click was queued. Never infer saved.
            self.phase="refused";self._posted=True;self._view=None;self.detail.clear();self.warning.clear()
            self.status.setText("Операция завершилась без подтверждённого результата. Проверьте историю Pi.")
            self._buttons();self.outcome.emit(self._action_label+": "+self.status.text());self.refreshNeeded.emit()

    def request_close(self):
        if self.phase=="applying":return False
        self._stop.set();self._view=None;self.consent.setChecked(False)
        if self._thread.is_alive():
            self._closing=True;self.phase="closing";self._buttons();return False
        self.timer.stop();return True

    def reject(self):
        if self.request_close():super().reject()
    def accept(self):self.reject()
    def closeEvent(self,event):
        if self.request_close():super().closeEvent(event)
        else:event.ignore()

class SavedKeyActions(QObject):
    refreshNeeded=Signal()
    outcome=Signal(str)
    def __init__(self,parent,*,current_selection):
        super().__init__(parent);self._parent=parent;self._current=current_selection;self.dialog=None
    def _open(self,mode):
        if self.dialog is not None:
            self.dialog.raise_();self.dialog.activateWindow();return self.dialog
        try:sel=None if mode=="history" else self._current()
        except Exception:sel=None
        d=_Dialog(self._parent,self._current,sel,mode);self.dialog=d
        d.refreshNeeded.connect(self.refreshNeeded.emit);d.outcome.connect(self.outcome.emit)
        def done(_):
            if self.dialog is d:self.dialog=None
            d.deleteLater()
        d.finished.connect(done);d.open();d.cancel.setFocus();return d
    def open_change(self,enabled):
        if type(enabled) is not bool:raise ValueError("on/off choice required")
        return self._open(enabled)
    def open_info(self):return self._open("info")
    def open_recovery(self):return self._open("history")
    def request_close(self):
        if self.dialog is None:return True
        if not self.dialog.request_close():return False
        self.dialog.reject();return True

