"""W2f: non-blocking Qt entry points for the narrow W2e user CEP service.

G3 integration (no new bottom toolbar group): own one CepActions for the main
window, passing a cheap GUI-thread callback returning the CURRENT SelectedCEP
(or None), rebuilt on scan/selection/filter revision. The 'Проверить удаление'
dialog may offer 'Карантин папки CEP…' => actions.open_selected(); the History
tab may offer 'Карантин CEP…' => actions.open_history(). Connect refreshNeeded
to inventory refresh and append an outcome to the original session log. Call
actions.request_close() before accepting main-window close; False means wait.
Never auto-open, auto-inspect, auto-apply or persist the confirmation ticket.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from queue import Empty, Queue
from threading import Event, Thread
from time import monotonic
from uuid import uuid4

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QTextOption
from PySide6.QtWidgets import (QCheckBox, QDialog, QHBoxLayout, QLabel, QListWidget,
    QListWidgetItem, QPushButton, QPlainTextEdit, QVBoxLayout, QWidget)

from . import inventory as I, native_cep_admission as A, native_cep_quarantine as Q
from . import native_user_history as N, ui_preview, user_history_store as H
from .ui_history import ReadControl

_need=N._ok


@dataclass(frozen=True)
class SelectedCEP:
    revision:str
    epoch:int
    subject:str
    root:str
    sid:str|None
    folder:str
    physical:str


def selected_cep(snapshot, selected_subjects, visible_subjects, *, epoch):
    """Cheap UI snapshot projection; G3 caches it on selection/filter/scan changes.
    This is correlation ONLY. No selected path is opened by this module.
    """
    if (type(snapshot) is not I.InventorySnapshot or snapshot.cancelled or type(epoch) is not int
            or epoch<0 or type(selected_subjects) is not tuple or len(selected_subjects)!=1):
        return None
    target=selected_subjects[0]
    if type(target) is not str or target not in visible_subjects:return None
    rows=[row for row in snapshot.entries if ui_preview.subject_id(row)==target]
    if len(rows)!=1:return None
    e=rows[0];r=e.root;m=e.manifest
    if (e.kind!="cep" or r.kind!="cep_user" or e.identity_kind!="file_id"
            or e.source!="filesystem" or e.physical_presence!="present" or len(e.relative.parts)!=1
            or e.relative.is_absolute() or e.relative.drive or m is None or m.bundle_id!=e.relative.name
            or m.declared_hosts!=("AEFT",) or not A._ID.fullmatch(m.bundle_id)
            or not re.fullmatch(r"fs:[0-9a-f]+:[0-9a-f]+",e.physical_id)):
        return None
    if sum(rep.root==r and rep.status=="scanned" for rep in snapshot.root_reports)!=1:return None
    return SelectedCEP(snapshot.revision,epoch,target,str(r.path),r.sid,e.relative.name,e.physical_id)


@dataclass(frozen=True)
class View:
    id:str
    action:str
    bundle:str
    folder:str
    origin:str
    files:tuple[str,...]
    bytes:int
    operation:str=""


@dataclass(frozen=True)
class HistoryLine:
    operation:str
    label:str
    phase:str


@dataclass(frozen=True)
class CepOutcome:
    """Display-only event. Never a confirmation, ownership claim or retry ticket."""
    action:str
    status:str
    target:str
    reason:str=""
    operation:str=""


def _home(s):
    # Independently resolved by A._roots using the shell/primary token. This
    # derived DOS spelling is display/correlation only; all IO is by handle.
    return s.path.parent/"Roaming"/"Adobe"/"CEP"/"extensions"


def _bind(selection,control):
    _need(type(selection) is SelectedCEP,"not_one_user_panel")
    j=H._Budget(control)
    with A._roots(j) as (w,s,local,ext,ids):
        _need(ext is not None and (selection.sid is None or selection.sid==s.sid) and
              selection.root==str(_home(s)), "selection_scope_changed")
        # A missing SID in old inventory is not proof; primary/shell SID,
        # independently verified Known Folder, exact physical root+leaf, native
        # object identity and bundle must all match now.
        cat=A._catalog(w,s,ext,ids,j)
        hits=[p for p in cat.panels if p.folder==selection.folder==p.bundle and p.hosts==("AEFT",)]
        _need(len(hits)==1,"stale_or_unknown_panel")
        p=hits[0]
        with A._selected(w,s,ext,ids,p.key,j) as (p,d):
            dev,ino=N._handle_id(w,d)
            _need(selection.physical==f"fs:{dev:x}:{ino:x}","selection_identity_changed")
        return p.key,str(_home(s)/p.folder)


def _phase_label(phase):
    return {"quarantined_recorded":"Записан перенос","restored_recorded":"Записан возврат",
            "prepared_needs_review":"Незавершённый перенос",
            "restore_prepared_needs_review":"Незавершённый возврат"}.get(phase,"Нужна проверка")


def _observed_label(v):
    return {"observed_in_quarantine":"Проверено: эта папка сейчас в карантине.",
            "observed_restored":"Проверено: папка уже возвращена; её содержимое совпало."
           }.get(v,"Нужна ручная проверка. Ничего не перемещено и не перезаписано.")


class _NativePort:
    """One dialog owns one ordinary-user service. Never accept caller paths or disk commands."""
    def __init__(self):
        self._service=Q.current_user_cep_quarantine()
        self._ticket=None

    def _view(self,t,origin,op=""):
        v=View(uuid4().hex,t.action,t.bundle,t.folder,origin,t.observed_files,t.bytes,op)
        self._ticket=(v.id,t)
        return v

    def quarantine(self,selection,control):
        self._ticket=None
        key,origin=_bind(selection,control)
        t=self._service.preview_quarantine(key,control)
        return self._view(t,origin)

    def history(self,control):
        self._ticket=None
        rows=self._service.list_operations(control)
        j=H._Budget(control)
        with A._roots(j) as (w,s,local,ext,ids),Q._vault(w,s,local) as v:
            out=[]
            for row in rows:
                j.check();label="Панель без подтверждённого имени"
                try:
                    with Q._operation(w,s,v,row.operation) as op:
                        raw=Q._read(w,s,op,"prepared.json",8192)
                    data=json.loads(raw)
                    if (type(data) is dict and data.get("operation")==row.operation and
                            data.get("kind")=="CEP-whole-current-folder/1" and data.get("sid")==s.sid
                            and type(data.get("bundle")) is str and A._ID.fullmatch(data["bundle"])):
                        label=data["bundle"]
                except (*A._REJECT,RecursionError):pass
                out.append(HistoryLine(row.operation,label,row.status))
            return tuple(out)

    def inspect(self,op,control):
        self._ticket=None
        o=self._service.inspect_operation(op,control)
        _need(o.operation==op,"foreign_observation")
        return o

    def restore(self,op,control):
        self._ticket=None
        now=self.inspect(op,control) # never use recorded phase in place of actual inspection
        _need(now.status=="observed_in_quarantine","manual_review")
        t=self._service.preview_restore(op,control)
        j=H._Budget(control)
        with A._roots(j) as (w,s,local,ext,ids):origin=str(_home(s)/t.folder)
        return self._view(t,origin,op)

    def apply(self,view_id,control):
        pair,self._ticket=self._ticket,None
        _need(pair and pair[0]==view_id,"expired_or_unapproved_confirmation")
        return self._service.apply(pair[1],control,approved_whole_current_folder=True)


def _error(code,stage):
    if stage=="apply":
        return ("Не удалось подтвердить результат. Открой «История → Карантин CEP» и "
                "проверь текущее состояние. Повторно ничего не запускается.")
    if code in ("host_open_or_unknown","unsupported_cep_hosts","host_changed","stale_or_hosts_unclear"):
        return "Не удалось подтвердить, что After Effects и процессы CEP закрыты. Операция недоступна."
    if code=="destination_occupied":return "Исходное имя уже занято. Папка в карантине, перезаписи не будет."
    if code in ("manual_review","incomplete_or_ambiguous_transaction","origin_or_backup_unverified"):
        return "Нужна ручная проверка. Папка и копия остаются как есть."
    if code in ("cancelled","confirmation_expired","expired_or_unapproved_confirmation"):
        return "Время проверки истекло или она отменена. Для операции нужен новый просмотр."
    if stage=="quarantine":return "Не удалось подтвердить выбранную папку, её состав или права. Обнови список."
    return "Проверка не завершена. Ничего не запущено."


def _run(queue,fn,args,stop):
    # Never capture a QObject, window, widget, or GUI callback in a worker.
    try:
        if stop.is_set():raise H.Unavailable("cancelled")
        result=fn(*args,ReadControl(stop,monotonic()+15.))
        queue.put((True,result))
    except BaseException as ex:
        # Never pass plugin-controlled strings, paths or stack traces to a label.
        queue.put((False,str(ex) if type(ex) is H.Unavailable and ex.args
                   and isinstance(ex.args[0],str) and re.fullmatch("[a-z_]{1,70}",ex.args[0]) else ""))


def _label(text=""):
    w=QLabel(text);w.setTextFormat(Qt.TextFormat.PlainText);w.setWordWrap(True);return w


class _Dialog(QDialog):
    refreshNeeded=Signal()
    outcome=Signal(object)
    def __init__(self,parent,read_current,port,selection=None,*,outcome_sink=None):
        super().__init__(parent)
        if outcome_sink is not None:self.outcome.connect(outcome_sink)
        self._journal_entry=None
        self.setWindowTitle("Карантин CEP");self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setObjectName("CepScopeDialog")
        self.setStyleSheet("""
            QDialog#CepScopeDialog {background:#242424;color:#ddd;border:1px solid #494949;}
            QDialog#CepScopeDialog QLabel,QDialog#CepScopeDialog QCheckBox {color:#ddd;}
            QDialog#CepScopeDialog QListWidget {background:#1b1b1b;alternate-background-color:#222;
                border:1px solid #3c3c3c;color:#ddd;}
            QDialog#CepScopeDialog QListWidget::item {padding:3px 4px;}
            QDialog#CepScopeDialog QListWidget::item:selected {background:#354a62;color:#fff;}
            QDialog#CepScopeDialog QPushButton {border:1px solid #555;border-radius:3px;
                background:#2b2b2b;color:#ddd;padding:4px 10px;}
            QDialog#CepScopeDialog QPushButton:disabled {background:#252525;border-color:#393939;color:#898989;}
            QDialog#CepScopeDialog QPushButton:focus {border-color:#85b8f1;}
        """)
        self.setSizeGripEnabled(True);self.resize(710,525);self.setMinimumSize(520,410)
        self.read_current=read_current;self.port=port;self.selection=selection
        self.mode="history" if selection is None else "quarantine"
        self.phase="idle";self.view=None;self.checked_operation=None;self.operation="";self.rows=()
        self._thread=None;self._closing=False;self._queue=Queue();self._stop=Event()
        self._busy_kind=""
        box=QVBoxLayout(self);box.setContentsMargins(15,13,15,12);box.setSpacing(7)
        self.title=_label();self.title.setStyleSheet("font-weight:600; font-size:12pt;")
        box.addWidget(self.title)
        self.sub=_label();self.sub.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        box.addWidget(self.sub)
        self.path_text=QPlainTextEdit()
        self.path_text.setReadOnly(True);self.path_text.setTabChangesFocus(True)
        self.path_text.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.path_text.setAccessibleName("Полный путь папки")
        self.path_text.setStyleSheet("QPlainTextEdit{background:#202020;color:#d6d6d6;border:1px solid #3c3c3c;}")
        self.path_text.setFixedHeight(self.fontMetrics().height()*3+12)
        self.path_text.hide();box.addWidget(self.path_text)
        self.list=QListWidget();self.list.setAlternatingRowColors(True)
        self.list.setAccessibleName("Файлы папки или список записей")
        box.addWidget(self.list,1)
        self.warning=_label();box.addWidget(self.warning)
        self.status=_label();box.addWidget(self.status)
        self.consent=QCheckBox();self.consent.setVisible(False);box.addWidget(self.consent)
        actions=QHBoxLayout();self.inspect_btn=QPushButton("Проверить состояние")
        self.preview_btn=QPushButton("Предпросмотр возврата…");self.back=QPushButton("К списку")
        self.apply_btn=QPushButton();self.cancel=QPushButton("Отмена")
        for w in (self.inspect_btn,self.preview_btn,self.back,self.apply_btn):
            w.setAutoDefault(False);w.setDefault(False)
        self.apply_btn.setStyleSheet("QPushButton:enabled{background:#215d98;color:white;}") 
        actions.addStretch(1)
        for w in (self.back,self.inspect_btn,self.preview_btn,self.apply_btn,self.cancel):actions.addWidget(w)
        box.addLayout(actions)
        self.cancel.setAutoDefault(True);self.cancel.setDefault(True)
        self.cancel.clicked.connect(self.reject);self.inspect_btn.clicked.connect(self.inspect_selected)
        self.preview_btn.clicked.connect(self.preview_restore);self.back.clicked.connect(self.load_history)
        self.apply_btn.clicked.connect(self.submit);self.consent.toggled.connect(self._buttons)
        self.list.currentRowChanged.connect(self._select_history)
        self.timer=QTimer(self);self.timer.setInterval(45);self.timer.timeout.connect(self._poll)
        self.timer.start()
        self._buttons()
        if selection is None:self.load_history()
        else:self.load_quarantine()

    @property
    def busy(self):return self._thread is not None

    def _matches(self):
        try:return self.selection is None or self.read_current()==self.selection
        except Exception:return False

    def _buttons(self,*_):
        self.list.setEnabled(not self.busy)
        active=self.phase=="view"
        h=self.phase=="history"
        self.inspect_btn.setVisible(h);self.preview_btn.setVisible(h)
        self.inspect_btn.setEnabled(h and bool(self.operation) and not self.busy)
        self.preview_btn.setEnabled(h and bool(self.operation) and self.checked_operation==self.operation and not self.busy)
        self.back.setVisible(self.mode=="history" and not h and self.phase not in ("busy","idle"))
        self.consent.setVisible(active);self.apply_btn.setVisible(active)
        self.apply_btn.setEnabled(active and self.view is not None and self.consent.isChecked() and
                                  not self.busy and self._matches())
        self.cancel.setEnabled(self._busy_kind!="apply")
        self.cancel.setText("Закрыть" if self.phase in ("history","done","error") else "Отмена")
        self.cancel.setDefault(True)

    def _journal_emit(self,status,reason="",*,operation=None,terminal=False):
        entry=self._journal_entry
        if entry is None:return
        action,target,op=entry
        if terminal:self._journal_entry=None
        self.outcome.emit(CepOutcome(action,status,target,reason,op if operation is None else operation))

    def _journal_cancel(self):
        self._journal_emit("cancelled","Подтверждённая операция не запускалась.",terminal=True)

    def _invalidate(self):
        self._journal_emit("refused","Выбор или список изменился. Операция не запускалась.",terminal=True)
        self.view=None;self.checked_operation=None;self.consent.setChecked(False)
        self.phase="error";self.status.setText("Выбор или список изменился. Открой предпросмотр заново.")
        self.warning.clear();self._buttons()

    def _start(self,kind,fn,*args):
        if self.busy:return False
        self._busy_kind=kind;self._stop=Event();self._queue=Queue()
        self._thread=Thread(target=_run,args=(self._queue,fn,args,self._stop),
                            daemon=kind!="apply",name="pi-cep-ui-"+kind)
        self.phase="busy";self.consent.setChecked(False)
        self.status.setText({"apply":"Операция идёт. Дождись проверки результата.",
                             "history":"Читаю записи карантина…","inspect":"Сверяю папку и сохранённые данные…"
                            }.get(kind,"Проверяю папку, файлы и процессы Adobe…"))
        self._buttons();self._thread.start();return True

    def load_quarantine(self):
        if self.busy:return
        if self.selection is not None:
            self._journal_entry=("quarantine",str(Path(self.selection.root)/self.selection.folder),"")
        self.title.setText("Карантин пользовательской CEP-панели")
        self.sub.setText(self.selection.folder if self.selection else "")
        if not self._matches():self._invalidate();return
        self._start("quarantine",self.port.quarantine,self.selection)

    def load_history(self):
        if self.busy:return
        self._journal_cancel()
        self.mode="history";self.view=None;self.operation="";self.checked_operation=None
        self.title.setText("История карантина CEP")
        self.sub.setText("Выбери запись и проверь, где папка находится сейчас.")
        self.warning.clear();self.path_text.hide();self.list.clear()
        self._start("history",self.port.history)

    def _select_history(self,index):
        if self.phase!="history":return
        self.operation=self.rows[index].operation if 0<=index<len(self.rows) else ""
        self.checked_operation=None;self.status.setText("Запись в журнале не подтверждает текущее состояние.")
        self._buttons()

    def inspect_selected(self):
        if self.phase!="history" or not self.operation or self.busy:return
        self.checked_operation=None
        self._start("inspect",self.port.inspect,self.operation)

    def preview_restore(self):
        if self.phase!="history" or not self.operation or self.checked_operation!=self.operation or self.busy:return
        index=self.list.currentRow()
        label=self.rows[index].label if 0<=index<len(self.rows) else self.operation
        self._journal_entry=("restore",label,self.operation)
        self._start("restore",self.port.restore,self.operation)

    def _show_view(self,v):
        self._journal_entry=(v.action,v.origin,v.operation)
        self._journal_emit("preview","Состав папки проверен; перемещения пока не было.")
        self.view=v;self.phase="view";self.list.clear();self.list.addItems(v.files)
        restore=v.action=="restore"
        self.title.setText(("Вернуть папку из карантина" if restore else "Переместить всю папку в карантин"))
        self.sub.setText(f"{v.bundle}  ·  Личный профиль  ·  {'Куда вернуть папку:' if restore else 'Откуда переместить папку:'}")
        self.path_text.setPlainText(v.origin);self.path_text.setToolTip(v.origin);self.path_text.show()
        self.status.setText(f"При проверке: файлов {len(v.files)} · {v.bytes:,} байт".replace(","," "))
        self.warning.setText(("Вернётся та же физическая папка. Если исходное имя занято или сохранённые "
                   "данные изменились, возврат будет остановлен. Ничего не перезаписывается."
                  if restore else "Переместятся все текущие файлы папки, включая твои настройки и пресеты. "
                  "Файл, добавленный в момент переноса, тоже попадёт в карантин. При расхождении "
                  "данные сохранятся, а операция потребует ручной проверки."))
        self.consent.setText("Подтверждаю возврат всей папки" if restore else "Подтверждаю перенос всей текущей папки")
        self.apply_btn.setText("Вернуть папку" if restore else "В карантин")
        self.consent.setChecked(False);self.cancel.setFocus();self._buttons()

    def submit(self):
        if self.phase!="view" or self.busy or self.view is None or not self.consent.isChecked():return
        if not self._matches():self._invalidate();return
        v,self.view=self.view,None
        if self._start("apply",self.port.apply,v.id):
            self._journal_emit("started","Пользователь подтвердил перенос всей папки; ожидается проверка результата.")

    def _poll(self):
        if self.phase=="view" and not self._matches():self._invalidate()
        if not self.busy:return
        if self._busy_kind=="quarantine" and not self._matches() and not self._closing:
            self._stop.set()
        try:ok,value=self._queue.get_nowait()
        except Empty:return
        thread=self._thread;thread.join(0)
        kind,self._thread,self._busy_kind=self._busy_kind,None,""
        if self._closing:
            self._journal_cancel()
            self.timer.stop();super().reject();return
        if kind=="quarantine" and (self._stop.is_set() or not self._matches()):
            self._invalidate();return
        if not ok:
            self.phase="error";self.view=None
            self.status.setText(_error(value,kind));self._buttons()
            if kind=="apply":
                # A refusal after dispatch may occur after a directory rename.
                # Never convert that ambiguity into failure-with-no-change.
                reason={
                    "host_open_or_unknown":"Не подтверждено, что хост Adobe закрыт.",
                    "scope_changed":"Изменилась область операции.",
                    "changed_since_confirmation":"Состав папки изменился после проверки.",
                    "destination_occupied":"Путь назначения занят.",
                    "confirmation_expired":"Срок подтверждения истёк.",
                    "expired_or_unapproved_confirmation":"Подтверждение недействительно.",
                    "cancelled":"Проверка результата прервана.",
                    "contents_changed_during_move":"Содержимое изменилось во время переноса.",
                }.get(value,"Служба не вернула проверенный результат.")
                self._journal_emit("unknown",reason,terminal=True)
                self.refreshNeeded.emit()
            elif kind in ("restore","quarantine"):
                self._journal_emit("refused",_error(value,kind),terminal=True)
            return
        if kind in ("restore","quarantine"):
            expected="restore" if kind=="restore" else "quarantine"
            if type(value) is not View or value.action!=expected or (kind=="restore" and value.operation!=self.operation):
                self.phase="error";self.status.setText("Результат не относится к выбранной операции.")
                self._journal_emit("refused","Предпросмотр не соответствует выбранной операции.",terminal=True)
            else:self._show_view(value);return
        elif kind=="history":
            self.phase="history";self.rows=value;self.list.clear()
            for row in self.rows:
                item=QListWidgetItem(f"{row.label}   ·   {_phase_label(row.phase)}")
                item.setToolTip(row.operation);self.list.addItem(item)
            self.status.setText("Записей пока нет." if not self.rows else "Выбери запись. Состояние ещё не проверялось.")
        elif kind=="inspect":
            self.phase="history"
            index=self.list.currentRow()
            self.checked_operation=None
            if (0<=index<len(self.rows) and self.rows[index].operation==self.operation==value.operation):
                self.status.setText(_observed_label(value.status))
                if value.status=="observed_in_quarantine":self.checked_operation=self.operation
            else:self._select_history(index)
        elif kind=="apply":
            self.phase="done";self.list.clear();self.warning.clear()
            entry=self._journal_entry
            expected={"quarantine":"quarantined","restore":"restored"}.get(entry[0]) if entry else None
            confirmed=(type(value) is Q.Result and expected is not None and value.status==expected
                       and type(value.operation) is str and re.fullmatch(r"op-[0-9a-f]{32}",value.operation)
                       and (entry[0]!="restore" or entry[2]==value.operation))
            if confirmed:
                self._journal_emit(value.status,"Проверены папка и её содержимое.",
                                   operation=value.operation,terminal=True)
                self.title.setText("Папка в карантине" if value.status=="quarantined" else "Папка возвращена")
                self.status.setText("Проверены папка и её содержимое.  Операция: "+value.operation)
            else:
                self.phase="error";self.status.setText(_error("",kind))
                self._journal_emit("unknown","Ответ не соответствует подтверждённой операции.",terminal=True)
        self._buttons()
        if kind=="apply":self.refreshNeeded.emit()

    def request_close(self):
        if self.busy:
            if self._busy_kind=="apply":
                self.status.setText("Операция уже подтверждена. Дождись результата, прежде чем закрывать окно.")
            else:
                self._closing=True;self._stop.set();self.status.setText("Отменяю проверку…")
            return False
        self._journal_cancel()
        self.timer.stop();return True

    def reject(self):
        if self.request_close():super().reject()
    def accept(self):
        # The default Return action can only close/cancel; never approve.
        self.reject()
    def closeEvent(self,event):
        if not self.request_close():event.ignore()
        else:super().closeEvent(event)


class CepActions(QObject):
    refreshNeeded=Signal()
    outcome=Signal(object)
    def __init__(self,parent,*,current_selection,service_factory=None):
        super().__init__(parent);self._parent=parent;self._read=current_selection
        self._factory=service_factory or _NativePort;self.dialog=None

    def _open(self,selection):
        if self.dialog is not None:
            self.dialog.raise_();self.dialog.activateWindow();return self.dialog
        dlg=_Dialog(self._parent,self._read,self._factory(),selection,outcome_sink=self.outcome.emit)
        self.dialog=dlg
        dlg.refreshNeeded.connect(self.refreshNeeded.emit)
        def done(_):
            if self.dialog is dlg:self.dialog=None
            dlg.deleteLater()
        dlg.finished.connect(done);dlg.open()
        return dlg

    def open_selected(self):
        try:sel=self._read()
        except Exception:return None
        return self._open(sel) if type(sel) is SelectedCEP else None

    def open_history(self):
        return self._open(None)

    def request_close(self):
        if self.dialog is None:return True
        if not self.dialog.request_close():return False
        self.dialog.reject();return True
