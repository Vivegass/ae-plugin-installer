"""PI-10: history is an observation view, not a plugin removal or ownership route.

Injected readers return already scoped records. They run on a worker; SQLite
connections must be opened/closed on that thread by the caller. Merely opening
the tab never opens a DB or reads a log. The optional importer may read *one*
chosen historical TXT only; regular reload can read its prior index, never TXT.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from pathlib import Path
from queue import Empty, Queue
import math
import sys
import stat
import tempfile
from time import monotonic
from threading import Event, Thread
from typing import Callable

import unicodedata

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QComboBox, QHBoxLayout,
                               QLabel, QMenu, QMessageBox, QPushButton, QTableWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)

from .inventory import ScanRoot
from .legacy_history import HistoryRow, LegacyHistory, SourceSlot
from .receipts import Scope

PAGE_SIZE = 100
RECEIPTS = "Квитанции Pi"
SOURCE = "TXT · исходники"
EXE = "TXT · EXE"
SLOTS = {SourceSlot.SOURCE: SOURCE, SourceSlot.EXE: EXE}


@dataclass(frozen=True)
class ReadOnly:
    """Trusted, side-effect-free reader(control); it must check cancellation around I/O."""
    read: Callable
    timeout: float = 3.0

    def __post_init__(self):
        if not callable(self.read) or not math.isfinite(self.timeout) or not .05 <= self.timeout <= 15:
            raise ValueError("invalid bounded reader")


@dataclass(frozen=True)
class ReadControl:
    stop: Event
    deadline: float

    @property
    def cancelled(self):
        return self.stop.is_set() or monotonic() >= self.deadline

    def remaining(self):
        return max(0., self.deadline - monotonic())


@dataclass(frozen=True, init=False)
class FixtureTxtImporter:
    """Closed fixture writer. No callback, command, existing DB or user-selected root.

    Allocate a NEW private index and two empty TXT fixtures. The application never
    allocates this port; a deployment needs its own separately reviewed adapter.
    Pi-05 enforces a 200 ms SQLite busy_timeout, validated local file identity,
    input/row bounds and a transaction. The write thread performs one such
    operation only. No injected reader ever runs in the writing thread.
    """
    root: Path
    scope: Scope
    identity: tuple

    def __init__(self, base: Path, scope: Scope):
        base = Path(base).resolve(strict=True)
        temp = Path(tempfile.gettempdir()).resolve(strict=True)
        if not base.is_relative_to(temp) or type(scope) is not Scope:
            raise ValueError("fixture allocator requires a temporary test directory")
        # ScanRoot uses the existing lexical + local-volume validation; no scan.
        ScanRoot("scripts", base)
        root = Path(tempfile.mkdtemp(prefix="pi-hist-fixture-",dir=base))
        (root/"dist").mkdir()
        for name in ("install_log.txt","dist/install_log.txt"):
            (root/name).touch(exist_ok=False)
        st=root.stat()
        if not st.st_ino:
            raise ValueError("fixture directory identity unavailable")
        object.__setattr__(self,"root",root)
        object.__setattr__(self,"scope",scope)
        object.__setattr__(self,"identity",(st.st_dev,st.st_ino))
        with LegacyHistory.open_fixture(self.database,scope):
            pass

    @property
    def database(self):
        return self.root/"history.sqlite"

    def _apply(self, slot, stop):
        if stop.is_set():
            return None
        st=self.root.lstat()
        if (st.st_dev,st.st_ino)!=self.identity or not stat.S_ISDIR(st.st_mode):
            raise ValueError("fixture root changed")
        target=self.root/("install_log.txt" if slot is SourceSlot.SOURCE else "dist/install_log.txt")
        if target.lstat().st_size>64*1024:
            raise ValueError("fixture input too large")
        with LegacyHistory.open_fixture(self.database,self.scope) as store:
            if stop.is_set():
                return None
            return store.import_from(self.root,slot)


@dataclass(frozen=True)
class NativeTxtImporter:
    """Closed production capability: exactly one known slot, no path or injectable callback."""
    @staticmethod
    def allowed(slot):
        return type(slot) is SourceSlot and (not getattr(sys, "frozen", False) or slot is SourceSlot.EXE)

    @staticmethod
    def apply(slot, stop):
        if not NativeTxtImporter.allowed(slot):
            raise ValueError("unsupported source")
        if stop.is_set():
            return None
        from .native_user_import import current_user_history
        from .user_history_store import MAX_WORK
        return current_user_history().import_legacy(slot, ReadControl(stop, monotonic()+MAX_WORK))


@dataclass(frozen=True)
class HistorySources:
    receipts: ReadOnly | None = None
    legacy: ReadOnly | None = None
    import_slot: FixtureTxtImporter | NativeTxtImporter | None = None
    scope: str = "unknown"  # label only; never used to open storage or to grant access


@dataclass(frozen=True)
class ReceiptView:
    """Optional typed output of a trusted same-scope, same-revision event-to-package join.

    Raw event payload fields, labels in old TXT, subjects and package paths are
    never used as a fallback display name. No package name grants ownership.
    """
    event: dict
    package: str


def _display_name(label):
    if not isinstance(label, str) or not 1 <= len(label) <= 120 or not label.strip():
        return "—"
    if any(not (unicodedata.category(c)[0] in "LN" or c in " .-+&()_") for c in label):
        return "—"
    return label.strip()


_EVENTS = {"begin":"Начало сеанса", "backup":"Резервная копия", "prepare":"Подготовка шага",
           "finalize":"Проверка шага", "report":"Отчёт о выполнении", "finish":"Завершение сеанса"}
_STATUSES = {"applied":"Применено", "partial":"Частично", "no_change":"Без изменений",
             "skipped":"Пропущено", "failed":"Ошибка", "cancelled":"Отменено",
             "prepared":"Подготовлено", "needs_review":"Нужна проверка",
             "reboot_pending":"Ожидает перезапуска", "unknown":"Неизвестно"}
_LEGACY = {"opaque":"Запуск или шаг без подтверждённого результата",
           "unrecognized":"Неизвестный формат", "invalid_time":"Некорректная дата",
           "malformed":"Не удалось разобрать", "line_too_long":"Строка слишком длинная",
           "invalid_encoding":"Неизвестная кодировка", "invalid_copy_path":"Некорректный путь",
           "copy_reported":"В TXT записано копирование", "ambiguous":"Несколько совпадений",
           "not_covered":"Каталог не обследован", "unknown_partial":"Неполный список",
           "not_observed":"Файл не найден при сверке", "matched_by_path":"Совпал только путь"}
_INTENT = {"install":"Установка", "restore":"Восстановление", "remove":"Удаление"}


@dataclass(frozen=True)
class _Row:
    source: str
    order: tuple
    time: str
    operation: str
    result: str
    note: str
    revision: str | None = None
    package: str = "—"


def _time(value, *, utc):
    if not isinstance(value, str) or len(value)>42:
        return "—"
    try:
        dt = datetime.fromisoformat(value)
        if utc and (dt.tzinfo is None or dt.utcoffset()!=timedelta(0)):
            return "—"
        if not utc and dt.tzinfo is not None:
            return "—"
        return dt.strftime("%d.%m.%Y %H:%M:%S") + (" UTC" if utc else " · местное")
    except (ValueError, OverflowError):
        return "—"


def _number(value):
    return value if type(value) is int and 0 <= value < 2**63 else 0


def _receipt(row):
    # NEVER forward the raw data/subject, request ID, SID, proof, names or commands.
    package = "—"
    if isinstance(row, ReceiptView):
        package, row = _display_name(row.package), row.event
    tag = row["event_type"]
    data = row.get("data") or {}
    code = data.get("status")
    result = _STATUSES.get(code, "Записано" if not code else "Неизвестный статус")
    note = ""
    if tag == "begin":
        note = _INTENT.get(data.get("intent"), "")
    elif tag == "report":
        note = f"Шагов: {_number(data.get('step_count'))}"
        if data.get("sandbox") is True:
            note += " · песочница"
    elif tag == "backup":
        note = "Проверена" if data.get("verified") is True else "Без подтверждения проверки"
    return _Row(RECEIPTS, (_number(row["sequence"]),), _time(row.get("utc"),utc=True),
                _EVENTS.get(tag, "Другое событие"), result, note, package=package)


def _legacy(row):
    if not isinstance(row, HistoryRow) or row.source not in SLOTS:
        raise ValueError("invalid legacy projection")
    number, generation = _number(row.line_no), _number(row.generation)
    note = f"Поколение {generation}, строка {number}"
    if row.possible_copy:
        note += " · возможная копия"
    return _Row(SLOTS[row.source], (generation, number), _time(row.time_local,utc=False),
                "Запись старого журнала", _LEGACY.get(row.status, "Неизвестный статус"),
                note, row.link.revision if row.status=="matched_by_path" and row.link else None)


def _import(writer, slot, stop, queue):
    # The only accepted writer is the exact closed type, not a subclass / arbitrary callback.
    try:
        if type(writer) is FixtureTxtImporter:
            result = FixtureTxtImporter._apply(writer, slot, stop)
        elif type(writer) is NativeTxtImporter:
            result = NativeTxtImporter.apply(slot, stop)
        else:
            raise ValueError("unsupported writer")
        if result is None:
            notice = "Импорт отменён до записи."
        else:
            notice = f"{SLOTS[slot]}: добавлено строк: {_number(result.added)}."
            if result.pending_tail:
                notice += " Последняя строка ещё не закончена."
            if result.diagnostic:
                notice += " У источника есть диагностическое замечание."
    except Exception:
        notice = "Импорт не подтверждён. Проверьте источник перед повтором."
    queue.put(notice)


def _read(sources, control, queue):
    rows, notices = [], []
    for label, reader, project in ((RECEIPTS, sources.receipts, _receipt),
                                   ("Старые TXT", sources.legacy, _legacy)):
        if control.cancelled:
            break
        if type(reader) is not ReadOnly:
            notices.append(f"{label}: источник не подключён.")
            continue
        try:
            batch = []
            sub = ReadControl(control.stop, min(control.deadline,monotonic()+reader.timeout))
            for item in reader.read(sub):
                if sub.cancelled:
                    raise TimeoutError("read expired")
                batch.append(project(item))
            if sub.cancelled:
                raise TimeoutError("read expired")
            rows.extend(batch)
        except Exception:
            notices.append(f"{label}: источник недоступен.")
    # UTC, legacy local time and rotated files have distinct time/order domains.
    # Group by origin then by that origin's receipt sequence / generation-line.
    ordered = []
    for label in (RECEIPTS, SOURCE, EXE):
        ordered.extend(sorted((r for r in rows if r.source==label), key=lambda r:r.order, reverse=True))
    queue.put((tuple(ordered), tuple(notices)))


def _label(text):
    label=QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


class HistoryPane(QWidget):
    """Read-only selection; never authorizes delete/restore from a history row."""
    def __init__(self, sources=None, *, open_old_txt=None, parent=None):
        super().__init__(parent)
        self._sources = sources or HistorySources()
        readers = [r for r in (self._sources.receipts,self._sources.legacy) if type(r) is ReadOnly]
        self._can_read = bool(readers)
        self._read_timeout = sum(r.timeout for r in readers)
        self._native_import = type(self._sources.import_slot) is NativeTxtImporter
        self._confirming = False
        self._confirmation_generation = 0
        self._can_import = type(self._sources.legacy) is ReadOnly and (
            self._native_import or type(self._sources.import_slot) is FixtureTxtImporter)
        self._worker = None
        self._writing = False
        self._closing_write = False
        self._prefix = ""
        self._read_deadline = 0.
        self._retired_reader = None
        self._stop = Event()
        self._lease = [None, self._stop]
        self._results = Queue()
        self._all = ()
        self._revision = None
        self._page = 0
        self._poll=QTimer(self)
        self._poll.setInterval(30)
        self._poll.timeout.connect(self._collect)
        # Work has no Qt references and can complete independently of the view.
        # A forced parent destruction / application quit cannot orphan a write.
        # Only finite, local import transactions can reach this exit fence.
        lease = self._lease
        def retire(*_):
            writer, stop = lease
            stop.set()
            if writer is not None:
                writer.join()
        self.destroyed.connect(retire)
        QApplication.instance().aboutToQuit.connect(self._retire_on_quit)
        box=QVBoxLayout(self)
        box.setContentsMargins(8,6,8,6)
        top=QHBoxLayout()
        heading=_label("История операций")
        heading.setObjectName("PanelTab")
        top.addWidget(heading)
        self.kind_filter=QComboBox()
        self.kind_filter.setAccessibleName("Источник истории")
        self.kind_filter.addItems(["Все источники", RECEIPTS, SOURCE, EXE])
        top.addWidget(self.kind_filter)
        top.addStretch()
        self.reload=QPushButton("Обновить")
        self.reload.setEnabled(self._can_read)
        self.reload.clicked.connect(self._reload)
        self.import_button=QPushButton("Импортировать TXT…")
        self.import_button.setEnabled(self._can_import)
        self.import_button.setToolTip("Выберите один журнал. Импорт добавляет только исторические записи.")
        menu=QMenu(self.import_button)
        self.import_actions={}
        for slot, title in ((SourceSlot.SOURCE,"Из папки исходников · install_log.txt"),
                            (SourceSlot.EXE,"Из папки программы · dist/install_log.txt")):
            if self._native_import and getattr(sys, "frozen", False) and slot is SourceSlot.EXE:
                title = "Рядом с программой · install_log.txt"
            action=menu.addAction(title)
            action.setEnabled(self._can_import and
                              (not self._native_import or NativeTxtImporter.allowed(slot)))
            action.triggered.connect(lambda checked=False,s=slot:self._start(s))
            self.import_actions[slot]=action
        self.import_button.setMenu(menu)
        top.addWidget(self.reload)
        top.addWidget(self.import_button)
        box.addLayout(top)
        self.status=_label("Нажмите «Обновить», чтобы прочитать историю." if self._can_read else
                           "Хранилище истории не подключено. Старый текстовый журнал можно открыть ниже.")
        box.addWidget(self.status)
        self.table=QTableWidget(0,6)
        self.table.setAccessibleName("История; просмотр записей без изменения плагинов")
        self.table.setHorizontalHeaderLabels(["Когда","Пакет","Источник","Операция","Результат","Подробности"])
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(24)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        head=self.table.horizontalHeader()
        head.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        for col,width in enumerate((177,140,123,170,286,240)):
            head.resizeSection(col,width)
        head.setStretchLastSection(True)
        box.addWidget(self.table,1)
        footer=QHBoxLayout()
        self.count=_label("—")
        footer.addWidget(self.count)
        self.previous_page=QPushButton("Назад")
        self.next_page=QPushButton("Далее")
        self.previous_page.clicked.connect(lambda:self._flip(-1))
        self.next_page.clicked.connect(lambda:self._flip(1))
        footer.addWidget(self.previous_page)
        footer.addWidget(self.next_page)
        footer.addStretch()
        self.old_txt=QPushButton("Открыть старый TXT")
        self.old_txt.setEnabled(open_old_txt is not None)
        if open_old_txt is not None:
            self.old_txt.clicked.connect(open_old_txt)
        self.key_history = QPushButton("Проверить изменения AE…")
        self.key_history.setToolTip("Только чтение: записи об изменениях ключей AE и наличии проверенной копии.")
        self.key_history.hide()
        footer.addWidget(self.key_history)
        self.cep_history = QPushButton("Карантин CEP / Восстановить…")
        self.cep_history.setToolTip("Открыть отдельную историю карантина CEP текущего пользователя.")
        self.cep_history.hide()
        footer.addWidget(self.cep_history)
        footer.addWidget(self.old_txt)
        box.addLayout(footer)
        self.kind_filter.currentIndexChanged.connect(self._filter)
        self._uncertain=False
        self._loaded=False
        self._draw()

    def bind_key_history(self, open_history):
        self.key_history.clicked.connect(open_history)
        self.key_history.show()

    def bind_cep_history(self, open_history):
        self.cep_history.clicked.connect(open_history)
        self.cep_history.show()

    @property
    def busy(self):
        return self._worker is not None

    def _reload(self):
        self._start(None)

    def _confirm_native_txt(self, slot):
        source = ("install_log.txt рядом с программой" if getattr(sys, "frozen", False) else
                  "install_log.txt в папке исходников" if slot is SourceSlot.SOURCE else
                  "dist/install_log.txt в папке исходников")
        return QMessageBox.question(self, "Импорт старого журнала",
            f"Прочитать {source} и добавить его записи в историю текущего пользователя?\n\n"
            "Плагины не изменятся. Записи TXT не подтверждают установку через Pi.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No) == QMessageBox.StandardButton.Yes

    def _start(self, slot):
        if self._confirming or self.busy or not self._can_read or (slot is not None and not self._can_import):
            return
        if self._retired_reader is not None:
            if self._retired_reader.is_alive():
                self.status.setText("Предыдущее чтение ещё завершается. Можно закрыть окно.")
                return
            self._retired_reader=None
        if slot is not None and self._native_import:
            if not NativeTxtImporter.allowed(slot):
                return
            generation = self._confirmation_generation
            self._confirming = True
            try:
                if not self._confirm_native_txt(slot) or generation != self._confirmation_generation:
                    return
            finally:
                self._confirming = False
        self._stop=Event()
        self._lease[1]=self._stop
        self._results=Queue()
        self.reload.setEnabled(False)
        self.import_button.setEnabled(False)
        self._writing = slot is not None
        self._closing_write=False
        if self._writing:
            self.status.setText(f"Импорт: {SLOTS[slot]}…")
            self._worker=Thread(target=_import,args=(self._sources.import_slot,slot,self._stop,self._results),
                                name="PiHistoryUserImport" if self._native_import else "PiHistoryFixtureWrite",
                                daemon=False)
            self._lease[0]=self._worker
        else:
            self.status.setText("Чтение истории…")
            self._read_deadline=monotonic()+self._read_timeout
            control=ReadControl(self._stop,self._read_deadline)
            # Pure reads have no Qt handles and cannot keep the process alive
            # if a misbehaving injected reader fails its cancellation contract.
            self._worker=Thread(target=_read,args=(self._sources,control,self._results),
                                name="PiHistoryReadOnly",daemon=True)
        try:
            self._worker.start()
        except RuntimeError:
            self._idle()
            self.status.setText("Не удалось начать операцию.")
            return
        self._poll.start()

    def _idle(self):
        self._worker=None
        self._lease[0]=None
        self._writing=False
        self._poll.stop()
        self.reload.setEnabled(self._can_read)
        self.import_button.setEnabled(self._can_import)

    def _stop_read(self,message):
        self._stop.set()
        self._retired_reader=self._worker
        self._idle()
        self._prefix=""
        self.status.setText(message)

    def _collect(self):
        if not self.busy:
            return
        if not self._writing and monotonic() >= self._read_deadline:
            self._stop_read("Время чтения истекло. Список не обновлён.")
            return
        try:
            result=self._results.get_nowait()
        except Empty:
            return
        self._worker.join()
        writing, closing = self._writing,self._closing_write
        self._idle()
        if writing:
            self.status.setText(result)
            if not closing:
                self._prefix=result+" "
                self._start(None)
            return
        if self._stop.is_set():
            return
        rows, notes=result
        self._all=rows
        self._loaded=True
        self._uncertain=bool(notes)
        self._page=0
        self._draw()
        scope={"user":"Профиль пользователя", "machine":"Этот компьютер"}.get(self._sources.scope,"")
        note=" ".join(notes) or ("История прочитана." if rows else "Записей пока нет.")
        self.status.setText(self._prefix+(f"{scope}. {note}" if scope else note))
        self._prefix=""

    def workspace_revision(self, revision):
        """A previous path match *or absence* says nothing about a new scan."""
        if revision != self._revision:
            if self.busy and not self._writing:
                self._stop_read("Список плагинов изменился. Обновите историю для новой сверки.")
            dependent = {_LEGACY[k] for k in ("matched_by_path","ambiguous","not_covered",
                                              "unknown_partial","not_observed")}
            self._all = tuple(replace(r, result="Нужна повторная сверка", revision=None)
                              if r.source != RECEIPTS and r.result in dependent else r for r in self._all)
        self.set_inventory_revision(revision)

    def set_inventory_revision(self, revision):
        """No action or navigation is available for historical location matches."""
        self._revision=revision
        self._draw()

    def _filter(self):
        self._page=0
        self._draw()

    def _flip(self, step):
        self._page+=step
        self._draw()

    def _draw(self):
        index=self.kind_filter.currentIndex()
        origin=(None,RECEIPTS,SOURCE,EXE)[index]
        visible=self._all if not origin else tuple(r for r in self._all if r.source==origin)
        total=len(visible)
        self._page=min(max(self._page,0),max(0,(total-1)//PAGE_SIZE))
        first=self._page*PAGE_SIZE
        batch=visible[first:first+PAGE_SIZE]
        self.table.setUpdatesEnabled(False)
        try:
            self.table.clearSelection()
            self.table.setRowCount(len(batch))
            for n,r in enumerate(batch):
                status=r.result
                if r.revision is not None:
                    if self._revision is None:
                        status="Путь совпадал при прежней сверке"
                    elif self._revision!=r.revision:
                        status="Нужна повторная сверка"
                for col,value in enumerate((r.time,r.package,r.source,r.operation,status,r.note)):
                    cell=QTableWidgetItem(value)
                    cell.setToolTip(value)
                    self.table.setItem(n,col,cell)
        finally:
            self.table.setUpdatesEnabled(True)
        self.count.setText(f"{first+1}–{first+len(batch)} из {total}" if total else
                           ("Нет доступных записей" if self._uncertain else "0 записей" if self._loaded else "—"))
        self.previous_page.setEnabled(self._page>0)
        self.next_page.setEnabled(first+len(batch)<total)

    def _retire_on_quit(self):
        self._confirmation_generation += 1
        self._stop.set()
        if self._writing and self._worker is not None:
            self._worker.join()

    def request_close(self):
        self._confirmation_generation += 1
        if self.busy and self._writing:
            self._closing_write=True
            self._stop.set()
            self.status.setText("Окно пока не закрыто: завершается импорт. Дождитесь результата и закройте его снова.")
            return False
        if self.busy:
            self._stop_read("Чтение отменено.")
        return True

    def closeEvent(self,event):
        if not self.request_close():
            event.ignore()
            return
        super().closeEvent(event)
