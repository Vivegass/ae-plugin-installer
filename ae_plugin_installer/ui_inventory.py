"""Read-only inventory workspace. Display grouping is never a removal boundary."""
from __future__ import annotations

from collections import defaultdict
import re
from queue import Empty, Queue
from threading import Event, Thread

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QAction
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QFrame,
                               QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget, QMenu,
                               QPushButton, QScrollArea, QSizePolicy, QSplitter, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget)

from . import ae_effect_display as display
from . import inventory, ui_preview

CHECK = Qt.CheckState
USER = Qt.ItemDataRole.UserRole
UNKNOWN = "Неизвестно"
STYLES = """
QTabWidget#WorkspaceTabs::pane { border: 0; }
QTabWidget#WorkspaceTabs QTabBar::tab {
    padding: 4px 12px; background:#232323; color:#aaa; border-bottom:2px solid transparent;
}
QTabWidget#WorkspaceTabs QTabBar::tab:selected { color:#eee; border-bottom-color:#589bee; }
QFrame#InventoryPanel {background:#202020;border:1px solid #303030;}
QLabel#InventoryHeading {color:#ddd;font-weight:600;border-bottom:1px solid #303030;padding-bottom:5px;}
QLabel#InventoryRemovalStatus {color:#e0b47c;padding:2px 3px;}
QListWidget#InventoryCatalog {border:0;background:#202020;}
QListWidget#InventoryCatalog::item {padding:4px;}
QListWidget#InventoryCatalog::item:selected {background:#354659;color:white;}
QWidget#InventoryActions QPushButton {border:1px solid #494949;border-radius:2px;padding:2px 9px;}
QWidget#InventoryActions QPushButton:disabled {background:#232323;color:#888;border-color:#393939;}
QWidget#InventoryActions QPushButton:focus {border-color:#83b9fc;}
QPushButton#InventoryPreviewButton:enabled {background:#215d98;color:white;border:1px solid #3475b7;}
QPushButton#InventoryPreviewButton:enabled:hover {background:#296eaf;}
QPushButton#InventoryPreviewButton:focus {border:1px solid #a4d0ff;}
"""


def _label(text=""):
    # File names and externally supplied metadata must never become rich text.
    label = QLabel(text)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    return label


def _panel(title):
    panel = QFrame()
    panel.setObjectName("InventoryPanel")
    box = QVBoxLayout(panel)
    box.setContentsMargins(7, 6, 7, 5)
    box.setSpacing(5)
    label = _label(title)
    label.setObjectName("InventoryHeading")
    box.addWidget(label)
    return panel, box


def _key(row):
    return (row.root, row.relative, row.physical_id)


def _presentation_group(row):
    """Extra display folders only; keep the original immutable InventoryEntry."""
    origin = getattr(row, "display_origin", None)
    confidence = getattr(row, "origin_confidence", None)
    evidence = getattr(row, "origin_evidence", ())
    prefix = ()
    if evidence and origin in ("adobe_builtin", "bundled_third_party"):
        if confidence == "confirmed":
            prefix = ("Встроенное Adobe" if origin == "adobe_builtin" else "В комплекте AE",)
        elif confidence == "probable":
            prefix = ("Вероятно в комплекте AE",)
    if row.kind == "cep":
        prefix += ("CEP-расширения",)
    elif row.kind == "ffx":
        prefix += ("Пресеты",)
    elif row.kind in {"jsx", "jsxbin", "js"}:
        prefix += ("Скрипты",)
    reserved = {"встроенное adobe", "в комплекте ae", "вероятно в комплекте ae",
                "cep-расширения", "пресеты", "скрипты"}
    return prefix + tuple("Семейство: " + name if name.casefold() in reserved else name
                          for name in row.group)


def _presentation_tree(entries):
    """Sort/group the view, without replacing an entry used by subject_id()."""
    def build(label, rows, depth):
        children, direct = defaultdict(list), []
        for row, path in rows:
            if len(path) <= depth:
                direct.append(row)
            else:
                children[path[depth]].append((row, path))
        return inventory.GroupNode(
            label,
            tuple(build(name, children[name], depth + 1)
                  for name in sorted(children, key=lambda x: (x.casefold(), x))),
            tuple(sorted(direct, key=lambda r: (str(r.location).casefold(), str(r.location),
                         str(r.root.path).casefold(), str(r.root.path), r.root.kind,
                         str(r.root.host or ""), r.root.sid or ""))))
    return build(None, [(row, _presentation_group(row)) for row in entries], 0)


def _number_key(text):
    # Avoid int() on arbitrary-length manifest or file-name digit runs.
    digits = text.lstrip("0") or "0"
    return len(digits), digits


def _natural(text):
    return tuple((0, *_number_key(piece)) if piece.isascii() and piece.isdigit()
                 else (1, piece.casefold()) for piece in re.findall(r"[0-9]+|[^0-9]+", text))


def _version_key(text):
    # Numeric components, e.g. 1.10 > 1.2, and release > its prerelease.
    # Do not infer a version from a binary or pathname when metadata is absent.
    if text.strip() in {"", "-", "—"}:
        return (2,)
    match = re.fullmatch(r"[vV]?([0-9]+(?:\.[0-9]+)*)(.*)", text.strip())
    if not match:
        return 1, _natural(text)
    components = [_number_key(x) for x in match.group(1).split(".")]
    while len(components) > 1 and components[-1] == (1, "0"):
        components.pop()
    suffix = match.group(2).strip()
    if not suffix or suffix.startswith("+"):
        release = (1,)
    else:
        release = (0, _natural(suffix.lstrip("-._ ")))
    return 0, tuple(components), release


def _state_key(text):
    if text == "Сохранено: выкл.":
        return 0,
    if text == "Сохранено: вкл.":
        return 1,
    if text.startswith("По эффектам"):
        return 2, _natural(text)
    if text == UNKNOWN:
        return 3,
    if text == "Недоступно":
        return 4,
    return 5, _natural(text)


class _InventoryItem(QTreeWidgetItem):
    """Qt's default lexical comparison makes 1.10 precede 1.2."""
    def _value(self, column):
        if column == 0:
            return self.checkState(0).value,
        if column == 2:
            return _state_key(self.text(column))
        if column == 4:
            return _version_key(self.text(column))
        return _natural(self.text(column))

    def __lt__(self, other):
        tree = self.treeWidget()
        if not isinstance(other, _InventoryItem) or tree is None or tree._sort_column is None:
            return super().__lt__(other)
        column, descending = tree._sort_column, tree._sort_order == Qt.SortOrder.DescendingOrder
        # A group is not an artifact with a representative version/source/etc.
        # Keep folders ahead of leaves in either direction, sort inside every
        # folder, and compare folder labels (or their check states) separately.
        a, b = bool(self.childCount()), bool(other.childCount())
        if a != b:
            return (a < b) if descending else (a > b)
        if a and column:
            column = 1
        if not a and column == 4:
            am, bm = self._value(column)[0] == 2, other._value(column)[0] == 2
            if am != bm:
                return am > bm if descending else am < bm
        def key(item):
            return item._value(column), _natural(item.text(1)), item.text(1), item._tie
        return key(self) < key(other)


def _scan_in_background(generation, provider, stop, results):
    # The worker owns no Qt objects. A QObject/QRunnable signal bridge can crash
    # PySide at interpreter teardown even after the queued finish slot was handled.
    try:
        value = provider(stop.is_set)
        if not isinstance(value, inventory.InventorySnapshot):
            raise ValueError("invalid provider result")
    except Exception as exc:
        results.put((generation, None, type(exc).__name__))
    else:
        results.put((generation, value, ""))


def _cancel_jobs(jobs):
    for stop, _thread in jobs.values():
        stop.set()


_SAVED_LIMIT = 20


def _saved_read(epoch, factory, snapshot, request, stop, results):
    """No Qt objects or Windows handles cross threads. Publish only terminal, current E2 rows."""
    rows = {}
    ok = False
    note = ""
    try:
        if not stop.is_set():
            with factory(snapshot, request) as source:
                # Translate only known, public reason codes. Never show provider diagnostics.
                if source.port is None:
                    note = {"unsupported_host_edition": "Поддерживается стандартная установка AE 2026.",
                            "unsupported_host_build": "Поддерживается AE 26.3.x.",
                            "unsupported_install_location": "Каталог установки AE не поддерживается.",
                            "unregistered_host": "Регистрация AE не найдена.",
                            "no_verified_candidates": "Не удалось связать выбранные файлы с этой версией AE."
                           }.get(getattr(source, "reason", ""), "")
                elif getattr(source, "prefs_status", None) == "prefs_unavailable":
                    note = "Файл настроек недоступен."
                elif getattr(source, "skipped", ()):
                    note = "Часть строк не удалось проверить."
                def collect(batch):
                    if (batch.epoch != epoch or batch.host_id != request.host_id
                            or batch.inventory_revision != request.inventory_revision
                            or batch.selection_revision != request.selection_revision):
                        raise ValueError("foreign observation")
                    for row in batch.rows:
                        if row.subject_id not in request.subject_ids:
                            raise ValueError("foreign row")
                        rows[row.subject_id] = row  # a late ambiguity can revise an earlier batch

                result = display.inspect_selected(request, source.port, emit=collect,
                                                  cancel=stop.is_set, epoch=epoch)
                ok = (result.status is display.RunStatus.COMPLETE and result.epoch == epoch
                      and set(rows) == set(request.subject_ids))
    except Exception:
        ok = False  # never render raw provider errors or partial rows
    results.put((epoch, rows if ok and not stop.is_set() else None, note))


def _flag(key):
    if key.association is not display.Association.CANDIDATE:
        return UNKNOWN
    return {display.SavedFlag.OFF: "Сохранено: выкл.", display.SavedFlag.ON: "Сохранено: вкл."}.get(
        key.saved_flag, UNKNOWN)


def _saved_text(row):
    if not row.keys:
        return UNKNOWN, "Не найдена однозначная запись эффекта в настройках."
    # A multi-effect AEX has no binary-wide switch.
    title = _flag(row.keys[0]) if len(row.keys) == 1 else f"По эффектам: {len(row.keys)}"
    details = []
    for key in row.keys:
        flag = _flag(key)
        if key.association is display.Association.AMBIGUOUS:
            flag += " (неоднозначное соответствие)"
        elif key.saved_flag is display.SavedFlag.ABSENT:
            flag += " (нет записи)"
        details.append(f"{key.match_name} · {key.effect_version}: {flag}")
    return title, "\n".join(details) + (
        "\n\nЭто сохранённые флаги настроек. Состояние запущенного AE не проверялось; "
        "изменения в менеджере эффектов вступают в силу после перезапуска.")


_IMPACT_LIMIT = 64
_IMPACT_ERROR = "Предпросмотр недоступен: не удалось проверить состав или актуальность данных."


def _native_preview_read(view, factory, snapshot, request, stop, results):
    """No Qt reference. Instantiate a new snapshot-bound reader only for an explicit action."""
    result = None
    try:
        if not stop.is_set():
            reader = factory(snapshot)
            context = reader.context
            if (not stop.is_set() and type(context) is ui_preview.Context
                    and context.snapshot == request.snapshot and context.revisions.inventory == request.revision):
                candidate = reader(request, cancelled=stop.is_set)
                if (not stop.is_set() and reader.context == context and type(candidate) is ui_preview.Report
                        and candidate.matches(request, context)):
                    result = candidate
    except Exception:
        pass  # do not leak exception messages or paths from providers
    results.put((view, request, result))


def _impact_text(report):
    heading = "Проверка выбранных файлов" if report.request.kind == "artifact" else "Проверка продукта"
    if report.blocker:
        body = report.blocker
    else:
        body = "\n\n".join(row.text if row.included else "Не подтверждено: " + row.text for row in report.items)
    return f"{heading}\nПроверка — файлы не изменены.\n\n{body}"


class _Tree(QTreeWidget):
    """One pointer action per row; decoration opens families; Space mirrors the checkbox."""
    activated_cell = Signal(object, int)
    bulk_structure_changed = Signal()

    def __init__(self):
        super().__init__()
        self._sort_column = None
        self._sort_order = Qt.SortOrder.AscendingOrder

    def choose_sort(self, column):
        if not 0 <= column < self.columnCount():
            return
        self._sort_order = (Qt.SortOrder.DescendingOrder
            if self._sort_column == column and self._sort_order == Qt.SortOrder.AscendingOrder
            else Qt.SortOrder.AscendingOrder)
        self._sort_column = column
        self.header().setSortIndicatorShown(True)
        self.resort()

    def resort(self):
        # Keep the original grouping order until an explicit header click.
        # Resort after a whole batch of changed check states/observations.
        if self._sort_column is not None:
            self.sortItems(self._sort_column, self._sort_order)

    def collapseAll(self):
        super().collapseAll()
        # Qt can suppress individual itemCollapsed notifications for collapseAll.
        self.bulk_structure_changed.emit()

    def expandAll(self):
        super().expandAll()
        self.bulk_structure_changed.emit()

    def mousePressEvent(self, event):
        pos = event.position().toPoint()
        row = self.itemAt(pos)
        if event.button() == Qt.MouseButton.LeftButton and row is not None:
            self.setFocus()
            col = self.columnAt(pos.x())
            self.setCurrentItem(row, max(col, 0))
            # Clicking the native branch indicator (left of the cell) expands the group.
            if row.childCount() and col == 0 and pos.x() < self.visualRect(self.indexFromItem(row, 0)).left():
                col = 1
            self.activated_cell.emit(row, col)
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton and self.itemAt(event.position().toPoint()):
            event.accept()
        else:
            super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            event.accept()
        else:
            super().mouseDoubleClickEvent(event)

    def keyPressEvent(self, event):
        row = self.currentItem()
        if row and event.key() in (Qt.Key.Key_Space, Qt.Key.Key_Return, Qt.Key.Key_Enter):
            if not event.isAutoRepeat():
                self.activated_cell.emit(row, 0 if event.key() == Qt.Key.Key_Space else 1)
            event.accept()
            return
        super().keyPressEvent(event)


class InventoryPane(QWidget):
    """provider(cancelled) returns an immutable snapshot. pi_owned is verified receipt evidence."""
    aexContextChanged = Signal()
    contextMenuRequested = Signal(object)  # global QPoint; exact target bound before emission
    def __init__(self, provider=None, *, pi_owned=None, preview_provider=None,
                 saved_display_provider=None, saved_host_id=None, native_preview_factory=None, parent=None):
        if preview_provider is not None and native_preview_factory is not None:
            raise ValueError("choose one preview provider")
        super().__init__(parent)
        self._cep_project = self._cep_open = self._cep_current = self._cep_menu_claim = None
        self._aex_prepare = self._aex_open = self._aex_actions = self._aex_review = None
        self._aex_claim = {}
        self._cep_tree_visible = False
        self._key_project = self._key_observed = None
        self._key_epoch = 0
        self._native_factory = native_preview_factory
        self._native_jobs = {}
        self._native_pending = None
        self._native_feedback = False
        self._removal_feedback = None  # status of the explicit read-only check, never deletion
        self._native_results = Queue(maxsize=1)
        self._native_poll = QTimer(self)
        self._native_poll.setInterval(30)
        self._native_poll.timeout.connect(self._collect_native)
        self.destroyed.connect(lambda _=None, jobs=self._native_jobs: _cancel_jobs(jobs))
        self._menu_cleanup = QTimer(self)
        self._menu_cleanup.setSingleShot(True)
        self._menu_cleanup.timeout.connect(self._drop_closed_menu)
        self._provider, self._pi_owned = provider, pi_owned or (lambda row: False)
        # Preview port reads only pre-collected facts. No native command/worker is injected here.
        self._preview_provider = preview_provider
        # factory(snapshot, DisplayRequest) -> context manager yielding a W0c result (.port).
        # Host ID comes from registered_host_id; a token alone never authorizes a file read.
        self._saved_factory, self._saved_host = saved_display_provider, saved_host_id
        self._saved_snapshot = None
        self._saved_serial = 0
        self._saved_pending = None
        self._refresh_view = None
        self._origin_panel = self._origin_host = self._origin_pending = None
        self._origin_handoff = None
        self._origin_reset = False
        self.origin_count = None
        self._saved_jobs = {}
        self._saved_results = Queue()
        self._saved_observed = {}
        self._saved_short = {}
        self._saved_poll = QTimer(self)
        self._saved_poll.setInterval(30)
        self._saved_poll.timeout.connect(self._collect_saved)
        self.destroyed.connect(lambda _=None, jobs=self._saved_jobs: _cancel_jobs(jobs))
        self._view_epoch = 0
        self._snapshot_revision = None
        self._snapshot_stamp = None
        self._snapshot_complete = False
        self._subjects = {}
        self._pending_menu = {}
        self.last_preview = None
        self._generation = 0
        self._jobs = {}
        self._results = Queue()
        self._poll = QTimer(self)
        self._poll.setInterval(30)
        self._poll.timeout.connect(self._collect)
        # Destruction can occur without a closeEvent (e.g. a parent disappears).
        # Capture only the plain job dictionary, never a QWidget.
        self.destroyed.connect(lambda _=None, jobs=self._jobs: _cancel_jobs(jobs))
        self._entries = ()
        self._selected = set()
        self._leaves, self._groups = {}, {}
        self._active = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        panes = QSplitter(Qt.Orientation.Horizontal)
        panes.setChildrenCollapsible(False)
        layout.addWidget(panes)
        cat, cb = _panel("Каталоги")
        self.catalog = QListWidget()
        self.catalog.setObjectName("InventoryCatalog")
        self.catalog.setAccessibleName("Источник плагинов")
        self.catalog.addItems(["Все плагины", "Из Pi", "Штатные пакеты", "Найдено на диске"])
        self.catalog.setCurrentRow(0)
        cb.addWidget(self.catalog, 1)
        self.registered_programs = QPushButton("Программы Windows…")
        self.registered_programs.setToolTip("Зарегистрированные программы. Выбор программы отдельно от выбора файла.")
        self.registered_programs.hide()
        cb.addWidget(self.registered_programs)
        cb.addWidget(_label("Общие плагины могут использоваться и другими приложениями Adobe."))
        cat.setMaximumWidth(210)
        self.catalog.setMinimumWidth(110)
        panes.addWidget(cat)

        body, box = _panel("Установленные плагины")
        line = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Поиск по названию или пути")
        self.search.setClearButtonEnabled(True)
        self.search.setAccessibleName("Поиск плагинов")
        self.only_pi = QCheckBox("Только из Pi")
        self.only_pi.setToolTip("Только установки с подтверждённой записью Pi")
        self.refresh_button = QPushButton("Обновить")
        self.refresh_button.setEnabled(provider is not None)
        self.refresh_button.setToolTip("Прочитать автоматически найденные каталоги. Выбор папки AE в панели установки не меняет область инвентаризации. Файлы не изменяются."
                                       if provider else "В этом режиме источник инвентаря не подключён.")
        line.addWidget(self.search, 1)
        line.addWidget(self.only_pi)
        for title, method in (("Развернуть", "expandAll"), ("Свернуть", "collapseAll")):
            button = QPushButton(title)
            line.addWidget(button)
            button.clicked.connect(lambda checked=False, name=method: getattr(self.tree, name)())
        line.addWidget(self.refresh_button)
        box.addLayout(line)
        self.tree = _Tree()
        self.tree.setAccessibleName("Плагины и семейства; пробел меняет выбор")
        self.tree.setHeaderLabels(["", "Название", "В AE", "Категория", "Версия", "Источник", "Где", "Путь"])
        self.tree.setIndentation(13)
        self.tree.setUniformRowHeights(True)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.tree.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        head = self.tree.header()
        head.setMinimumSectionSize(28)
        head.setSectionsClickable(True)
        head.setSortIndicatorShown(False)
        head.sectionClicked.connect(self.tree.choose_sort)
        head.setToolTip("Нажмите заголовок для сортировки; папки остаются папками.")
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._context_menu)
        self.tree.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        for column, width in enumerate((70, 167, 85, 79, 60, 118, 92, 134)):
            head.resizeSection(column, width)
        if self._saved_factory is not None:
            head.resizeSection(2, 142)
        head.setStretchLastSection(True)
        head.setSectionResizeMode(7, QHeaderView.ResizeMode.Interactive)
        box.addWidget(self.tree, 1)
        self.scan_status = _label("Нажмите «Обновить», чтобы прочитать каталоги." if provider
                                  else "Источник инвентаря в этом режиме не подключён.")
        box.addWidget(self.scan_status)
        self._origin_box = box
        self.saved_status = _label()
        self.saved_status.hide()
        if self._saved_factory is not None:
            policy = self.saved_status.sizePolicy()
            policy.setRetainSizeWhenHidden(True)
            self.saved_status.setSizePolicy(policy)
            self.saved_status.setMinimumHeight(self.saved_status.fontMetrics().height())
        box.addWidget(self.saved_status)
        # Keep the explanation before the horizontally scrollable action bar,
        # not in the sidebar or only in a hover tooltip.
        self.removal_status = _label()
        self.removal_status.setObjectName("InventoryRemovalStatus")
        self.removal_status.setAccessibleName("Состояние проверки удаления")
        self.removal_status.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.removal_status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.removal_status.hide()
        box.addWidget(self.removal_status)
        panes.addWidget(body)
        detail, db = _panel("Сведения")
        self.detail = _label("Выберите плагин в списке.")
        self.detail.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        detail.setMinimumWidth(155)
        self.detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        detail_scroll = QScrollArea()
        detail_scroll.setFrameShape(QFrame.Shape.NoFrame)
        detail_scroll.setWidgetResizable(True)
        detail_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.detail.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        detail_scroll.setWidget(self.detail)
        db.addWidget(detail_scroll, 1)
        self._detail_box, self._detail_scroll = db, detail_scroll
        self._detail_min_width = detail.minimumWidth()
        panes.addWidget(detail)
        panes.setSizes([170, 840, 260])
        panes.setStretchFactor(0, 0)
        panes.setStretchFactor(1, 1)
        panes.setStretchFactor(2, 0)

        # A single action strip, independent of sidebar width; scroll at exceptionally small widths.
        self.action_bar = QWidget()
        self.action_bar.setObjectName("InventoryActions")
        foot = QHBoxLayout(self.action_bar)
        foot.setContentsMargins(5, 1, 5, 1)
        foot.setSpacing(5)
        self.counter = _label("Не выбрано")
        self.counter.setWordWrap(False)
        foot.addWidget(self.counter)
        self.clear_button = QPushButton("Снять выбор")
        self.clear_button.setEnabled(False)
        foot.addStretch(1)
        self.mutation_buttons = []
        for title, why in (
            ("Включить в AE", "Изменение состояния AE не подключено."),
            ("Выключить в AE", "Изменение состояния AE не подключено."),
            ("Настройки эффекта…", "Подтверждённого адаптера настроек эффекта пока нет."),
            ("Проверить удаление", "План отдельного файла и план всего продукта требуют разных проверок."),
        ):
            b = QPushButton(title)
            b.setEnabled(False)
            b.setToolTip(why)
            b.setAccessibleDescription(why)
            if title == "Проверить удаление":
                # Two explicit units, never a file-level fallback to a product uninstall.
                menu = QMenu(b)
                for caption, reason in (
                    ("Удаление выбранных файлов…", "Нужны проверка точных файлов и план карантина."),
                    ("Удаление продукта целиком…", "Нужна подтверждённая привязка к штатному деинсталлятору."),
                ):
                    action = menu.addAction(caption)
                    action.setEnabled(False)
                    action.setToolTip(reason)
                b.setMenu(menu)
                foot.addSpacing(6)
                foot.addWidget(self.clear_button)
                self.preview_button = b
                b.setObjectName("InventoryPreviewButton")
                self.preview_actions = dict(zip(("artifact", "product"), menu.actions()))
                self.cep_quarantine = QAction("Карантин выбранной CEP-панели…", menu)
                self.cep_quarantine.setToolTip("Просмотреть состав всей личной папки CEP перед переносом.")
                self.cep_quarantine.setEnabled(False)
                self.cep_quarantine.setVisible(False)
                self.cep_quarantine.triggered.connect(self._request_cep)
                menu.aboutToShow.connect(self._capture_preview_menu)
                menu.aboutToHide.connect(self._close_preview_menu)
                for kind, action in self.preview_actions.items():
                    action.triggered.connect(lambda checked=False, k=kind: self._request_preview(k))
            foot.addWidget(b)
            self.mutation_buttons.append(b)
        tab_sequence = self.mutation_buttons[:3] + [self.clear_button, self.preview_button]
        for before, after in zip(tab_sequence, tab_sequence[1:]):
            QWidget.setTabOrder(before, after)
        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidgetResizable(True)
        scroll.setWidget(self.action_bar)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setFixedHeight(self.action_bar.sizeHint().height()+16)
        box.addWidget(scroll)

        self.catalog.currentRowChanged.connect(self._filter_changed)
        self.search.textChanged.connect(self._filter_changed)
        self.only_pi.toggled.connect(self._filter_changed)
        self.tree.activated_cell.connect(self._activate)
        self.tree.itemCollapsed.connect(self._cep_structure_changed)
        self.tree.itemExpanded.connect(self._cep_structure_changed)
        self.tree.bulk_structure_changed.connect(self._cep_structure_changed)
        self.tree.itemCollapsed.connect(self.expire_key_context)
        self.tree.itemExpanded.connect(self.expire_key_context)
        self.tree.bulk_structure_changed.connect(self.expire_key_context)
        self.clear_button.clicked.connect(self.clear_selection)
        self.refresh_button.clicked.connect(lambda: self._begin_refresh(explicit=True))

    @property
    def selected_count(self):
        return len(self._selected)

    @property
    def running(self):
        return bool(self._jobs)

    def invalidate(self):
        ticket, self._origin_handoff = self._origin_handoff, None
        self._origin_pending = None
        if self._origin_panel is not None and ticket is None:
            self._origin_reset = True
            try:
                self._origin_panel.invalidate("idle")
            finally:
                self._origin_reset = False
        self._cancel_saved()
        self._saved_snapshot = None
        self._refresh_view = None
        self._generation += 1
        self._snapshot_revision = None
        self._snapshot_stamp = None
        self._snapshot_complete = False
        self._subjects.clear()
        _cancel_jobs(self._jobs)
        self._entries = ()
        self.scan_status.setToolTip("")
        self._selected.clear()
        self._active = None
        self._render()
        self.scan_status.setText("Список не обновлён. Нажмите «Обновить»." if self._provider else "Источник не подключён.")
        self.refresh_button.setEnabled(self._provider is not None and not self.running)

    def refresh(self):
        self._begin_refresh(explicit=False)

    def _begin_refresh(self, *, explicit):
        if not self._provider or self.running:
            return
        expanded = tuple(path for path, (item, _) in self._groups.items() if item.isExpanded())
        # Preserve the viewing position, never a previous selection: Refresh can reread
        # another visible group after scrolling. Keys are presentation only.
        scroll = self.tree.verticalScrollBar().value()
        top = self.tree.itemAt(1,0)
        anchor = top.data(0, USER) if top is not None else None
        self.invalidate()
        self._refresh_view = (expanded, scroll, anchor)
        generation = self._generation
        if explicit and self._origin_panel is not None:
            ticket = self._origin_panel.arm_refresh(self._origin_host())
            if ticket is not None:
                self._origin_pending = generation, ticket
        stop = Event()
        thread = Thread(target=_scan_in_background,
                        args=(generation, self._provider, stop, self._results),
                        name="PiInventoryReadOnly")
        self._jobs[generation] = (stop, thread)
        self.refresh_button.setEnabled(False)
        self.scan_status.setText("Чтение каталогов…")
        thread.start()
        self._poll.start()

    def _collect(self):
        try:
            generation, snapshot, error = self._results.get_nowait()
        except Empty:
            return
        # The producer publishes only after all provider work. Join its return
        # before exposing the idle state (the UI never waits on filesystem I/O).
        _stop, thread = self._jobs.pop(generation)
        thread.join()
        if not self.running:
            self._poll.stop()
        if generation == self._generation:
            pending, self._origin_pending = self._origin_pending, None
            if (error or snapshot.cancelled) and self._origin_panel is not None:
                self._origin_panel.invalidate("cancelled")
            if error:
                self.scan_status.setText(f"Не удалось прочитать каталоги ({error}).")
            elif snapshot.cancelled:
                self.scan_status.setText("Чтение отменено. Обновите список.")
            else:
                position = self._refresh_view
                ticket = pending[1] if pending and pending[0] == generation else None
                self._origin_handoff = ticket
                try:
                    self.show_snapshot(snapshot)  # publishes the accepted host synchronously
                finally:
                    self._origin_handoff = None
                if (ticket is not None and self._generation == generation + 1
                        and self._saved_snapshot is snapshot):
                    self._origin_panel.accept_refresh(ticket, snapshot, self._saved_host)
                if position:
                    for path in position[0]:
                        if path in self._groups:
                            self._groups[path][0].setExpanded(True)
                    self.tree.doItemsLayout()
                    anchor = position[2]
                    bound = (self._groups if anchor and anchor[0] == "group" else self._leaves)
                    if anchor and anchor[1] in bound:
                        self.tree.scrollToItem(bound[anchor[1]][0], QAbstractItemView.ScrollHint.PositionAtTop)
                    else:
                        self.tree.verticalScrollBar().setValue(position[1])
                self.request_visible_saved()
        self.refresh_button.setEnabled(self._provider is not None and not self.running)

    def closeEvent(self, event):
        self.invalidate()
        super().closeEvent(event)

    def show_snapshot(self, snap):
        self.invalidate()
        if snap.cancelled:
            self.scan_status.setText("Чтение отменено.")
            return
        self._saved_snapshot = snap
        self._entries = snap.entries
        self._snapshot_revision = snap.revision
        self._snapshot_complete = snap.complete
        self._subjects = {_key(row): ui_preview.subject_id(row) for row in snap.entries}
        self._snapshot_stamp = ui_preview.snapshot_key(snap, self._subjects.values())
        if len(self._subjects) != len(snap.entries):
            self._snapshot_complete = False  # indistinguishable display identities
            self._snapshot_stamp = None  # partial scope differs from ambiguous UI keys
        self._render()
        total = len(snap.entries)
        self.scan_status.setText(f"Найдено: {total}." if snap.complete else
                                 f"Неполный список. Найдено: {total}. Проверьте доступность каталогов.")
        self.scan_status.setToolTip("\n".join([f"{r.root.path}: {r.status}" for r in snap.root_reports]
                                             + [f"{i.path}: {i.code}" for i in snap.issues]))

    def _visible_rows(self):
        q = self.search.text().strip().casefold()
        scope = self.catalog.currentRow()
        for row in self._entries:
            if self.only_pi.isChecked() or scope == 1:
                if self._origin_panel is not None:
                    if not self._origin_panel.include(self._subjects.get(_key(row)), only_pi=True):
                        continue
                elif not self._pi_owned(row):
                    continue
            if scope == 2 and not row.product_id:
                continue
            if scope == 3 and row.source != "filesystem":
                continue
            if q and q not in (" ".join(_presentation_group(row)) + " " + str(row.location)).casefold():
                continue
            yield row

    def _render(self, *_, preserve_active=False):
        self._cancel_saved()
        if not preserve_active:
            self._active = None  # an actual filter/scope change retires contextual actions
        expanded = {k for k, (item, _) in self._groups.items() if item.isExpanded()}
        visible = tuple(self._visible_rows())
        allowed = {_key(r) for r in visible}
        self._selected.intersection_update(allowed)
        if self._active not in allowed:
            self._active = None
        self.tree.setUpdatesEnabled(False)
        try:
            self._leaves.clear()
            self._groups.clear()
            self.tree.clear()
            def add(parent, node, path):
                keys = set()
                for child in node.children:
                    gp = path + (child.label,)
                    it = _InventoryItem(parent, ["", child.label])
                    it._tie = gp
                    it.setData(0, USER, ("group", gp))
                    descendants = add(it, child, gp)
                    it.setExpanded(gp in expanded or bool(self.search.text().strip()))
                    self._groups[gp] = (it, descendants)
                    keys.update(descendants)
                for row in node.entries:
                    key = _key(row)
                    source, source_tip = self._origin_cell(key, row)
                    state = ("По эффектам" if row.native_status == "per_effect" else
                             "Недоступно" if row.native_status == "unavailable" else UNKNOWN)
                    it = _InventoryItem(parent, ["", row.relative.name, state, row.kind.upper(),
                              row.manifest.version if row.manifest else "—", source,
                              row.root.kind, str(row.location)])
                    it._tie = (str(row.location), row.root.kind, str(row.root.host or ""),
                               row.root.sid or "", row.physical_id)
                    it.setToolTip(1, str(row.location))
                    it.setToolTip(5, source_tip)
                    it.setToolTip(7, str(row.location))
                    it.setData(0, USER, ("row", key))
                    self._leaves[key] = (it, row)
                    keys.add(key)
                return keys
            add(self.tree.invisibleRootItem(), _presentation_tree(visible), ())
            if self._active is not None:
                self.tree.setCurrentItem(self._leaves[self._active][0])
            self._sync()
            if self._saved_factory is not None and self._saved_host and self._leaves:
                self.saved_status.setText("Выберите AEX или нажмите «Обновить», чтобы прочитать флаги видимых строк.")
                self.saved_status.show()
        finally:
            self.tree.setUpdatesEnabled(True)
        self._origin_counts()

    def _activate(self, item, column):
        kind, value = item.data(0, USER)
        if kind == "group":
            if column != 0:
                item.setExpanded(not item.isExpanded())
                return
            keys = self._groups[value][1]
            self._active = None
        else:
            keys = {value}
            self._active = value
        if keys <= self._selected:
            self._selected.difference_update(keys)
        else:
            self._selected.update(keys)
        self._cancel_saved()
        self._sync()
        if self._selected:
            self._saved_request(selection=True)

    def _context_menu(self, pos):
        # CustomContextMenu for QAbstractScrollArea supplies viewport coords.
        # Preserve a checked multi-selection when clicking one of its members.
        # A group is only a displayed set of leaves, never a product identifier.
        item = self.tree.itemAt(pos)
        if item is None:
            return
        kind, value = item.data(0, USER)
        if kind == "row":
            if value not in self._leaves:
                return
            selected = set(self._selected) if value in self._selected else {value}
            active = value
        elif kind == "group":
            if value not in self._groups:
                return
            keys = self._groups[value][1]
            selected = set(self._selected) if keys <= self._selected else set(keys)
            active = None
        else:
            return
        self.tree.setCurrentItem(item, max(0, self.tree.columnAt(pos.x())))
        if selected != self._selected or active != self._active:
            self._selected = selected
            self._active = active
            self._cancel_saved()
            self._sync()
            if self._selected:
                self._saved_request(selection=True)
        self.contextMenuRequested.emit(self.tree.viewport().mapToGlobal(pos))

    def clear_selection(self):
        self._cancel_saved()
        self._selected.clear()
        self._active = None
        self.tree.clearSelection()
        self._sync()

    def _sync(self):
        self._cancel_native()
        self._view_epoch += 1
        self._pending_menu.clear()
        self._aex_claim.clear()
        self.last_preview = None
        for key, (item, _row) in self._leaves.items():
            item.setCheckState(0, CHECK.Checked if key in self._selected else CHECK.Unchecked)
        for item, keys in self._groups.values():
            n = len(keys & self._selected)
            item.setCheckState(0, CHECK.Unchecked if not n else CHECK.Checked if n == len(keys) else CHECK.PartiallyChecked)
        self.tree.resort()
        n = self.selected_count
        self.counter.setText(f"Выбрано: {n}" if n else "Не выбрано")
        self.clear_button.setEnabled(bool(n))
        self._update_preview_actions()
        self._update_saved_actions()
        self._update_detail()
        self.aexContextChanged.emit()

    def _update_detail(self):
        n = self.selected_count
        if self._active is None:
            self.detail.setText("Выберите плагин в списке." if not n else f"Выбрано объектов: {n}")
        else:
            item, row = self._leaves[self._active]
            lines = [row.relative.name, str(row.location), f"В AE: {item.text(2)}",
                     f"Источник: {item.text(5)}"]
            observed = self._saved_observed.get(self._active)
            if observed is not None:
                lines.append(_saved_text(observed)[1])
            if row.effects:
                lines += [f"{e.match_name} · {e.host_build} / {e.profile}: {e.state}" for e in row.effects]
            if row.root.shared:
                lines.append("Общий каталог: файл могут использовать другие приложения.")
            product = ("Подтверждена связь с отдельным продуктом." if row.product_id else
                       "Связь с зарегистрированным продуктом не подтверждена.")
            lines.append(product + " Выбор файла не выбирает весь продукт.")
            if self._preview_provider is None and self._native_factory is None:
                lines.append("Для предпросмотра нужны проверенные данные о файлах и продукте.")
            if (self._aex_actions is not None and self._aex_prepare is None
                    and row.kind == "aex" and row.root.kind == "mediacore"):
                lines.append("Карантин AEX недоступен: нет проверенного защищённого каталога.")
            self.detail.setText("\n\n".join(lines))


    def set_saved_host(self, host_id):
        """Switch the selected registered host; do not read a profile just by switching."""
        if host_id != self._saved_host:
            if (self._origin_panel is not None
                    and self._origin_panel.state.phase in {"history","files","done","budget","resuming"}):
                self._origin_panel.invalidate()
            self._cancel_saved()
            self._saved_host = host_id
            self._sync()  # a menu/result for the previous host is no longer current

    def _cancel_saved(self):
        self._saved_serial += 1
        self._saved_pending = None
        _cancel_jobs(self._saved_jobs)
        for key, text in self._saved_short.items():
            if key in self._leaves:
                cell = self._leaves[key][0]
                cell.setText(2, text)
                cell.setToolTip(2, "")
        self._saved_short.clear()
        self._saved_observed.clear()
        self.tree.resort()
        self.saved_status.clear()
        self.saved_status.hide()

    def request_visible_saved(self):
        """An explicit read of viewport AEX rows, never one job per scroll/keystroke."""
        self._cancel_saved()
        self._update_detail()
        self._saved_request(selection=False)

    def _saved_request(self, *, selection):
        snap = self._saved_snapshot
        if snap is None or self._saved_factory is None or not self._saved_host:
            return
        if selection:
            ordered = ([self._active] if self._active in self._selected else [])
            for k, (_it, row) in self._leaves.items():
                if k in self._selected and k != self._active and row.kind == "aex":
                    ordered.append(k)
                    if len(ordered) >= _SAVED_LIMIT + 1:
                        break
            keys = [k for k in ordered if self._leaves[k][1].kind == "aex"]
        else:
            if not self.isVisible():
                return
            keys = []
            rect = self.tree.viewport().rect()
            # Walk on-screen rows only; do not inspect every item in a large catalog.
            item = self.tree.itemAt(1, 0)
            if item is None:
                return
            while item is not None and len(keys) < _SAVED_LIMIT + 1:
                if not rect.intersects(self.tree.visualItemRect(item)):
                    break
                kind, key = item.data(0, USER)
                if kind == "row" and self._leaves[key][1].kind == "aex":
                    keys.append(key)
                item = self.tree.itemBelow(item)
        if not keys:
            return
        keys = keys[:_SAVED_LIMIT]
        tokens = tuple(self._subjects[k] for k in keys)
        serial = f"saved-{self._saved_serial}"
        request = display.DisplayRequest(self._saved_host, snap.revision, serial, tokens, tokens)
        self._saved_pending = (serial, snap, request, dict(zip(tokens, keys)))
        self.saved_status.setText(f"Чтение сохранённых флагов: {len(keys)}…")
        self.saved_status.show()
        self._start_saved()

    def _start_saved(self):
        if self._saved_jobs or self._saved_pending is None:
            return
        epoch, snap, request, mapping = self._saved_pending
        self._saved_pending = None
        self._saved_mapping = mapping
        stop = Event()
        worker = Thread(target=_saved_read,
                        args=(epoch, self._saved_factory, snap, request, stop, self._saved_results),
                        name="PiSavedFlagsReadOnly")
        self._saved_jobs[epoch] = (stop, worker)
        worker.start()
        self._saved_poll.start()

    def _collect_saved(self):
        try:
            epoch, rows, note = self._saved_results.get_nowait()
        except Empty:
            return
        stop, thread = self._saved_jobs.pop(epoch)
        thread.join()  # worker has already closed the port and published the final result
        self._saved_poll.stop()
        if epoch == f"saved-{self._saved_serial}" and not stop.is_set():
            if rows is None:
                self.saved_status.setText(("Не удалось прочитать флаги AE. " + note
                                          + " Список плагинов доступен.").replace("  ", " "))
            else:
                for token, observation in rows.items():
                    key = self._saved_mapping[token]
                    item = self._leaves[key][0]
                    self._saved_short[key] = item.text(2)
                    self._saved_observed[key] = observation
                    title, hint = _saved_text(observation)
                    item.setText(2, title)
                    item.setToolTip(2, hint)
                self.tree.resort()
                self.saved_status.setText(f"Проверено строк: {len(rows)} (до {_SAVED_LIMIT} за запрос). {note}".rstrip())
                # Do not dismiss a removal preview opened while this background
                # observation was pending.
                if self.last_preview is None and not self._native_feedback:
                    self._update_detail()
        self._update_saved_actions()
        self._start_saved()

    def _preview_request(self, kind):
        if (not self._snapshot_stamp or
                (self._native_factory is None and (self._preview_provider is None or not self._snapshot_complete))
                or (self._native_factory is not None and len(self._selected) > _IMPACT_LIMIT)
                or not self._selected or not self._selected <= self._leaves.keys()):
            return None
        if kind == "product":
            # Never reinterpret a family check (even one filtered leaf) as the product.
            if self._active is None or self._selected != {self._active}:
                return None
            if not self._leaves[self._active][1].product_id:
                return None
        tokens = tuple(token for key, token in self._subjects.items() if key in self._selected)
        return ui_preview.Request(self._snapshot_revision, self._snapshot_stamp, self._view_epoch, kind, tokens)

    def bind_saved_actions(self, project, observed, open_action):
        self._key_project, self._key_observed = project, observed
        self.mutation_buttons[2].setText("Показать настройки эффекта…")
        for button, mode in zip(self.mutation_buttons[:3], (True, False, "info")):
            button.clicked.connect(lambda checked=False, value=mode: open_action(value))
        self._update_saved_actions()

    def expire_key_context(self, *_):
        # Keep transitions in the token even if the same row is immediately
        # selected, re-expanded or revisited. Scrolling alone is not a new selection.
        self._key_epoch += 1
        self._update_saved_actions()

    def current_saved_key(self):
        if (self._key_project is None or not self._saved_host or not self._snapshot_stamp
                or not self._single_leaf_visible() or self._leaves[self._active][1].kind != "aex"):
            return None
        subject = self._subjects.get(self._active)
        return self._key_project(self._saved_snapshot, self._saved_host,
                                 f"key-{self._view_epoch}-{self._key_epoch}", (subject,), {subject})

    def can_offer_key_change(self, key):
        current = self._saved_observed.get(self._active)
        if key is None or current is None or len(current.keys) != 1:
            return False
        case = self._key_observed(key.snapshot, key.request, True)
        seen = current.keys[0]
        return (case is not None and current.subject_id == self._subjects.get(self._active)
                and seen.association is display.Association.CANDIDATE
                and seen.saved_flag in (display.SavedFlag.OFF, display.SavedFlag.ON)
                and (seen.match_name, seen.effect_version, seen.resource_id, seen.language) ==
                    (case.match_name, case.effect_version, case.resource, case.language))

    def _update_saved_actions(self):
        if self._key_project is None:
            return
        key = self.current_saved_key()
        # This is only the cheap, no-I/O recognition of the supported cohort.
        # The worker must still revalidate registration, binary, scope and prefs.
        # A match by path alone is insufficient: Beta/2025 can share MediaCore.
        # Only the native, same-host reader may report the key from current-SID
        # exact standard 26.3.x prefs. Never offer a toggle while that read is pending.
        known = self.can_offer_key_change(key)
        reasons = (
            "Предпросмотр включения сохранённого ключа; без подтверждения файл не меняется.",
            "Предпросмотр выключения сохранённого ключа; без подтверждения файл не меняется.",
            "Прочитать сохранённый ключ и показать, где открыть Effect → Manage Effects в AE.",
        )
        for i, button in enumerate(self.mutation_buttons[:3]):
            ready = known if i < 2 else key is not None
            reason = reasons[i] if ready else (
                "Для изменения нужна подтверждённая настройка Borders, Blur Dissolve или Camera Shake в стандартной AE 26.3.x."
                if key is not None else "Выберите и отметьте одну видимую строку AEX в зарегистрированной версии AE.")
            button.setEnabled(ready)
            button.setToolTip(reason)
            button.setAccessibleDescription(reason)

    def hideEvent(self, event):
        if self._key_project is not None:
            self.expire_key_context()
        super().hideEvent(event)

    def bind_aex_catalog(self, prepare=None, open_action=None, panel=None, *, private=False, panel_profile=False,
                         machine=False):
        """Bind either an inline fixture panel or the separate native dialog."""
        if (self._aex_actions is not None or (prepare is None) != (open_action is None)
                or (private and (prepare is None or panel is not None))
                or (not private and (prepare is None) != (panel is None))):
            raise ValueError("invalid catalog binding")
        self._private_aex = private
        self._panel_profile = panel_profile
        self._machine = machine
        self._aex_prepare, self._aex_open = prepare, open_action
        menu = self.preview_button.menu()
        file_action = menu.addAction("Карантин файла AEX..." if prepare else "Карантин AEX недоступен")
        receipts = menu.addAction("Квитанции AEX...")
        if machine:
            file_action.setText("Проверить и переместить в карантин…")
            receipts.setText("Системный карантин…")
        if panel_profile:
            file_action.setText("Карантин системной папки CEP…")
            receipts.setText("Квитанции CEP…")
        self._aex_actions = {"put": file_action, "receipts": receipts}
        for mode, action in self._aex_actions.items():
            action.setEnabled(False)
            action.setToolTip("Выбрать точный файл и проверить все эффекты." if prepare else
                              "Нет проверенного поставщика защищённого каталога AEX.")
            action.triggered.connect(lambda checked=False, k=mode: self._request_aex(k))
            if panel_profile:
                action.setToolTip("Проверить папку системной панели для всех пользователей.")
            if machine:
                action.setToolTip("Один файл AEX или вся системная папка CEP. Возврат без перезаписи.")
        if panel is not None:
            scroll = QScrollArea()
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setWidgetResizable(True)
            scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            scroll.setWidget(panel)
            self._detail_box.addWidget(scroll, 1)
            self._aex_review = scroll
            scroll.hide()
        self._update_preview_actions()

    def show_aex_review(self, visible):
        if self._aex_review is not None:
            self._detail_scroll.setVisible(not visible)
            self._aex_review.setVisible(visible)
            if visible:
                self.fit_aex_review_width()
            else:
                self._detail_box.parentWidget().setMinimumWidth(self._detail_min_width)

    def fit_aex_review_width(self):
        scroll = self._aex_review
        if scroll is None or scroll.isHidden():
            return
        panel = scroll.widget()
        layout = panel.layout()
        layout.activate()
        inner = layout.contentsMargins()
        # The two bottom actions and complete consent caption are the width
        # floor for this view. Labels are still pixel-wrapped at the viewport
        # width; a hidden horizontal scroll bar must never crop their right side.
        controls = max(panel.check.minimumSizeHint().width(),
                       panel.inspect.minimumSizeHint().width()+panel.execute.minimumSizeHint().width()+6)
        content = max(panel.minimumSizeHint().width(), layout.minimumSize().width(),
                      controls+inner.left()+inner.right(), panel.minimumWidth())
        outer = self._detail_box.contentsMargins()
        sidebar = self._detail_box.parentWidget()
        # Reserve the vertical scrollbar even before it appears. The splitter
        # then cannot force the content widget wider than its viewport.
        needed = (content + outer.left()+outer.right() + 2*sidebar.frameWidth()
                  + 2*scroll.frameWidth() + scroll.verticalScrollBar().sizeHint().width()+4)
        width = max(self._detail_min_width, needed)
        if sidebar.minimumWidth() != width:
            sidebar.setMinimumWidth(width)

    def expire_aex_menu(self):
        self._aex_claim.clear()

    def _aex_candidate(self):
        if getattr(self, "_machine", False) and self._single_leaf_visible():
            row = self._leaves[self._active][1]
            return row.kind == "aex" or row.root.kind in ("cep_x86", "cep_x64")
        if getattr(self, "_panel_profile", False):
            return (self._single_leaf_visible() and self._leaves[self._active][1].kind == "cep"
                    and self._leaves[self._active][1].root.kind in ("cep_x86", "cep_x64"))
        return (self._single_leaf_visible() and self._leaves[self._active][1].kind == "aex"
                and (getattr(self, "_private_aex", False)
                     or self._leaves[self._active][1].root.kind == "mediacore"))

    def _request_aex(self, mode):
        claim = self._aex_claim.get(mode)
        self._aex_claim.clear()
        if (claim is not None and self._aex_prepare is not None
                and claim == self._aex_prepare(mode)):
            self._aex_open(mode, claim)

    def bind_native_entries(self, project, open_selected, open_programs):
        self._cep_project, self._cep_open = project, open_selected
        self.preview_button.menu().addAction(self.cep_quarantine)
        self.cep_quarantine.setVisible(True)
        self.registered_programs.clicked.connect(open_programs)
        self.registered_programs.show()
        self._update_preview_actions()

    def bind_origin(self, panel, selected_host, filter_tip):
        self._origin_panel, self._origin_host = panel, selected_host
        ix = self._origin_box.indexOf(self.scan_status) + 1
        self._origin_box.insertWidget(ix, panel)
        self.origin_count = _label()
        self._origin_box.insertWidget(ix+1, self.origin_count)
        self.only_pi.setToolTip(filter_tip)
        self.catalog.item(1).setToolTip(filter_tip)
        panel.rowsChanged.connect(self._origin_rows_changed)
        panel.stateChanged.connect(self._origin_counts)
        self._origin_counts()

    def _origin_filtered(self):
        return self.only_pi.isChecked() or self.catalog.currentRow() == 1

    def _filter_changed(self, *_):
        if self._origin_panel is not None:
            self._origin_reset = True
            try:
                self._origin_panel.filter_changed(self._origin_filtered())
            finally:
                self._origin_reset = False
        self._render()

    def _origin_counts(self):
        if self.origin_count is None:
            return
        active = self._origin_filtered()
        self.origin_count.setVisible(active)
        self.origin_count.setText(f"Показано строк: {len(self._leaves)}" if active else "")
        view = self._origin_panel.state
        if active and view.phase == "done" and view.total:
            # Search and scope may narrow the visible list further than provenance.
            self._origin_panel.status.setText(f"Из Pi по журналу: {len(view.subjects)} · "
                f"проверено AEX: {view.checked} из {view.total} · без подтверждения: {view.unknown}.")

    def _origin_cell(self, key, row):
        fallback = "Из Pi" if self._pi_owned(row) else "Найдено на диске"
        if self._origin_panel is None:
            return fallback, ""
        return self._origin_panel.cell(self._subjects.get(key), fallback)

    def _origin_rows_changed(self):
        if self._origin_reset:
            return
        if self._origin_filtered():
            self._render(preserve_active=True)
        else:
            for key, (item, row) in self._leaves.items():
                text, tip = self._origin_cell(key, row)
                item.setText(5, text)
                item.setToolTip(5, tip)
            self.tree.resort()
            if self.last_preview is None and not self._native_feedback:
                self._update_detail()

    def mark_origin_unavailable(self):
        why = "Источник ещё не проверен: для фильтра нужна сверка файлов с историей Pi."
        self.only_pi.setEnabled(False)
        self.only_pi.setToolTip(why)
        item = self.catalog.item(1)
        item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
        item.setToolTip(why)

    def _cep_leaf_visible(self):
        return self._cep_project is not None and self._single_leaf_visible()

    def _single_leaf_visible(self):
        if (self._active is None or self._active not in self._leaves
                or self._selected != {self._active}):
            return False
        leaf = self._leaves[self._active][0]
        if leaf.treeWidget() is not self.tree or leaf.isHidden():
            return False
        ancestor = leaf.parent()
        while ancestor is not None:
            if ancestor.isHidden() or not ancestor.isExpanded():
                return False
            ancestor = ancestor.parent()
        # Scrolling a selected row outside the viewport is not a new intention.
        return True

    def _cep_structure_changed(self, *_):
        # Keep the transition, not just the present visual identity. A collapsed
        # row that is immediately expanded again still needs a fresh preview.
        if self._cep_leaf_visible() != self._cep_tree_visible:
            self._view_epoch += 1
            self._cep_menu_claim = None
            self._update_preview_actions()

    def current_cep_selection(self):
        # Consent may be submitted before another timer tick. Recheck ancestry
        # here as well; do not authorize a hidden row using the cached claim.
        self._cep_structure_changed()
        return self._cep_current

    def expire_cep_context(self, *_):
        # Leaving the tab and coming back must not revive an old confirmation.
        if self._cep_current is not None or self._cep_menu_claim is not None:
            self._view_epoch += 1
            self._cep_menu_claim = None
            self._project_current_cep()

    def _project_current_cep(self):
        # An independently checked user-CEP leaf, never an implied one-member
        # family. Filtering, scans, host switches and selection all change epoch.
        self._cep_current = None
        self._cep_tree_visible = self._cep_leaf_visible()
        if not self._snapshot_stamp or not self._cep_tree_visible:
            return
        subject = self._subjects.get(self._active)
        if subject is not None:
            self._cep_current = self._cep_project(self._saved_snapshot, (subject,), {subject}, epoch=self._view_epoch)

    def _request_cep(self):
        claim, self._cep_menu_claim = self._cep_menu_claim, None
        if claim is not None and claim == self.current_cep_selection() and self._cep_open is not None:
            self._cep_open(claim)

    def _update_preview_actions(self):
        available = False
        for kind, action in self.preview_actions.items():
            ready = self._preview_request(kind) is not None
            action.setEnabled(ready)
            available |= ready
        self._project_current_cep()
        self.cep_quarantine.setEnabled(self._cep_current is not None)
        if self._aex_actions is not None:
            candidate = self._aex_candidate()
            for mode, action in self._aex_actions.items():
                action.setVisible(candidate if mode == "put" else self._aex_prepare is not None)
                ready = (action.isVisible() and self._aex_prepare is not None
                         and self._aex_prepare(mode) is not None)
                action.setEnabled(ready)
                available |= ready
        self.preview_button.setEnabled(available or self._cep_current is not None)
        if self._native_factory is not None and len(self._selected) > _IMPACT_LIMIT:
            why = "Выберите до 64 файлов за одну проверку."
        elif self._snapshot_revision is not None and not self._snapshot_stamp:
            why = "Строки списка неоднозначны. Обновите список."
        elif self._preview_provider is None and self._native_factory is None:
            why = "Нужны проверенные данные о файлах и продукте."
        elif self._native_factory is None and self._snapshot_revision is not None and not self._snapshot_complete:
            why = "Нужен полный, однозначный список. Обновите инвентаризацию."
        elif not self._selected:
            why = "Отметьте файлы в текущем списке."
        else:
            why = "Выберите отдельную проверку файлов или всего зарегистрированного продукта."
        self.preview_button.setToolTip(why)
        self.preview_button.setAccessibleDescription(why)
        self._update_removal_status()

    def _update_removal_status(self):
        # Presentation only. Do not fetch a plan, ask a provider or derive
        # product/ownership/permission from group titles or a checked state.
        if not self._selected:
            self.removal_status.clear()
            self.removal_status.hide()
            return
        rows = [self._leaves[key][1] for key in self._selected if key in self._leaves]
        n = len(self._selected)
        group = None
        current = self.tree.currentItem()
        if self._active is None and current is not None:
            marker = current.data(0, USER)
            if marker and marker[0] == "group":
                value = self._groups.get(marker[1])
                if value is not None and value[1] == self._selected:
                    group = marker[1]
        if group is not None:
            scope = f"Группа «{' / '.join(group)}»: {n} поз. Это выбор строк, не всего продукта."
        elif n > 1:
            scope = f"Отмечено {'позиций' if any(r.kind == 'cep' for r in rows) else 'файлов'}: {n}. Это не выбор всего продукта."
        elif self._active is not None and self._selected == {self._active}:
            scope = "Выбрана 1 позиция." if any(r.kind == "cep" for r in rows) else "Выбран 1 файл."
        else:
            scope = "Отмечена 1 позиция. Для отдельного действия выберите её строку."
        notes = [scope]
        if self._removal_feedback == "checking":
            notes.append("Проверка… файлы не изменяются.")
        elif self._removal_feedback == "checked":
            notes.append("Проверка — файлы не изменены.")
        elif self._removal_feedback == "blocked":
            # A typed refusal is a valid report, not a successful check.
            blocker = self.last_preview.blocker if self.last_preview is not None else ""
            reason = " ".join(blocker.split()) if isinstance(blocker, str) else ""
            reason = reason or "Состав не подтверждён."
            if len(reason) > 180:
                reason = reason[:180].rstrip() + "… (полная причина в сведениях)"
            notes.append("Проверка — файлы не изменены. Проверка остановлена: " + reason)
        elif self._removal_feedback == "failed":
            notes.append("Проверка недоступна — файлы не изменены.")
        if any(row.kind == "aex" for row in rows):
            if self._aex_prepare is None or self._panel_profile:
                notes.append("Удаление отдельных AEX-файлов недоступно: проверенный защищённый исполнитель не подключён.")
            elif not self._aex_candidate():
                notes.append("Для карантина AEX нужна одна явно выбранная строка файла."
                             if self._private_aex else "Для карантина AEX нужна одна явно выбранная строка файла MediaCore.")
            elif not self._aex_actions["put"].isEnabled():
                notes.append("Карантин AEX сейчас недоступен: не удалось подтвердить выбранный файл.")
        if not self._removal_feedback:
            if self.preview_actions["artifact"].isEnabled():
                notes.append("Проверка состава только для чтения; файлы не изменяются.")
            else:
                notes.append("Проверка состава недоступна. " + self.preview_button.toolTip())
        self.removal_status.setText(" ".join(notes))
        self.removal_status.show()

    def _set_removal_feedback(self, phase):
        self._removal_feedback = phase
        self._update_removal_status()

    def _cancel_native(self):
        self._native_pending = None
        self._native_feedback = False
        self._removal_feedback = None
        _cancel_jobs(self._native_jobs)

    def _close_preview_menu(self):
        # Qt can emit aboutToHide just BEFORE the selected QAction's triggered
        # signal. Expire an abandoned menu on the next event-loop turn instead.
        if self._native_factory is not None or self._aex_prepare is not None:
            self._menu_cleanup.start(0)

    def _drop_closed_menu(self):
        self._cep_menu_claim = None
        self._aex_claim.clear()
        self._pending_menu.clear()

    def _capture_preview_menu(self):
        if self._aex_prepare is not None:
            self._menu_cleanup.stop()
            self.aexContextChanged.emit()
        if self._native_factory is not None:
            self._menu_cleanup.stop()
            self._cancel_native()
            self._view_epoch += 1
            self.last_preview = None
            self._update_detail()
            self._update_removal_status()
            context = self._native_factory
        else:
            context = getattr(self._preview_provider, "context", None)
        self._project_current_cep()
        self._cep_menu_claim = self._cep_current
        self._pending_menu = {k: (self._preview_request(k), context) for k in self.preview_actions}
        self._aex_claim = ({mode: self._aex_prepare(mode) for mode in self._aex_actions}
                           if self._aex_prepare is not None else {})

    def _request_preview(self, kind):
        # Pin the exact view that opened the menu. A filter may change before QAction fires.
        request, expected = self._pending_menu.get(kind, (None, None))
        if request is None or request != self._preview_request(kind):
            return
        if self._native_factory is not None:
            if expected is not self._native_factory or self._saved_snapshot is None:
                return
            self._pending_menu.clear()
            self._native_pending = (self._saved_snapshot, request, self._native_factory)
            self._native_feedback = True
            self.last_preview = None
            self.detail.setText("Проверяю выбранные файлы… Файлы не изменяются.")
            self._set_removal_feedback("checking")
            self._start_native()
            return
        if expected != getattr(self._preview_provider, "context", None):
            return
        self._pending_menu.clear()
        self.last_preview = None
        try:
            result = self._preview_provider(request)
            valid = type(result) is ui_preview.Report and result.matches(request, expected)
            text = result.format_text() if valid else ""
        except Exception:
            valid, text = False, ""  # provider diagnostics may contain private paths
        if request != self._preview_request(kind):  # re-entrant filter/refresh/install invalidation
            return
        if expected != getattr(self._preview_provider, "context", None):
            valid = False
        if valid:
            self.last_preview = result
            self.detail.setText("Проверка — файлы не изменены.\n\n" + text)
            self._set_removal_feedback("blocked" if result.blocker else "checked")
        else:
            self.detail.setText("Предпросмотр недоступен: не удалось проверить состав или актуальность данных.")
            self._set_removal_feedback("failed")


    def _start_native(self):
        if self._native_jobs or self._native_pending is None:
            return
        snapshot, request, factory = self._native_pending
        self._native_pending = None
        if (request != self._preview_request(request.kind) or snapshot is not self._saved_snapshot
                or factory is not self._native_factory):
            return
        stop = Event()
        worker = Thread(target=_native_preview_read, args=(request.view, factory, snapshot, request,
                        stop, self._native_results), name="PiRemovalImpactReadOnly")
        self._native_jobs[request.view] = (stop, worker)
        self._native_poll.start()
        try:
            worker.start()
        except RuntimeError:
            self._native_poll.stop()
            self._native_jobs.clear()
            self.detail.setText(_IMPACT_ERROR)
            self._set_removal_feedback("failed")

    def _collect_native(self):
        # Only one worker at a time; don't join (even a cancelled native query)
        # on the Qt thread. Drop all but the last still-current explicit request.
        if not self._native_jobs or next(iter(self._native_jobs.values()))[1].is_alive():
            return
        try:
            view, request, result = self._native_results.get_nowait()
        except Empty:
            self._native_poll.stop()
            self._native_jobs.clear()
            if self._native_feedback:
                self.detail.setText(_IMPACT_ERROR)
                self._set_removal_feedback("failed")
        else:
            stop, _ = self._native_jobs.pop(view)
            self._native_poll.stop()
            if (not stop.is_set() and view == self._view_epoch
                    and request == self._preview_request(request.kind)):
                self.last_preview = result
                self.detail.setText(_impact_text(result) if result is not None else _IMPACT_ERROR)
                self._set_removal_feedback("failed" if result is None else
                                           "blocked" if result.blocker else "checked")
        self._start_native()
