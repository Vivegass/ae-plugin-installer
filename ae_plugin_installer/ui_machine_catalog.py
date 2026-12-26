"""System quarantine: non-elevated inspection and explicit receipt selection."""
from queue import Empty, SimpleQueue
from threading import Thread

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (QDialog, QHBoxLayout, QLabel, QPushButton, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QHeaderView)


def _read(parent, title, function):
    queue = SimpleQueue()
    def run():
        try:
            queue.put(function())
        except Exception:
            queue.put(None)
    window = QDialog(parent)
    window.setWindowTitle("Pi · системный карантин")
    layout = QVBoxLayout(window)
    layout.addWidget(QLabel(title))
    cancel = QPushButton("Отмена")
    cancel.clicked.connect(window.reject)
    layout.addWidget(cancel)
    timer = QTimer(window)
    result = []
    def collect():
        try:
            result.append(queue.get_nowait())
        except Empty:
            return
        timer.stop()
        window.accept()
    timer.timeout.connect(collect)
    timer.start(40)
    try:
        Thread(target=run, daemon=True, name="PiQuarantineInspect").start()
        if window.exec() and result:
            if result[0] is None:
                parent.message_box("Карантин", "Не удалось сверить путь, состав или журнал. "
                                   "Обновите список. Файлы не перемещались.")
            return result[0]
    finally:
        window.deleteLater()


def prepare(parent, catalog, row):
    def resolve():
        item = catalog.prepare(row)
        return item, item.inspect()
    result = _read(parent, "Проверяю объект и права доступа…", resolve)
    if not result:
        return
    item, status = result
    if status == 0:
        return item
    reason = ("Закройте приложения Adobe и повторите проверку." if status == 32 else
              "Не подтверждены права доступа, физический ID или содержимое объекта. "
              "Pi не меняет владельца и разрешения.")
    parent.message_box("Карантин недоступен", reason + f"\n\n{item.source}")


def choose(parent, catalog):
    result = _read(parent, "Читаю защищённые квитанции…", catalog.active)
    if result is None:
        return
    items, skipped = result
    note = (f"Не удалось проверить квитанций: {skipped}. Сохраните каталог {catalog.vault}."
            if skipped else "")
    if not items:
        parent.message_box("Системный карантин", note or "В карантине нет системных AEX и CEP. "
                           "Личные панели CEP доступны в истории.")
        return
    dialog = QDialog(parent)
    dialog.setWindowTitle("Pi · системный карантин")
    dialog.resize(870, 420)
    box = QVBoxLayout(dialog)
    box.addWidget(QLabel("Выберите один объект. Перед возвратом Pi проверит оригинал и резервную копию."))
    tree = QTreeWidget()
    tree.setRootIsDecorated(False)
    tree.setHeaderLabels(["Тип", "Имя", "Исходная папка", "SHA-256"])
    tree.header().setStretchLastSection(False)
    tree.header().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
    tree.setColumnWidth(0, 60)
    tree.setColumnWidth(1, 200)
    tree.setColumnWidth(3, 110)
    for index, item in enumerate(items):
        row = QTreeWidgetItem(["CEP" if item.panel else "AEX", item.name, str(item.source.parent),
                               item.sha256[:12]])
        row.setData(0, Qt.ItemDataRole.UserRole, index)
        row.setToolTip(2, str(item.source))
        row.setToolTip(3, item.sha256)
        tree.addTopLevelItem(row)
    box.addWidget(tree)
    if note:
        box.addWidget(QLabel(note))
    buttons = QHBoxLayout()
    buttons.addStretch()
    cancel = QPushButton("Закрыть")
    inspect = QPushButton("Проверить возврат…")
    inspect.setEnabled(False)
    tree.itemSelectionChanged.connect(lambda: inspect.setEnabled(len(tree.selectedItems()) == 1))
    inspect.clicked.connect(dialog.accept)
    cancel.clicked.connect(dialog.reject)
    buttons.addWidget(cancel)
    buttons.addWidget(inspect)
    box.addLayout(buttons)
    cancel.setDefault(True)
    try:
        if dialog.exec() and len(tree.selectedItems()) == 1:
            return items[tree.selectedItems()[0].data(0, Qt.ItemDataRole.UserRole)]
    finally:
        dialog.deleteLater()
