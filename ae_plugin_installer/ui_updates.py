"""Non-blocking GitHub release checks for the interactive Windows desktop."""
from pathlib import Path
from queue import Empty, SimpleQueue
import sys
from threading import Event, Thread
from urllib.error import HTTPError, URLError

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton, QWidget

from . import __version__, updates


def _worker(queue, operation, release, exe, stop):
    try:
        if operation == "check":
            result = updates.check()
        else:
            result = updates.download(release, exe.parent, stop.is_set,
                                      lambda pct: queue.put(("progress", pct)))
        queue.put(("done", result))
    except Exception as error:
        queue.put(("error", error))


def _message(error):
    if isinstance(error, updates.UpdateError):
        return str(error)
    if isinstance(error, HTTPError):
        return f"GitHub ответил HTTP {error.code}. Попробуйте позже."
    if isinstance(error, (URLError, TimeoutError, ConnectionError)):
        return "Не удалось связаться с GitHub. Проверьте подключение и повторите попытку."
    if isinstance(error, PermissionError):
        return "Нет доступа к папке приложения. Перенесите EXE в доступную для записи папку."
    return "Не удалось обновить приложение. Проверьте сеть, свободное место и доступ к EXE."


class UpdateBar(QWidget):
    def __init__(self, window):
        super().__init__(window)
        self.window = window
        self.exe = Path(sys.executable) if getattr(sys, "frozen", False) else None
        self.original = None
        self.release = self.operation = self.staged = None
        self.manual = False
        self.events = SimpleQueue()
        self.stop = Event()
        self.timer = QTimer(self)
        self.timer.setInterval(100)
        self.timer.timeout.connect(self.collect)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 6, 0)
        layout.setSpacing(8)
        self.label = QLabel(f"Pi {__version__}")
        self.label.setObjectName("AppSub")
        layout.addWidget(self.label)
        self.button = QPushButton("Проверить обновления")
        self.button.setObjectName("Flat")
        self.button.setToolTip(f"Проверить обновления Pi на GitHub · {updates.REPO}")
        self.button.clicked.connect(self.clicked)
        layout.addWidget(self.button)
        window.workspace_tabs.setCornerWidget(self, Qt.Corner.TopRightCorner)
        if self.exe:
            try:
                self.original = updates.identity(self.exe)
            except (OSError, updates.UpdateError):
                pass
        QTimer.singleShot(500, self.automatic)

    def automatic(self):
        if self.window.isVisible() and not self.operation and not self.manual:
            self.start("check")

    def start(self, operation):
        self.stop.clear()
        self.operation = operation
        self.button.setText("Проверяю…" if operation == "check" else "Отменить")
        self.button.setEnabled(operation != "check")
        self.timer.start()
        Thread(target=_worker, args=(self.events, operation, self.release, self.exe, self.stop),
               daemon=True, name="PiUpdate").start()

    def clicked(self):
        if self.operation == "download":
            self.stop.set()
            self.button.setEnabled(False)
            self.label.setText("Отмена…")
            return
        if self.operation:
            return
        self.manual = True
        if self.release is None:
            self.start("check")
            return
        if not self.original:
            self.window.message_box("Обновление Pi", "Автоматическая замена доступна для отдельного EXE Windows.\n"
                                    f"Страница релиза: {updates.RELEASES}/latest")
            return
        w = self.window
        if (getattr(w, "_private_aex", None) is not None or
                (Path(getattr(sys, "_MEIPASS", sys.executable)) / "pi-approved-aex.json").is_file()):
            w.message_box("Обновление Pi", "В этой сборке есть индивидуальный профиль карантина. "
                          "Сохраните EXE для восстановления. Обычная версия устанавливается отдельно.")
            return
        if w.session or w._tasks or w.inventory_pane.running:
            w.message_box("Обновление Pi", "Дождитесь окончания установки, разбора архивов или сканирования.")
            return
        mb = self.release.size / (1024 * 1024)
        if w.ask_box("Обновление Pi",
                     f"Установить Pi {self.release.version} с GitHub ({mb:.1f} МБ)?\n\n"
                     "Pi проверит SHA-256, сохранит предыдущий EXE рядом с приложением и перезапустится. "
                     "Текущая очередь архивов будет очищена.",
                     yes="Обновить и перезапустить", no="Позже", default_yes=False):
            self.pages = [w.workspace_tabs.widget(i) for i in range(w.workspace_tabs.count())
                          if w.workspace_tabs.widget(i).isEnabled()]
            for page in self.pages:
                page.setEnabled(False)
            w.setAcceptDrops(False)
            self.start("download")

    def refresh(self):
        self.label.setText(f"Pi {__version__}")
        self.button.setEnabled(True)
        if self.release:
            self.label.setText(f"Pi {__version__} · Доступна новая версия")
            self.button.setText(f"Обновить до {self.release.version}")
            self.button.setStyleSheet("QPushButton#Flat { background: #1473e6; color: white; font-weight: 600; }")
            self.button.setToolTip("Доступна новая версия Pi на GitHub")
        else:
            self.button.setStyleSheet("")
            self.button.setText("Проверить обновления")
            self.button.setToolTip(f"Проверить обновления Pi на GitHub · {updates.REPO}")
        self.adjustSize()
        self.updateGeometry()

    def collect(self):
        while True:
            try:
                event, value = self.events.get_nowait()
            except Empty:
                return
            if event == "progress":
                if not self.stop.is_set():
                    self.label.setText(f"Загрузка {value}%")
                continue
            break
        self.timer.stop()
        operation, self.operation = self.operation, None
        w = self.window
        if operation == "download":
            for page in self.pages:
                page.setEnabled(True)
            w.setAcceptDrops(True)
        if self.stop.is_set():
            if event == "done" and operation == "download":
                self.discard(value)
            self.refresh()
            w.log("info", "Обновление Pi отменено.")
        elif event == "error":
            self.release = None
            self.refresh()
            self.button.setToolTip(_message(value))
            if self.manual:
                w.message_box("Обновление Pi", _message(value))
        elif operation == "check":
            self.release = value
            self.refresh()
            if not value and self.manual:
                w.message_box("Обновление Pi", f"У вас актуальная версия Pi {__version__}.")
            elif value and self.manual:
                self.clicked()
        else:
            self.staged = value
            self.refresh()
            if not w.close():
                self.discard(value)
                self.staged = None

    def discard(self, path):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            self.window.log("warn", f"Не удалось убрать временный файл: {path}")

    def apply(self):
        try:
            updates.switch(self.exe, self.original, self.staged, self.release)
            return True
        except Exception as error:
            self.window.message_box("Обновление Pi", _message(error))
            return False
