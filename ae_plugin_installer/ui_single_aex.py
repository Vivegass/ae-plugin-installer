"""One-file confirmation and receipt inspection for separately admitted workers."""
import ctypes as C
from contextlib import nullcontext
from ctypes import wintypes as W

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (QDialog, QHBoxLayout, QLabel, QPlainTextEdit,
                               QPushButton, QVBoxLayout)

from . import private_aex, single_aex as api, machine_catalog


def launch(parent, before):
    from .gui import SHELLEXECUTEINFOW
    profile = parent.profile
    api.need(parent.observe() == before and parent.current())
    request = SHELLEXECUTEINFOW()
    request.cbSize = C.sizeof(request)
    request.fMask = 0x40 | 0x100 | 0x400  # process handle, synchronous dispatch, no shell error UI
    request.hwnd = int(parent.winId())
    request.lpVerb = "runas"
    request.lpFile = str(private_aex.EXECUTOR if profile else api.EXECUTOR)
    request.lpParameters = "restore" if before.quarantined else "put"
    if profile:
        request.lpParameters += ":" + before.tail.hex()
    request.lpDirectory = str(private_aex.ROOT if profile else api.ROOT)
    generic = isinstance(profile, machine_catalog.Item)
    if generic:
        request.lpFile = str(profile.worker)
        request.lpDirectory = str(profile.worker.parent)
        request.lpParameters = profile.command("restore" if before.quarantined else "put", before.tail)
    request.nShow = 0
    shell = C.WinDLL("shell32", use_last_error=True, winmode=0x800)
    shell.ShellExecuteExW.argtypes = [C.POINTER(SHELLEXECUTEINFOW)]
    with profile.locked_worker() if generic else nullcontext():
        if not shell.ShellExecuteExW(C.byref(request)):
            raise C.WinError(C.get_last_error())
    api.need(bool(request.hProcess))
    return W.HANDLE(request.hProcess)


def confirmed(before, after):
    if before.quarantined:
        return (not after.quarantined and after.rows == before.rows + 2
                and after.identity == before.identity and after.receipt == before.receipt)
    return (after.quarantined and after.rows == before.rows + 3
            and after.identity == before.identity and after.receipt != before.receipt)


class SingleDialog(QDialog):
    def __init__(self, parent, *, profile=None, restore=False, current=lambda: True):
        super().__init__(parent)
        self.profile = profile
        self.restore = restore
        self.current = current
        self.changed = False
        self.attempted = False
        self.observe = profile.observe if profile else api.observe
        self.source = profile.source if profile else api.SOURCE
        self.digest = profile.sha256 if profile else api.DIGEST
        self.prefix = "Карантин AEX" if profile else "Тест AEX"
        self.setWindowTitle("Pi · карантин AEX" if profile else "Pi · системный тест AEX")
        if profile and profile.panel:
            self.prefix = "Системный карантин CEP"
            self.setWindowTitle("Pi · системный карантин CEP")
        self.resize(690, 390)
        self.log = parent.log
        layout = QVBoxLayout(self)
        self.title = QLabel()
        self.title.setObjectName("InventoryHeading")
        layout.addWidget(self.title)
        warning = QLabel("Выбран один физический файл. Все его эффекты могут стать недоступны в AE "
                         "и Premiere. Закройте приложения Adobe до подтверждения. Пакет остаётся установленным."
                         if profile else "Только тестовый маркер Pi. Файлы After Effects не участвуют.")
        if profile and profile.panel:
            warning.setText("Переместится вся папка панели для всех пользователей, включая настройки, "
                            "пресеты и личные файлы. Закройте Adobe и CEPHtmlEngine. "
                            "При изменении состава потребуется повторная проверка.")
        warning.setWordWrap(True)
        layout.addWidget(warning)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        layout.addWidget(self.details)
        self.note = QLabel()
        self.note.setWordWrap(True)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.note)
        buttons = QHBoxLayout()
        layout.addLayout(buttons)
        buttons.addStretch()
        self.action = QPushButton()
        self.action.setAutoDefault(False)
        self.action.clicked.connect(self.execute)
        buttons.addWidget(self.action)
        self.exit_button = QPushButton("Закрыть")
        self.exit_button.setDefault(True)
        self.exit_button.clicked.connect(self.reject)
        buttons.addWidget(self.exit_button)
        self.timer = QTimer(self)
        self.timer.setInterval(150)
        self.timer.timeout.connect(self.collect)
        self.busy = False
        try:
            self.display(self.observe())
            if profile and restore != self.before.quarantined:
                self.action.setEnabled(False)
                self.note.setText("Объект на месте. Для переноса выберите его в списке."
                                  if restore else "Объект уже в карантине. Обновите список.")
        except (ValueError, OSError):
            self.blocked("Не удалось подтвердить объект, копию и журнал. Операция не запускалась.")

    def display(self, evidence):
        self.before = evidence
        out = evidence.quarantined
        self.title.setText(self.source.name + (" · в карантине" if out else " · в исходной папке"))
        self.action.setText("Вернуть без перезаписи" if out else "Переместить в карантин")
        self.action.setEnabled(out or evidence.rows <= 120)
        copy = evidence.backup or "будет создана и проверена до переноса"
        self.details.setPlainText(
            f"Исходный путь: {self.source}\n"
            f"Физический ID (том и файл): {evidence.identity}\nSHA-256: {self.digest}\n\n"
            f"Копия: {copy}\nЗаписей в защищённом журнале: {evidence.rows}\n"
            + (f"Квитанция: {evidence.receipt or 'пока нет'}" if self.profile else
               "Соседний файл: физический ID и содержимое совпадают."))
        if self.profile and self.profile.panel:
            self.details.appendPlainText(f"\nBundle ID: {self.profile.name}\n"
                                         f"Объектов: {len(evidence.members)} · Размер копии: {self.profile.size} Б\n"
                                         + "\n".join(evidence.members))
            self.action.setText("Вернуть всю папку" if out else "Всю папку в карантин")
        if isinstance(self.profile, machine_catalog.Item) and not out:
            self.details.appendPlainText("\nПосле переноса: «Установлено» → «Карантин…» → выберите объект для возврата.")
        self.note.setText("Windows запросит права администратора. Закрытие окна отменит действие.")

    def blocked(self, text):
        self.title.setText("Требуется проверка")
        self.note.setText(text)
        self.action.setEnabled(False)
        self.log("warn", f"{self.prefix}: {text}\n{self.source}")

    def execute(self):
        if self.busy or not self.action.isEnabled():
            return
        self.busy = True
        self.action.setEnabled(False)
        self.exit_button.setEnabled(False)
        try:
            self.attempted = True
            self.handle = launch(self, self.before)
        except (ValueError, OSError) as exc:
            self.busy = False
            self.exit_button.setEnabled(True)
            self.blocked("Запрос UAC отменён." if getattr(exc, "winerror", None) == 1223
                         else "Запуск не подтверждён. Сверьте состояние перед повторной операцией.")
            return
        self.note.setText("Ожидание исполнителя и проверка результата…")
        self.timer.start()

    def collect(self):
        kernel = C.windll.kernel32
        status = kernel.WaitForSingleObject(self.handle, 0)
        if status == 0x102:
            return
        self.timer.stop()
        code = W.DWORD()
        known = status == 0 and kernel.GetExitCodeProcess(self.handle, C.byref(code))
        kernel.CloseHandle(self.handle)
        self.busy = False
        self.exit_button.setEnabled(True)
        if known and code.value in (2, 17, 32, 71, 78):
            self.blocked({
                2: "Пользователь отменил операцию.",
                17: "Исходное имя занято. Перезапись запрещена.",
                32: "Обнаружен запущенный процесс Adobe. Закройте приложения штатно.",
                71: "Нужна сверка журнала и обоих путей. Не повторяйте операцию.",
                78: "Исполнитель не подтвердил файл, права или журнал. Обновите список.",
            }[code.value])
            return
        try:
            after = self.observe()
            api.need(known and code.value == 0 and confirmed(self.before, after))
        except (ValueError, OSError):
            self.blocked("Результат не подтверждён. Автоматического повтора не будет.")
            return
        self.display(after)
        self.changed = True
        if self.profile:
            self.action.setEnabled(False)
        text = ("Перенос подтверждён. Исходный путь свободен." if after.quarantined
                else "Возврат подтверждён. Исходный ID и SHA-256 совпали.")
        self.note.setText(text)
        self.log("ok", f"{self.prefix}: {text}\n{self.source}\nКвитанция: {after.receipt}")

    def reject(self):
        if not self.busy:
            super().reject()
