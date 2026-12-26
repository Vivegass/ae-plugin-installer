"""Read-only, session-bound observations around a human Explorer action."""
from threading import Event
from types import SimpleNamespace

from PySide6.QtCore import QThread, Qt
from PySide6.QtWidgets import (QDialog, QHBoxLayout, QLabel, QPlainTextEdit,
                               QPushButton, QVBoxLayout)

from . import aex_handoff_cli as handoff, ui_preview


def available(row):
    return (row is not None and row.kind == "aex" and row.source == "filesystem"
            and row.identity_kind == "file_id" and row.physical_presence == "present"
            and row.root.kind in ("ae_plugins", "mediacore")
            and row.display_origin not in ("adobe_builtin", "bundled_third_party")
            and tuple(p.casefold() for p in row.relative.parts[:2]) != ("effects", "mochaae"))


def prepare(row):
    handoff._need(available(row))
    snapshot, fresh = handoff._selected(SimpleNamespace(
        root_kind=row.root.kind, id=ui_preview.subject_id(row), scan_seconds=15))
    handoff._need(fresh == row and str(fresh.location) == str(row.location))
    before = handoff._observe(snapshot, fresh)
    handoff._need(before.state is not None and before.fs_id == fresh.physical_id)
    return snapshot, fresh, before


def observe(session, dispatch, invalid):
    snapshot, row, before = session
    if dispatch is not None:
        handoff._inspect(snapshot, row, expected=before, dispatch=dispatch,
                         confirmed=lambda: not invalid.is_set())
        handoff._need(dispatch.accepted)
        return "opened"
    after = handoff._observe(snapshot, row)
    return handoff._classify(before, after, row.relative.name)


class _Read(QThread):
    def __init__(self, parent, fn, *args):
        super().__init__(parent)
        self.fn, self.args = fn, args
        self.result = None

    def run(self):
        try:
            self.result = self.fn(*self.args)
        except Exception:
            # A failed observation never authorizes a retry or a success.
            self.result = None


class ManualAex(QDialog):
    def __init__(self, parent, row, current, log):
        super().__init__(parent)
        self.row, self.current, self.log = row, current, log
        self.invalid = Event()
        self.job = self.session = self.dispatch = None
        self.absent = False
        self.setWindowTitle("Один AEX · ручная проверка")
        self.resize(650, 400)
        layout = QVBoxLayout(self)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlainText(str(row.location))
        layout.addWidget(self.details)
        self.message = QLabel()
        self.message.setWordWrap(True)
        self.message.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.message)
        layout.addWidget(QLabel("Pi не переносит файлы и не создаёт резервную копию."))
        buttons = QHBoxLayout()
        layout.addLayout(buttons)
        buttons.addStretch()
        self.action = QPushButton()
        self.action.setAutoDefault(False)
        self.action.clicked.connect(self.advance)
        buttons.addWidget(self.action)
        self.exit_button = QPushButton("Закрыть")
        self.exit_button.setDefault(True)
        self.exit_button.clicked.connect(self.reject)
        buttons.addWidget(self.exit_button)
        self._start(prepare, row)

    def _start(self, fn, *args):
        self.action.hide()
        self.exit_button.setEnabled(False)
        self.message.setText("Проверяю исходный каталог и файл…")
        self.job = _Read(self, fn, *args)
        self.job.finished.connect(self._finish)
        self.job.start()

    def advance(self):
        if self.job or not self.session or not self.action.isVisible():
            return
        if self.invalid.is_set() or not self.current():
            self._report("Выбор устарел. Откройте проверку заново.", warning=True)
            return
        request = None
        if self.dispatch is None:
            request = self.dispatch = handoff._Dispatch()
        self._start(observe, self.session, request, self.invalid)

    def _report(self, text, button=None, warning=False):
        self.message.setText(text)
        self.action.setVisible(bool(button))
        if button:
            self.action.setText(button)
        self.log("warn" if warning else "info", "Ручная проверка AEX: " + text)

    def _finish(self):
        result = self.job.result
        self.job.deleteLater()
        self.job = None
        self.exit_button.setEnabled(True)
        if self.invalid.is_set() or not self.current() or result is None:
            sent = self.dispatch and self.dispatch.attempted
            self._report("Результат неизвестен. Запрос Проводнику мог быть отправлен."
                         if sent else "Не удалось подтвердить выбор, каталог или файл. Проводник не вызван.",
                         warning=True)
        elif self.session is None:
            self.session = result
            before = result[2]
            proof = before.state.proof
            self.details.appendPlainText(f"ID: {before.fs_id}\n{proof.size} байт\nSHA-256: {proof.sha256}")
            self._report("Один файл может содержать несколько эффектов и использоваться в Premiere. "
                         "Перед ручными действиями закройте приложения Adobe. При отказе Windows остановитесь.",
                         "Выделить в Проводнике")
        elif result == "opened":
            self._report("Windows приняла запрос выделения. Проверьте имя файла в Проводнике. "
                         "После ручного действия проверьте исходный путь.", "Проверить наличие")
        elif result == "absent":
            self.absent = True
            self._report("Файл отсутствует по исходному пути. Местонахождение и удаление пакета неизвестны. "
                         "После ручного возврата без перезаписи проверьте файл.", "Проверить возврат")
        elif result == "same":
            if self.absent:
                self._report("Исходный файл снова на месте. Физический ID, SHA-256 и метаданные совпали.")
            else:
                self._report("Исходный файл по-прежнему на месте.", "Проверить наличие")
        else:
            self._report("Содержимое совпало, но идентичность файла не подтверждена."
                         if result == "content_match_not_original" else
                         "Результат неизвестен. Не удалось подтвердить исходный каталог или файл.",
                         warning=True)

    def reject(self):
        if self.job is None:
            if self.action.isVisible():
                self.log("info", "Ручная проверка AEX завершена пользователем. Pi файлы не перемещал.")
            super().reject()
