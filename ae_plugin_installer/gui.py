r"""
AE Plugin Installer — окно с перетаскиванием архивов и папок в стиле After Effects.
Разбор архивов и установка — в core.py, здесь только интерфейс.

Почему установка идёт в отдельном процессе: Windows не пропускает перетаскивание
из Проводника в окно, запущенное от администратора (UIPI). Поэтому окно работает
с обычными правами, а для установки запускает само себя с ключом --worker через UAC
и получает ход установки построчно в JSON по локальному сокету.

Запуск:  python -m ae_plugin_installer [архивы и папки...] [--sandbox ПАПКА]
"""

import ctypes
import html
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from ctypes import wintypes
from dataclasses import dataclass, replace
from pathlib import Path

from PySide6.QtCore import (QEvent, QObject, QPoint, QRectF, QRunnable, QSettings, QSignalBlocker, Qt, QThread,
                            QThreadPool, QTimer, QUrl, Signal)
from PySide6.QtGui import (QColor, QDesktopServices, QFont, QIcon, QPainter, QPainterPath, QPalette, QPen,
                           QPixmap)
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QFileDialog, QFrame, QHBoxLayout,
                               QHeaderView, QInputDialog, QLabel, QLineEdit, QMainWindow, QMenu,
                               QMessageBox, QProgressBar, QPushButton, QSplitter,
                               QStackedWidget, QTabWidget, QTextBrowser, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget)

from . import core, inventory, ui_history, ui_inventory, ui_preview

APP_NAME = "AE Plugin Installer"

# палитра After Effects (Spectrum, тёмная тема)
C = {
    "gutter": "#161616", "panel": "#232323", "panel2": "#1e1e1e", "raised": "#2b2b2b",
    "line": "#1b1b1b", "border": "#3c3c3c", "text": "#c6c6c6", "dim": "#8a8a8a",
    "bright": "#ececec", "blue": "#2d8ceb", "hot": "#4b9cf5", "button": "#1473e6",
    "select": "#2f5277", "green": "#3fb66b", "yellow": "#e6b422", "red": "#ec5b62",
}

QSS = f"""
* {{ font-family: "Segoe UI"; font-size: 9pt; color: {C['text']}; }}
QMainWindow, #Central {{ background: {C['gutter']}; }}
#TopBar {{ background: {C['panel']}; border-bottom: 1px solid #101010; }}
#AppTitle {{ color: {C['bright']}; font-size: 10pt; font-weight: 600; }}
#AppSub {{ color: {C['dim']}; }}
#Panel {{ background: {C['panel']}; border: 1px solid #2a2a2a; border-radius: 4px; }}
#Panel[active="true"] {{ border: 1px solid {C['blue']}; }}
#Panel[drag="true"] {{ border: 1px dashed {C['blue']}; background: #1d2633; }}
#PanelHeader {{ border-bottom: 1px solid {C['line']}; }}
#PanelTab {{ color: {C['bright']}; font-weight: 600; }}
#PanelMenu {{ color: #707070; font-size: 11pt; }}
#PanelFooter {{ border-top: 1px solid {C['line']}; }}
QTreeWidget {{ background: {C['panel']}; border: none; outline: 0; }}
QTreeWidget::item {{ height: 24px; }}
QTreeWidget::item:selected {{ background: {C['select']}; color: #ffffff; }}
QTreeWidget::item:hover:!selected {{ background: #2b2b2b; }}
QHeaderView::section {{ background: {C['panel']}; color: {C['dim']}; border: none;
    border-right: 1px solid {C['line']}; border-bottom: 1px solid {C['line']}; padding: 3px 8px; }}
QTextBrowser {{ background: {C['panel2']}; border: none; selection-background-color: {C['select']}; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 0; }}
QScrollBar::handle:vertical {{ background: #474747; border-radius: 3px; min-height: 28px; margin: 2px; }}
QScrollBar::handle:vertical:hover {{ background: #5e5e5e; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 0; }}
QScrollBar::handle:horizontal {{ background: #474747; border-radius: 3px; min-width: 28px; margin: 2px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: none; }}
QPushButton {{ background: transparent; color: #e3e3e3; border: 2px solid #6e6e6e; border-radius: 14px;
    padding: 4px 16px; font-weight: 600; min-height: 18px; }}
QPushButton:hover {{ border-color: #a0a0a0; background: #2e2e2e; }}
QPushButton:pressed {{ background: #3a3a3a; }}
QPushButton:disabled {{ color: #5c5c5c; border-color: #3a3a3a; }}
QPushButton#Primary {{ background: {C['button']}; border-color: {C['button']}; color: #ffffff; }}
QPushButton#Primary:hover {{ background: #0d66d0; border-color: #0d66d0; }}
QPushButton#Primary:disabled {{ background: #26364a; border-color: #26364a; color: #75839a; }}
QPushButton#Flat {{ border: none; border-radius: 3px; padding: 3px 8px; color: #b4b4b4;
    font-weight: normal; min-height: 16px; }}
QPushButton#Flat:hover {{ background: #333333; color: #ffffff; }}
QPushButton#Flat:disabled {{ color: #555555; background: transparent; }}
QCheckBox {{ color: {C['text']}; spacing: 6px; }}
QCheckBox::indicator {{ width: 12px; height: 12px; border: 1px solid #6e6e6e; border-radius: 2px;
    background: #1b1b1b; }}
QCheckBox::indicator:hover {{ border-color: #a0a0a0; }}
QCheckBox::indicator:checked {{ background: {C['button']}; border-color: {C['button']}; }}
QPushButton#Tool {{ border: none; border-radius: 3px; padding: 0; min-width: 26px; max-width: 26px;
    min-height: 24px; max-height: 24px; }}
QPushButton#Tool:hover {{ background: #333333; }}
QPushButton#Tool:pressed {{ background: #3d3d3d; }}
QPushButton#Tool:disabled {{ background: transparent; }}
QComboBox {{ background: #1b1b1b; border: 1px solid {C['border']}; border-radius: 3px;
    padding: 3px 8px; color: {C['bright']}; min-width: 170px; }}
QComboBox:hover {{ border-color: #5a5a5a; }}
QComboBox QAbstractItemView {{ background: {C['raised']}; border: 1px solid {C['border']};
    selection-background-color: {C['button']}; color: {C['bright']}; outline: 0; }}
QProgressBar {{ background: #1b1b1b; border: none; border-radius: 2px; }}
QProgressBar::chunk {{ background: {C['blue']}; border-radius: 2px; }}
QSplitter::handle {{ background: {C['gutter']}; }}
QToolTip {{ background: {C['raised']}; color: {C['bright']}; border: 1px solid {C['border']}; padding: 4px; }}
QMessageBox, QInputDialog {{ background: {C['raised']}; }}
QMessageBox QLabel, QInputDialog QLabel {{ color: #dadada; }}
QLineEdit {{ background: #1b1b1b; border: 1px solid {C['border']}; border-radius: 3px; padding: 4px;
    color: {C['bright']}; selection-background-color: {C['button']}; }}
QLineEdit:focus {{ border-color: {C['blue']}; }}
#DropZone {{ border: 2px dashed #3d3d3d; border-radius: 8px; background: #202020; }}
#DropZone[drag="true"] {{ border-color: {C['blue']}; background: #1d2633; }}
#DropTitle {{ color: {C['bright']}; font-size: 12pt; font-weight: 600; }}
#DropHint {{ color: #7f7f7f; }}
#StatusBar {{ background: #1d1d1d; border-top: 1px solid #101010; }}
#StatusBar QLabel {{ color: {C['dim']}; font-size: 8pt; }}
"""

STATUS = {
    "analyzing": ("Распаковка…", C["blue"]),
    "ready": ("Готов к установке", C["dim"]),
    "empty": ("Нечего устанавливать", C["yellow"]),
    "error": ("Ошибка", C["red"]),
    "waiting": ("В очереди", C["blue"]),
    "installing": ("Установка…", C["blue"]),
    "installed": ("Установлен", C["green"]),
    "partial": ("Частично выполнено", C["yellow"]),
    "sandbox_applied": ("Скопировано в песочницу", C["dim"]),
    **{key: (core.RESULT_LABEL[key], C["red"] if key == "failed" else C["yellow"])
       for key in ("failed", "cancelled", "needs_review", "skipped", "reboot_pending", "no_change", "planned", "prepared")},
}
INSTALLABLE = {"ready", "installed", "partial", "sandbox_applied", "failed", "cancelled",
               "needs_review", "skipped", "reboot_pending", "no_change"}


def result_key(result: core.RunResult) -> str:
    if result.status == "applied":
        return "sandbox_applied" if result.sandbox else "installed"
    return result.status


HOST_TITLES = {"ae": "After Effects / Premiere", "ofx": "OFX — DaVinci Resolve, Vegas, Nuke…"}


# ---------------------------------------------------------------- graphics

LOGO_BG, LOGO_FG = "#002a26", "#2ee6b8"   # свой цвет, чтобы не путать с иконками Adobe


def make_logo_pixmap(size):
    """Значок в духе иконок Adobe: тёмная скруглённая плашка и буквы «Pi» (Plugin Installer)."""
    pm = QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
    inset = size * 0.03
    rect = QRectF(inset, inset, size - 2 * inset, size - 2 * inset)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(LOGO_BG))
    p.drawRoundedRect(rect, size * 0.19, size * 0.19)
    font = QFont("Segoe UI Semibold")
    font.setPixelSize(round(size * (0.62 if size <= 24 else 0.56 if size <= 48 else 0.5)))
    font.setLetterSpacing(QFont.SpacingType.PercentageSpacing, 97)
    p.setFont(font)
    p.setPen(QColor(LOGO_FG))
    p.drawText(rect.adjusted(0, -size * 0.02, 0, 0), Qt.AlignmentFlag.AlignCenter, "Pi")
    p.end()
    return pm


def _glyph_import(path):
    path.moveTo(12, 3.5)
    path.lineTo(12, 14.5)
    path.moveTo(7.5, 10)
    path.lineTo(12, 14.5)
    path.lineTo(16.5, 10)
    path.moveTo(4, 14)
    path.lineTo(4, 20)
    path.lineTo(20, 20)
    path.lineTo(20, 14)


def _glyph_add(path):
    path.moveTo(12, 5)
    path.lineTo(12, 19)
    path.moveTo(5, 12)
    path.lineTo(19, 12)


def _glyph_trash(path):
    path.moveTo(4.5, 7)
    path.lineTo(19.5, 7)
    path.moveTo(9.5, 7)
    path.lineTo(9.5, 4.5)
    path.lineTo(14.5, 4.5)
    path.lineTo(14.5, 7)
    path.moveTo(6.5, 7)
    path.lineTo(7.5, 20)
    path.lineTo(16.5, 20)
    path.lineTo(17.5, 7)
    path.moveTo(10.25, 10.5)
    path.lineTo(10.25, 16.5)
    path.moveTo(13.75, 10.5)
    path.lineTo(13.75, 16.5)


def _glyph_clear(path):
    for y, x2 in ((6, 15), (11, 15), (16, 9.5)):
        path.moveTo(4, y)
        path.lineTo(x2, y)
    path.moveTo(13, 14)
    path.lineTo(19, 20)
    path.moveTo(19, 14)
    path.lineTo(13, 20)


def _glyph_folder(path):
    path.moveTo(3.5, 18.5)
    path.lineTo(3.5, 5.5)
    path.lineTo(9.5, 5.5)
    path.lineTo(11.5, 8)
    path.lineTo(20.5, 8)
    path.lineTo(20.5, 18.5)
    path.closeSubpath()
    path.moveTo(3.5, 11)
    path.lineTo(20.5, 11)


GLYPHS = {"import": _glyph_import, "add": _glyph_add, "trash": _glyph_trash, "clear": _glyph_clear,
          "folder": _glyph_folder}


def line_pixmap(kind, size, color, stroke=1.4):
    """Тонкая контурная иконка как в панелях After Effects (рисунок в сетке 24×24)."""
    ratio = 2  # рисуем с запасом для экранов с масштабом 150–200%
    pm = QPixmap(size * ratio, size * ratio)
    pm.setDevicePixelRatio(ratio)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    scale = size / 24
    p.scale(scale, scale)
    p.setPen(QPen(QColor(color), stroke / scale, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                  Qt.PenJoinStyle.RoundJoin))
    path = QPainterPath()
    GLYPHS[kind](path)
    p.drawPath(path)
    p.end()
    return pm


def line_icon(kind, size=16):
    icon = QIcon()
    icon.addPixmap(line_pixmap(kind, size, "#bdbdbd"), QIcon.Mode.Normal)
    icon.addPixmap(line_pixmap(kind, size, "#ffffff"), QIcon.Mode.Active)
    icon.addPixmap(line_pixmap(kind, size, "#4e4e4e"), QIcon.Mode.Disabled)
    return icon


def make_icon():
    icon = QIcon()
    for s in (16, 24, 32, 48, 64, 128, 256):
        icon.addPixmap(make_logo_pixmap(s))
    return icon


def dot_icon(color):
    pm = QPixmap(14, 14)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(color))
    p.drawEllipse(QRectF(3.5, 3.5, 7, 7))
    p.end()
    return QIcon(pm)


def dark_title_bar(widget):
    try:
        val = ctypes.c_int(1)
        for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (Win10 20H1+ / старые сборки)
            if ctypes.windll.dwmapi.DwmSetWindowAttribute(int(widget.winId()), attr,
                                                          ctypes.byref(val), 4) == 0:
                break
    except Exception:
        pass


def plural(n, one, few, many):
    if n % 10 == 1 and n % 100 != 11:
        word = one
    elif 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        word = few
    else:
        word = many
    return f"{n} {word}"


def repolish(w):
    w.style().unpolish(w)
    w.style().polish(w)


# ---------------------------------------------------------------- elevated worker

class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
                ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]


def launch_worker(port, token, elevate):
    """Запускает копию программы в режиме --worker (через UAC, если elevate). Возвращает handle процесса."""
    args = ["--worker", str(port), token]
    if not getattr(sys, "frozen", False):  # из исходников: python -m ae_plugin_installer --worker ...
        args = ["-m", "ae_plugin_installer"] + args
    info = SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x40  # SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "runas" if elevate else "open"
    info.lpFile = sys.executable
    info.lpParameters = subprocess.list2cmdline(args)
    info.lpDirectory = str(core.APP_DIR)
    info.nShow = 0  # SW_HIDE
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        err = ctypes.get_last_error()
        if err == 1223:  # ERROR_CANCELLED
            raise OSError(err, "запрос прав администратора отклонён")
        raise OSError(err, ctypes.FormatError(err).strip())
    return info.hProcess


def process_running(handle):
    return ctypes.windll.kernel32.WaitForSingleObject(wintypes.HANDLE(handle), 0) == 0x102


class RemoteUI:
    """UI для core.execute внутри процесса-установщика: всё отправляет окну."""

    def __init__(self, f):
        self.f = f

    def _send(self, **msg):
        self.f.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self.f.flush()

    def _reply(self):
        line = self.f.readline()
        if not line:
            raise ConnectionError("окно установщика закрыто")
        return json.loads(line)

    def step(self, text):
        self._send(t="step", msg=text)

    def ok(self, msg):
        self._send(t="ok", msg=msg)

    def info(self, msg):
        self._send(t="info", msg=msg)

    def warn(self, msg):
        self._send(t="warn", msg=msg)

    def error(self, msg):
        self._send(t="error", msg=msg)

    def ask(self, question, default=True):
        self._send(t="ask", msg=question, default=default)
        return bool(self._reply().get("answer", default))

    def manual(self, text):
        self._send(t="manual", msg=text)
        self._reply()

    def remaining(self, texts):
        self._send(t="remaining", items=texts)


def run_worker(port, token):
    try:
        sock = socket.create_connection(("127.0.0.1", int(port)), timeout=30)
        sock.settimeout(None)
    except OSError:
        return 1
    f = sock.makefile("rw", encoding="utf-8", newline="\n")
    ui = RemoteUI(f)
    try:
        ui._send(t="hello", token=token, admin=core.is_admin())
        job = json.loads(f.readline())
        if job.get("sandbox"):
            core.set_log_file(Path(job["sandbox"]) / "install_log.txt")
        roots = [Path(p) for p in job["ae_roots"]]
        all_applied = bool(job["plans"])
        for i, pd in enumerate(job["plans"]):
            ui._send(t="archive_start", i=i)
            try:
                result = core.execute_result(core.Plan.from_dict(pd), ui, roots, job.get("sandbox"))
            except ConnectionError:
                raise
            except Exception as e:
                ui.error(f"сбой установки: {e}")
                result = core.RunResult((core.StepResult(-1, None, "worker", core.Outcome.NEEDS_REVIEW,
                                                         "worker_exception"),), True, bool(job.get("sandbox")))
            all_applied &= result.succeeded
            ui._send(t="archive_done", i=i, result=result.to_dict())
        ui._send(t="done")
    except (ConnectionError, OSError, ValueError):
        return 1
    finally:
        sock.close()
    return 0 if all_applied else 1


# ---------------------------------------------------------------- background jobs

@dataclass
class Entry:
    id: int
    path: Path
    tmp: Path | None = None
    plan: core.Plan | None = None
    status: str = "analyzing"
    error: str = ""
    password: str | None = None
    is_folder: bool = False
    last_result: core.RunResult | None = None


class AnalyzeSignals(QObject):
    done = Signal(int, object, str)  # id, plan|None, tmp (если есть) или ошибка


class AnalyzeTask(QRunnable):
    def __init__(self, entry: Entry):
        super().__init__()
        self.entry_id, self.path, self.password = entry.id, entry.path, entry.password
        self.is_folder = entry.is_folder
        self.signals = AnalyzeSignals()

    def run(self):
        tmp = None
        try:
            if self.is_folder:
                if not self.path.is_dir():
                    raise FileNotFoundError("папка недоступна")
            else:
                tmp = Path(tempfile.mkdtemp(prefix="aeinst_"))
                core.extract(self.path, tmp, self.password)
                core.extract_nested(tmp, self.password)
            plan = core.analyze(self.path, tmp or self.path)
        except Exception as e:
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
            self.signals.done.emit(self.entry_id, None, str(e) or e.__class__.__name__)
            return
        self.signals.done.emit(self.entry_id, plan, str(tmp) if tmp else "")


class _InstallAuditGate:
    """Parent-owned finite writer lifetime. No Qt objects, worker paths or commands."""
    def __init__(self):
        self._condition = threading.Condition()
        self._retired = self._busy = False

    def retire(self, *_):
        # Do not wait on a worker/UAC prompt. Only a bounded SQLite call that
        # needs no Qt event (including completion delivery) can be in flight.
        with self._condition:
            self._retired = True
            self._condition.wait_for(lambda: not self._busy)

    def report(self, plan, outcome, roots, operation_id, observation=None):
        with self._condition:
            if self._retired or self._busy:
                return "skipped"
            self._busy = True
        try:
            from .install_audit import AuditResult, record_completed
            kwargs = {"copy_observation": observation} if observation is not None else {}
            reply = record_completed(plan, outcome, roots, None, request_id=operation_id, **kwargs)
            return reply.status if type(reply) is AuditResult else "not_recorded"
        except Exception:
            return "not_recorded"
        finally:
            with self._condition:
                self._busy = False
                self._condition.notify_all()


class InstallSession(QThread):
    message = Signal(str, object)
    archive_started = Signal(int)
    archive_finished = Signal(int, object)
    history_committed = Signal()
    request = Signal(str, str, object)   # "ask"/"manual", текст, {"event", "answer", "default"}
    completed = Signal(str)              # пустая строка — успех, иначе текст ошибки

    def __init__(self, plans, ae_roots, sandbox, elevate):
        super().__init__()
        self._extracted_roots = ()  # parent-only: never supplied by the worker
        self.job = {"plans": plans, "ae_roots": ae_roots, "sandbox": sandbox}
        self.elevate = elevate
        self._install_audit = None
        self._history_commit_durable = False
        self._legacy_unconfirmed = sandbox is None

    def run(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(0.5)
        token = secrets.token_hex(16)
        handle = None
        conn = None
        error = ""
        try:
            handle = launch_worker(srv.getsockname()[1], token, self.elevate)
            while conn is None:
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    if not process_running(handle):
                        raise RuntimeError("процесс установки завершился, не успев начать")
            conn.settimeout(None)
            f = conn.makefile("rw", encoding="utf-8", newline="\n")
            hello = json.loads(f.readline() or "{}")
            if hello.get("token") != token:
                raise RuntimeError("неизвестный процесс подключился к установщику")
            # Parse the very same immutable wire image that we send. A queued
            # entry may change after submission; never look it up for auditing.
            wire = json.dumps(self.job, ensure_ascii=False)
            sent = json.loads(wire)
            submitted = [core.Plan.from_dict(pd) for pd in sent["plans"]]
            roots = tuple(Path(p) for p in sent["ae_roots"])
            # This TCP nonce is only a rendezvous hint, not the retained OS process identity.
            # No observation, SQLite writer, recovery/owner claim or history refresh may
            # consume legacy worker replies (even a structurally valid "done").
            if sent["sandbox"] is None:
                self.message.emit("warn", {"msg": 'Журнал Pi (SQLite) не обновляется: ответ установщика по старому каналу не подтверждён. Текстовый журнал установки работает как прежде.'})
            f.write(wire + "\n")
            f.flush()
            finished = False
            received = set()
            active = None
            for line in f:
                m = json.loads(line)
                t = m.get("t")
                if t in ("ask", "manual"):
                    holder = {"event": threading.Event(), "answer": m.get("default", True)}
                    prompt = m.get("msg", "")
                    if sent["sandbox"] is None:
                        prompt = 'Pi: По сообщению установщика (не подтверждено): ' + str(prompt)
                    self.request.emit(t, prompt, holder)
                    holder["event"].wait()
                    f.write(json.dumps({"answer": holder["answer"]}) + "\n")
                    f.flush()
                elif t == "archive_start":
                    i = m["i"]
                    if type(i) is not int or active is not None or i != len(received) or i >= len(submitted):
                        raise ValueError("Некорректный номер начала установки")
                    active = i
                    self.archive_started.emit(i)
                elif t == "archive_done":
                    i = m["i"]
                    if type(i) is not int or active is None or i != active or i in received:
                        raise ValueError("Некорректный номер результата установки")
                    result = core.RunResult.from_worker_dict(m["result"], submitted[i], roots, sent["sandbox"])
                    received.add(i)
                    active = None
                    self.archive_finished.emit(i, result)  # worker-reported, not a confirmed installation
                elif t == "done":
                    finished = True
                    break
                elif sent["sandbox"] is None:
                    # The worker does not choose a trustworthy UI severity. Do not
                    # relay any legacy "ok" as green or novel tags as local events.
                    prefix = 'Pi: По сообщению установщика (не подтверждено): '
                    if t in ("ok", "info", "step", "warn", "error") and type(m.get("msg")) is str:
                        self.message.emit("warn", {"msg": prefix + m["msg"]})
                    elif t == "remaining" and type(m.get("items")) is list:
                        for item in m["items"]:
                            if type(item) is str:
                                self.message.emit("warn", {"msg": prefix + item})
                else:
                    self.message.emit(t, m)
            if not finished or active is not None or len(received) != len(submitted):
                raise RuntimeError("процесс установки неожиданно прервался")
        except OSError as e:
            error = e.strerror or str(e)
        except Exception as e:
            error = str(e)
        finally:
            if conn:
                conn.close()
            srv.close()
            if handle:
                ctypes.windll.kernel32.CloseHandle(wintypes.HANDLE(handle))
        self.completed.emit(error)


# ---------------------------------------------------------------- widgets

class Panel(QFrame):
    """Панель как в After Effects: вкладка с названием и «≡», синяя рамка у активной."""

    def __init__(self, title):
        super().__init__()
        self.setObjectName("Panel")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(1, 0, 1, 1)
        lay.setSpacing(0)
        header = QWidget()
        header.setObjectName("PanelHeader")
        header.setFixedHeight(30)
        self.header = QHBoxLayout(header)
        self.header.setContentsMargins(12, 0, 8, 0)
        self.header.setSpacing(6)
        tab = QLabel(title)
        tab.setObjectName("PanelTab")
        menu = QLabel("≡")
        menu.setObjectName("PanelMenu")
        self.header.addWidget(tab)
        self.header.addWidget(menu)
        self.header.addStretch()
        lay.addWidget(header)
        self.body = QVBoxLayout()
        self.body.setContentsMargins(0, 0, 0, 0)
        self.body.setSpacing(0)
        lay.addLayout(self.body, 1)

    def set_flag(self, name, value):
        if self.property(name) != value:
            self.setProperty(name, value)
            repolish(self)


class DropZone(QFrame):
    def __init__(self, on_browse, on_browse_folder):
        super().__init__()
        self.setObjectName("DropZone")
        lay = QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.setSpacing(8)
        self.icon = icon = QLabel()
        icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_drag(False)
        title = QLabel("Перетащите архивы или папки сюда")
        title.setObjectName("DropTitle")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hint = QLabel("zip · rar · 7z · tar или распакованные папки\nс плагинами и скриптами After Effects")
        hint.setObjectName("DropHint")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        browse = QPushButton("Выбрать файлы…")
        browse.clicked.connect(on_browse)
        folder = QPushButton("Выбрать папку…")
        folder.clicked.connect(on_browse_folder)
        buttons = QHBoxLayout()
        buttons.addWidget(browse)
        buttons.addWidget(folder)
        lay.addWidget(icon)
        lay.addWidget(title)
        lay.addWidget(hint)
        lay.addSpacing(6)
        lay.addLayout(buttons)

    def set_drag(self, on):
        self.icon.setPixmap(line_pixmap("import", 44, C["blue"] if on else "#8c8c8c", 1.6))
        self.setProperty("drag", on)
        repolish(self)


def no_drops(w):
    """Дочерние виджеты не перехватывают перетаскивание — его ловит окно целиком."""
    w.setAcceptDrops(False)
    if hasattr(w, "viewport"):
        w.viewport().setAcceptDrops(False)


# ---------------------------------------------------------------- main window

class _SnapshotFeed:
    """The history worker receives this plain callable, never a QWidget or a locator."""
    _blank = inventory.InventorySnapshot("not-scanned", (), (), (), (), (), True)
    def __init__(self):
        self._lock = threading.Lock()
        self._latest = self._blank

    def publish(self, snapshot):
        with self._lock:
            self._latest = snapshot if snapshot is not None else self._blank

    def get(self):
        with self._lock:
            return self._latest


def _journal_location(path):
    # Local display data only; never interpret a label as a path or a command.
    return "".join(ch if ch.isprintable() else f"\\u{ord(ch):04x}" for ch in str(path))


class _InventoryContextMenu(QMenu):
    blockedDeleteRequested = Signal()

    def mouseReleaseEvent(self, event):
        action = self.actionAt(event.position().toPoint())
        if (event.button() == Qt.MouseButton.LeftButton and action is not None
                and action.objectName() == "InventoryContextDelete" and not action.isEnabled()):
            # A disabled action remains disabled. Report the explicit click only.
            self.blockedDeleteRequested.emit()
        super().mouseReleaseEvent(event)


class _WorkspaceInventory(ui_inventory.InventoryPane):
    # GUI-thread signal only. Never publish from the provider thread, where
    # a cancelled generation might subsequently finish after a host change.
    accepted = Signal(object)
    removalLog = Signal(str, str)
    host_hint = ""

    def selected_removal_paths(self):
        rows = [self._leaves[key][1] for key in self._selected if key in self._leaves]
        names = sorted(_journal_location(row.location) for row in rows)
        lines = names[:64]
        if len(names) > 64:
            lines.append(f"Ещё объектов: {len(names)-64}.")
        return "\n".join(lines) or "(нет текущего выбора)"

    def _preview_note(self, kind, paths, report=None, *, cancelled=False):
        scope = "Проверка выбранных файлов" if kind == "artifact" else "Проверка зарегистрированного продукта"
        if cancelled:
            self.removalLog.emit("warn", f"{scope}: отменена, выбор или список изменился. Удаление не запускалось.\n{paths}")
        elif type(report) is not ui_preview.Report:
            self.removalLog.emit("warn", f"{scope}: не удалось получить проверенный предпросмотр. Удаление не запускалось.\n{paths}")
        elif report.blocker:
            self.removalLog.emit("warn", f"{scope}: {str(report.blocker)[:1000]} Только предпросмотр; удаление не запускалось.\n{paths}")
        else:
            excluded = [str(x.text)[:600] for x in report.items if not x.included]
            counts = f"Проверено: {len(report.items)}, не подтверждено: {len(excluded)}."
            detail = "\n".join(excluded[:8])
            if len(excluded) > 8:
                detail += f"\nЕщё неподтверждённых объектов: {len(excluded)-8}."
            self.removalLog.emit("warn" if excluded else "info", f"{scope}: {counts} Только предпросмотр; удаление не запускалось.\n{paths}"
                                 + ("\nПричины:\n"+detail if detail else ""))

    def _request_preview(self, kind):
        request, expected = self._pending_menu.get(kind, (None, None))
        native = self._native_factory is not None
        scope = "Проверка файлов" if kind == "artifact" else "Проверка продукта"
        if request is None or request != self._preview_request(kind):
            self.removalLog.emit("warn", f"{scope}: выбор изменился или запрос недоступен; исходный список недоступен. Удаление не запускалось.")
            return super()._request_preview(kind)
        if native and (expected is not self._native_factory or self._saved_snapshot is None):
            self.removalLog.emit("warn", f"{scope}: список или источник изменился; исходный список недоступен. Удаление не запускалось.")
            return super()._request_preview(kind)
        if not native and expected != getattr(self._preview_provider, "context", None):
            self.removalLog.emit("warn", f"{scope}: источник изменился; исходный список недоступен. Удаление не запускалось.")
            return super()._request_preview(kind)
        paths = self.selected_removal_paths()
        rows = [self._leaves[key][1] for key in self._selected if key in self._leaves]
        reason = ""
        if self._aex_prepare is None and any(row.kind == "aex" for row in rows):
            reason = " Для выбранных AEX в Pi нет проверенного способа удаления."
        self.removalLog.emit("info", f"{scope}: запрошен только предпросмотр.{reason} Удаление не запускалось.\n{paths}")
        if native:
            self._journal_preview = (request, paths)
        super()._request_preview(kind)
        if not native:
            report = self.last_preview
            self._preview_note(kind, paths, report if type(report) is ui_preview.Report and report.request == request else None)
        elif not self._native_jobs and self._native_pending is None:
            self._journal_preview = None
            self._preview_note(kind, paths)

    def _cancel_native(self):
        pending = getattr(self, "_journal_preview", None)
        self._journal_preview = None
        super()._cancel_native()
        if pending is not None:
            request, paths = pending
            self._preview_note(request.kind, paths, cancelled=True)

    def _collect_native(self):
        super()._collect_native()
        pending = getattr(self, "_journal_preview", None)
        if pending is None:
            return
        request, paths = pending
        report = self.last_preview
        if type(report) is ui_preview.Report and report.request == request:
            self._journal_preview = None
            self._preview_note(request.kind, paths, report)
        elif (request.view not in self._native_jobs
              and (self._native_pending is None or self._native_pending[1] != request)):
            self._journal_preview = None
            self._preview_note(request.kind, paths)

    def invalidate(self):
        self.host_hint = ""
        super().invalidate()
        self.accepted.emit(None)

    def show_snapshot(self, snapshot):
        super().show_snapshot(snapshot)
        if not snapshot.cancelled:
            self.accepted.emit(snapshot)

    def _cancel_saved(self):
        super()._cancel_saved()
        if self.host_hint:
            self.saved_status.setText(self.host_hint)
            self.saved_status.show()


def _history_sqlite_ready():
    import sqlite3
    return all(callable(getattr(sqlite3.Connection, name, None))
               for name in ("serialize", "deserialize", "setlimit"))


def _sandbox_directory(value):
    """Validate an explicit GUI sandbox; invalid input must never mean production."""
    if not isinstance(value, (str, Path)):
        raise ValueError("--sandbox requires a local directory")
    name = str(value)
    if not name.strip() or name.startswith("-") or any(ord(c) < 32 for c in name):
        raise ValueError("--sandbox requires a local directory")
    path = Path(name)
    if not path.name or ".." in path.parts:
        raise ValueError("--sandbox requires a named directory")
    if os.name == "nt":
        # Reject UNC/device roots before any filesystem lookup. Drive-relative
        # and root-relative spellings implicitly depend on the process drive.
        if (path.drive.startswith("\\\\") or (path.drive or path.root) and not path.is_absolute()):
            raise ValueError("--sandbox requires a local directory")
        parts = path.parts[1:] if path.anchor else path.parts
        if any(Path(part).is_reserved() or part.endswith((" ", "."))
               or any(c in '<>:"|?*' for c in part) for part in parts):
            raise ValueError("--sandbox requires a valid directory name")
    path = path.absolute()
    try:
        # A new fixture directory is allowed; an existing file is not. Never
        # create directories just to parse the command line.
        if path.exists() and not path.is_dir():
            raise ValueError("--sandbox is not a directory")
    except OSError as exc:
        raise ValueError("--sandbox directory is unavailable") from exc
    return str(path)


class MainWindow(QMainWindow):
    def __init__(self, paths, sandbox=None, *, inventory_provider=None, history_sources=None,
                 aex_catalog_fixture=None, aex_catalog_root=None):
        if aex_catalog_fixture is not None or aex_catalog_root is not None:
            from . import ui_aex_catalog as K
            if (type(aex_catalog_fixture) is not K.FixturePort or not callable(inventory_provider)
                    or type(aex_catalog_root) is not type(Path()) or not aex_catalog_root.is_absolute()):
                raise TypeError("explicit isolated catalog fixture and scope required")
        if sandbox is not None:
            sandbox = _sandbox_directory(sandbox)
        super().__init__()
        self.sandbox = sandbox
        self.settings = QSettings("vvvkt", "AE Plugin Installer")
        self.entries: dict[int, Entry] = {}
        self.next_id = 1
        self.session: InstallSession | None = None
        self.session_ids: list[int] = []
        self.pool = QThreadPool()
        self.pool.setMaxThreadCount(2)
        self._tasks = set()

        self.setWindowTitle(APP_NAME + (" — песочница" if sandbox else ""))
        self.setWindowIcon(make_icon())
        self.resize(1180, 760)
        self.setMinimumSize(860, 560)
        self.setAcceptDrops(True)

        central = QWidget()
        central.setObjectName("Central")
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._build_topbar())

        work = QWidget()
        wl = QVBoxLayout(work)
        wl.setContentsMargins(4, 4, 4, 4)
        vsplit = QSplitter(Qt.Orientation.Vertical)
        vsplit.setHandleWidth(4)
        hsplit = QSplitter(Qt.Orientation.Horizontal)
        hsplit.setHandleWidth(4)
        hsplit.addWidget(self._build_archives_panel())
        hsplit.addWidget(self._build_plan_panel())
        hsplit.setSizes([420, 760])
        self.workspace_tabs = QTabWidget()
        self.workspace_tabs.setObjectName("WorkspaceTabs")
        self.workspace_tabs.setStyleSheet(ui_inventory.STYLES)
        self.workspace_tabs.addTab(hsplit, "Установка")
        # A supplied source is an isolated/test workspace: never silently add
        # real profile readers next to it, even when the caller supplied no sandbox.
        original_inventory, original_history = inventory_provider, history_sources
        live = (sys.platform == "win32" and sandbox is None and
                inventory_provider is None and history_sources is None)
        self._snapshot_feed = _SnapshotFeed()
        self._display_host_id = None
        display_provider = native_preview = None
        self._install_audit = None
        self._requested_history = False
        no_sqlite = False
        if live:
            from .removal_impact import PreparedImpact
            native_preview = PreparedImpact  # reusable class; no I/O until explicit preview
            from .native_ae_scope import open_registered_display, registered_host_id
            display_provider, self._display_host_id = open_registered_display, registered_host_id
            # Neither constructing the store nor connecting signals opens a DB or reads a log.
            if _history_sqlite_ready():
                self._install_audit = _InstallAuditGate()
                self.destroyed.connect(self._install_audit.retire)
                QApplication.instance().aboutToQuit.connect(self._retire_install_audit)
                from .native_user_import import current_user_history
                tmp_sources = current_user_history().readers(self._snapshot_feed.get)
                history_sources = replace(tmp_sources, import_slot=ui_history.NativeTxtImporter())
            else:
                no_sqlite = True
        elif history_sources is not None:
            # Injected workspaces may share pure readers and the fixture writer.
            # Only the fixed production path above may attach a native writer.
            if type(history_sources) is not ui_history.HistorySources:
                raise TypeError("expected HistorySources")
            if type(history_sources.import_slot) is not ui_history.FixtureTxtImporter:
                history_sources = replace(history_sources, import_slot=None)
        if inventory_provider is None and live:
            def inventory_provider(cancelled):
                return inventory.scan(inventory.windows_roots(), cancelled=cancelled)
        self.inventory_pane = _WorkspaceInventory(inventory_provider, saved_display_provider=display_provider,
                                                  native_preview_factory=native_preview)
        self.workspace_tabs.addTab(self.inventory_pane, "Установлено")
        self.history_pane = ui_history.HistoryPane(history_sources, open_old_txt=self.open_log_file)
        self._cep_actions = None
        self._key_actions = None
        self._registered_picker = None
        self._origin_panel = None
        self._aex_ctrl = self._aex_context = self._aex_panel = None
        self._aex_closing = self._aex_expiring = self._aex_reconcile_pending = False
        self._aex_sent_generation = None
        ordinary = live and not core.is_admin()
        self._single_dialog = None
        self._private_aex = None
        self._machine_catalog = None
        if ordinary and getattr(sys, "frozen", False):
            from . import single_aex, private_aex, machine_catalog
            self._private_aex = private_aex.enrolled()
            if self._private_aex is None:
                self._machine_catalog = machine_catalog.bundled()
            if self._private_aex or self._machine_catalog:
                programs = self.inventory_pane.registered_programs
                layout = programs.parentWidget().layout()
                receipts = QPushButton("Карантин…" if self._machine_catalog else
                                       "Вернуть CEP…" if self._private_aex.panel else "Вернуть AEX…")
                receipts.clicked.connect(lambda: self._private_open("receipts", self._private_claim("receipts")))
                layout.insertWidget(layout.indexOf(programs), receipts)
            if not self._machine_catalog and single_aex.installed():
                programs = self.inventory_pane.registered_programs
                layout = programs.parentWidget().layout()
                qa = QPushButton("Системный тест AEX…")
                qa.setToolTip("Изолированный маркер Pi в Program Files. Без изменений в Adobe.")
                qa.clicked.connect(self._open_single_test)
                layout.insertWidget(layout.indexOf(programs), qa)
        if ordinary and not no_sqlite:
            from .ui_install_origin import FILTER_TIP, OriginPanel
            p = self.inventory_pane
            self._origin_panel = OriginPanel.for_window(parent=p, context=lambda:(p._saved_snapshot, p._saved_host),
                sandbox=sandbox, supplied_inventory_provider=original_inventory, supplied_history_sources=original_history)
            p.bind_origin(self._origin_panel, self._origin_wanted_host, FILTER_TIP)
        else:
            self.inventory_pane.mark_origin_unavailable()
        if ordinary:
            from .ui_cep_mutation import CepActions, selected_cep
            p = self.inventory_pane
            self._cep_actions = CepActions(self, current_selection=self._current_cep_selection)
            p.bind_native_entries(selected_cep, self._open_selected_cep, self._open_registered_picker)
            self.history_pane.bind_cep_history(self._open_cep_history)
            self._cep_actions.refreshNeeded.connect(self._cep_result_changed)
            self._cep_actions.outcome.connect(self._log_cep_outcome)
            self.workspace_tabs.currentChanged.connect(p.expire_cep_context)
            from .ui_ae_key_mutation import SavedKeyActions, selected_key
            from .saved_effect_key_preview import _choose as observed_key
            self._key_actions = SavedKeyActions(self, current_selection=self._current_saved_key)
            p.bind_saved_actions(selected_key, observed_key, self._open_saved_key)
            self.workspace_tabs.currentChanged.connect(p.expire_key_context)
            self.history_pane.bind_key_history(self._open_saved_history)
            self._key_actions.outcome.connect(lambda note: self.log("info", note))
            self._key_actions.refreshNeeded.connect(self._saved_key_changed)
        if aex_catalog_fixture is not None:
            self._bind_catalog_fixture(aex_catalog_fixture, aex_catalog_root)
        elif self._machine_catalog is not None:
            self.inventory_pane.bind_aex_catalog(self._private_claim, self._private_open, private=True, machine=True)
        elif self._private_aex is not None:
            self.inventory_pane.bind_aex_catalog(self._private_claim, self._private_open, private=True,
                                                 panel_profile=self._private_aex.panel)
        elif ordinary:
            # Expose an honest unavailable action, not an implied native provider.
            self.inventory_pane.bind_aex_catalog()
        self.history_pane.reload.clicked.connect(self._mark_history_requested)
        if no_sqlite:
            self.history_pane.status.setText("В этой сборке Python не хватает функций SQLite для истории. "
                                            "Список плагинов и старый TXT по-прежнему доступны.")
        self._inventory_menu_epoch = 0
        self.updates = None
        self._manual_aex = None
        self._inventory_popup = None
        self.inventory_pane.contextMenuRequested.connect(self._show_inventory_context_menu)
        for signal in (self.inventory_pane.aexContextChanged, self.workspace_tabs.currentChanged,
                       self.inventory_pane.tree.itemExpanded, self.inventory_pane.tree.itemCollapsed,
                       self.inventory_pane.tree.bulk_structure_changed, self.ae_combo.currentIndexChanged):
            signal.connect(self._expire_inventory_menu)
        self.inventory_pane.accepted.connect(self._accepted_inventory)
        self.workspace_tabs.addTab(self.history_pane, "История")
        vsplit.addWidget(self.workspace_tabs)
        vsplit.addWidget(self._build_log_panel())
        self.inventory_pane.removalLog.connect(self.log)
        vsplit.setSizes([520, 200])
        wl.addWidget(vsplit)
        root.addWidget(work, 1)
        root.addWidget(self._build_statusbar())

        self.panels = [self.archives_panel, self.plan_panel, self.log_panel]
        QApplication.instance().focusChanged.connect(self._on_focus)
        dark_title_bar(self)
        self._refresh_buttons()
        self.render_plan()
        self.add_paths(paths)

    # ---------- layout

    def _build_topbar(self):
        bar = QWidget()
        bar.setObjectName("TopBar")
        bar.setFixedHeight(44)
        h = QHBoxLayout(bar)
        h.setContentsMargins(12, 0, 12, 0)
        h.setSpacing(10)
        logo = QLabel()
        logo.setPixmap(make_logo_pixmap(28))
        title = QLabel("Plugin Installer")
        title.setObjectName("AppTitle")
        sub = QLabel("для After Effects")
        sub.setObjectName("AppSub")
        h.addWidget(logo)
        h.addWidget(title)
        h.addWidget(sub)
        h.addStretch()
        lbl = QLabel("Версия After Effects:")
        lbl.setObjectName("AppSub")
        self.ae_combo = QComboBox()
        self.ae_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.ae_combo.currentIndexChanged.connect(self._on_ae_changed)
        self.btn_ae_folder = QPushButton("Папка…")
        self.btn_ae_folder.setToolTip("Указать папку After Effects вручную или вернуть автопоиск")
        menu = QMenu(self.btn_ae_folder)
        menu.addAction("Выбрать папку After Effects…", self._browse_ae_folder)
        self.ae_auto_action = menu.addAction("Вернуть автопоиск", self._reset_ae_folder)
        self.btn_ae_folder.setMenu(menu)
        self._refresh_ae_combo()

        # OFX-версии плагинов (Resolve, Vegas, Nuke…): по умолчанию — если такие программы есть
        self.ofx_box = QCheckBox("OFX-плагины")
        self.ofx_box.setToolTip("Ставить и OFX-версии плагинов — для DaVinci Resolve, Vegas, Nuke и др.\n"
                                f"Папка: {core.OFX_DIR}")
        self.ofx_box.setChecked(self.settings.value("install_ofx", core.ofx_hosts_installed(), type=bool))
        self.ofx_box.toggled.connect(self._on_ofx_toggled)
        h.addWidget(self.ofx_box)
        h.addSpacing(14)
        h.addWidget(lbl)
        h.addWidget(self.ae_combo)
        h.addWidget(self.btn_ae_folder)
        return bar

    def _refresh_ae_combo(self):
        saved = self.settings.value("ae_folder", "", type=str)
        custom = core.ae_install_root(Path(saved)) if saved else None
        self._manual_ae_scope = custom is not None
        with QSignalBlocker(self.ae_combo):
            self.ae_combo.clear()
            if custom:
                self.ae_combo.addItem(f"Вручную: {custom.name}", [str(custom)])
            else:
                found = core.find_ae_installs()
                for p in reversed(found):
                    self.ae_combo.addItem(p.name.replace("Adobe ", ""), [str(p)])
                if len(found) > 1:
                    self.ae_combo.addItem("Во все версии", [str(p) for p in found])
                if not found:
                    self.ae_combo.addItem("After Effects не найден", [])
        self.ae_auto_action.setEnabled(bool(saved))
        self._update_ae_tooltip()
        self._reset_inventory_host()  # QSignalBlocker suppressed currentIndexChanged above

    def _reset_inventory_host(self):
        pane = getattr(self, "inventory_pane", None)
        if pane is not None:
            pane.invalidate()

    def _origin_wanted_host(self):
        roots = self.ae_roots()
        if self._manual_ae_scope or len(roots) != 1 or self._display_host_id is None:
            return None
        return self._display_host_id(roots[0])

    def _accepted_inventory(self, snapshot):
        self._snapshot_feed.publish(snapshot)
        self.history_pane.workspace_revision(snapshot.revision if snapshot is not None else None)
        pane = self.inventory_pane
        if snapshot is None or self._display_host_id is None:
            pane.set_saved_host(None)
            return
        roots = self.ae_roots()
        matches = [h for h in snapshot.ae_hosts if len(roots) == 1 and h == roots[0]]
        host = None
        if self._manual_ae_scope:
            hint = "Для вручную выбранной папки флаги недоступны. Верните автопоиск AE."
        elif len(roots) != 1:
            hint = "Для чтения флагов выберите одну версию After Effects."
        elif len(matches) != 1:
            hint = "Выбранная установка AE не подтверждена при сканировании."
        else:
            hint = ""
            # The GUI merely correlates a row. W0c rechecks the OS registration,
            # exact edition/build, current profile and native handles on the worker.
            host = self._display_host_id(matches[0])
        pane.host_hint = hint
        pane.set_saved_host(host)
        if hint or snapshot.entries:
            pane.saved_status.setText(hint or "Выберите AEX или нажмите «Обновить», чтобы прочитать флаги видимых строк.")
            pane.saved_status.show()

    def _update_ae_tooltip(self):
        self.ae_combo.setToolTip("\n".join(str(p) for p in self.ae_roots()))

    def _on_ae_changed(self):
        self._update_ae_tooltip()
        self._reset_inventory_host()
        self.render_plan()

    def _browse_ae_folder(self):
        roots = self.ae_roots()
        picked = QFileDialog.getExistingDirectory(self, "Выберите папку After Effects",
                                                   str(roots[0]) if roots else "")
        if not picked:
            return
        root = core.ae_install_root(Path(picked))
        if root is None:
            self.message_box("After Effects не найден",
                             "Выберите папку установки After Effects или её подпапку Support Files "
                             "с файлом AfterFX.exe.", QMessageBox.Icon.Warning)
            return
        self.settings.setValue("ae_folder", str(root))
        self._refresh_ae_combo()
        self.render_plan()

    def _reset_ae_folder(self):
        self.settings.remove("ae_folder")
        self._refresh_ae_combo()
        self.render_plan()

    def hosts(self):
        return set(core.HOSTS) if self.ofx_box.isChecked() else {"ae"}

    def _status_for(self, plan):
        return "ready" if plan.only(self.hosts()).actions else "empty"

    def _on_ofx_toggled(self, on):
        self.settings.setValue("install_ofx", on)
        for e in self.entries.values():
            if e.status in ("ready", "empty"):  # установленные и с ошибками не трогаем
                e.status = self._status_for(e.plan)
                self._update_item(e)
        self.render_plan()

    def _build_archives_panel(self):
        p = self.archives_panel = Panel("Архивы и папки")
        self.count_label = QLabel("")
        self.count_label.setObjectName("AppSub")
        p.header.addWidget(self.count_label)

        self.stack = QStackedWidget()
        zone_wrap = QWidget()
        zl = QVBoxLayout(zone_wrap)
        zl.setContentsMargins(12, 12, 12, 12)
        self.drop_zone = DropZone(self.browse, self.browse_folder)
        zl.addWidget(self.drop_zone)
        self.stack.addWidget(zone_wrap)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Имя", "Статус", "Размер"])
        self.tree.setRootIsDecorated(False)
        self.tree.setIndentation(0)
        self.tree.setUniformRowHeights(True)
        hdr = self.tree.header()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setStretchLastSection(False)
        self.tree.itemSelectionChanged.connect(self.render_plan)
        no_drops(self.tree)
        self.stack.addWidget(self.tree)
        p.body.addWidget(self.stack, 1)

        footer = QWidget()
        footer.setObjectName("PanelFooter")
        f = QHBoxLayout(footer)
        f.setContentsMargins(6, 3, 6, 3)
        f.setSpacing(2)
        # как нижняя панель Project в AE: только значки, подписи — во всплывающих подсказках
        self.btn_add = QPushButton()
        btn_add_folder = QPushButton()
        self.btn_remove = QPushButton()
        self.btn_clear = QPushButton()
        for b, glyph, tip, fn in ((self.btn_add, "add", "Добавить архивы…", self.browse),
                                  (btn_add_folder, "folder", "Добавить распакованную папку…", self.browse_folder),
                                  (self.btn_remove, "trash", "Убрать выбранный элемент", self.remove_selected),
                                  (self.btn_clear, "clear", "Очистить список", self.clear_all)):
            b.setObjectName("Tool")
            b.setIcon(line_icon(glyph))
            b.setToolTip(tip)
            b.clicked.connect(fn)
            f.addWidget(b)
        f.addStretch()
        p.body.addWidget(footer)
        return p

    def _build_plan_panel(self):
        p = self.plan_panel = Panel("План установки")
        self.btn_open = QPushButton("Открыть папку")
        self.btn_open.setObjectName("Flat")
        self.btn_open.setIcon(line_icon("folder"))
        self.btn_open.setToolTip("Открыть файлы для ручной установки в Проводнике.\n"
                                 "Для архивов открывается временная папка.")
        self.btn_open.clicked.connect(self.open_extracted)
        p.header.addWidget(self.btn_open)
        self.plan_view = QTextBrowser()
        self.plan_view.setOpenLinks(False)
        self.plan_view.document().setDocumentMargin(14)
        no_drops(self.plan_view)
        p.body.addWidget(self.plan_view, 1)

        footer = QWidget()
        footer.setObjectName("PanelFooter")
        f = QHBoxLayout(footer)
        f.setContentsMargins(12, 8, 12, 8)
        f.setSpacing(8)
        self.plan_summary = QLabel("")
        self.plan_summary.setObjectName("AppSub")
        f.addWidget(self.plan_summary)
        f.addStretch()
        self.btn_install_all = QPushButton("Установить все")
        self.btn_install_all.clicked.connect(self.install_all)
        self.btn_install = QPushButton("Установить")
        self.btn_install.setObjectName("Primary")
        self.btn_install.clicked.connect(self.install_selected)
        f.addWidget(self.btn_install_all)
        f.addWidget(self.btn_install)
        p.body.addWidget(footer)
        return p

    def _build_log_panel(self):
        p = self.log_panel = Panel("Журнал")
        self.progress = QProgressBar()
        self.progress.setFixedSize(160, 4)
        self.progress.setTextVisible(False)
        self.progress.hide()
        self.progress_label = QLabel("")
        self.progress_label.setObjectName("AppSub")
        p.header.addWidget(self.progress_label)
        p.header.addWidget(self.progress)
        btn = QPushButton("Очистить")
        btn.setObjectName("Flat")
        p.header.addWidget(btn)
        self.log_view = QTextBrowser()
        self.log_view.document().setDocumentMargin(10)
        no_drops(self.log_view)
        btn.clicked.connect(self.log_view.clear)
        p.body.addWidget(self.log_view, 1)
        return p

    def _build_statusbar(self):
        bar = QWidget()
        bar.setObjectName("StatusBar")
        bar.setFixedHeight(24)
        h = QHBoxLayout(bar)
        h.setContentsMargins(12, 0, 6, 0)
        h.setSpacing(18)
        h.addWidget(QLabel(f"Распаковка: {core.extractor_summary()}"))
        if self.sandbox:
            h.addWidget(QLabel(f"Песочница: {self.sandbox}"))
        elif core.is_admin():
            h.addWidget(QLabel("Запущено от администратора — перетаскивание из Проводника "
                               "может не работать, используйте «Добавить»"))
        else:
            h.addWidget(QLabel("Права администратора запрашиваются при установке"))
        h.addStretch()
        log_btn = QPushButton("Журнал установок")
        log_btn.setObjectName("Flat")
        log_btn.clicked.connect(lambda: self.workspace_tabs.setCurrentIndex(2))
        h.addWidget(log_btn)
        return bar

    # ---------- panels highlight / drag & drop

    def _on_focus(self, _old, new):
        for p in self.panels:
            p.set_flag("active", bool(new) and p.isAncestorOf(new))

    def _set_drag(self, on):
        self.archives_panel.set_flag("drag", on and self.stack.currentIndex() == 1)
        self.drop_zone.set_drag(on)

    @staticmethod
    def _local_paths(event):
        md = event.mimeData()
        if not md.hasUrls():
            return []
        return [Path(u.toLocalFile()) for u in md.urls() if u.isLocalFile()]

    def dragEnterEvent(self, e):
        if self._local_paths(e):
            e.acceptProposedAction()
            self._set_drag(True)

    def dragMoveEvent(self, e):
        e.acceptProposedAction()

    def dragLeaveEvent(self, e):
        self._set_drag(False)

    def dropEvent(self, e):
        self._set_drag(False)
        paths = self._local_paths(e)
        if paths:
            self.workspace_tabs.setCurrentIndex(0)
            e.acceptProposedAction()
            self.add_paths(paths)

    # ---------- archives

    def browse(self):
        exts = " ".join(f"*{x}" for x in sorted(core.ARCHIVE_EXT))
        files, _ = QFileDialog.getOpenFileNames(self, "Выберите архивы", "",
                                                f"Архивы ({exts});;Все файлы (*)")
        self.add_paths([Path(f) for f in files])

    def browse_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Выберите распакованную папку плагина")
        if folder:
            self.add_paths([folder], expand_archive_dirs=False)

    def add_paths(self, paths, *, expand_archive_dirs=True):
        known = {e.path for e in self.entries.values()}
        for p in paths:
            p = Path(p).resolve()
            found = [p]
            if expand_archive_dirs and p.is_dir():
                try:
                    found = sorted(x for x in p.iterdir() if core.is_archive(x) and x.is_file()) or found
                except OSError as e:
                    self.log("error", f"Не удалось открыть папку {p}: {e}")
                    continue
            for a in found:
                is_folder = a.is_dir()
                if not is_folder and not (core.is_archive(a) and a.is_file()):
                    self.log("warn", f"Не архив и не папка, пропускаю: {a.name}")
                    continue
                if a in known:
                    continue
                known.add(a)
                e = Entry(self.next_id, a, is_folder=is_folder)
                self.next_id += 1
                self.entries[e.id] = e
                item = QTreeWidgetItem([a.name, "", "" if is_folder else self._size(a)])
                if is_folder:
                    item.setIcon(0, line_icon("folder"))
                item.setData(0, Qt.ItemDataRole.UserRole, e.id)
                item.setToolTip(0, str(a))
                self.tree.addTopLevelItem(item)
                if self.tree.currentItem() is None:
                    self.tree.setCurrentItem(item)
                self._start_analyze(e)
        self._sync_list()

    @staticmethod
    def _size(p):
        try:
            mb = p.stat().st_size / 1048576
        except OSError:
            return ""
        return f"{mb:.1f} МБ" if mb >= 0.1 else f"{mb * 1024:.0f} КБ"

    def _start_analyze(self, e: Entry):
        e.status, e.error = "analyzing", ""
        self._update_item(e)
        task = AnalyzeTask(e)
        task.signals.done.connect(self._on_analyzed)
        self._tasks.add(task.signals)
        self.pool.start(task)

    def _on_analyzed(self, entry_id, plan, info):
        self._tasks.discard(self.sender())
        e = self.entries.get(entry_id)
        if e is None:  # элемент убрали из списка во время анализа
            if plan is not None and info:
                shutil.rmtree(info, ignore_errors=True)
            return
        if plan is None:
            if not e.is_folder and ("нужен пароль" in info or "неверный пароль" in info):
                prompt = "Неверный пароль, попробуйте ещё раз:" if "неверный" in info else "Архив защищён паролем:"
                pwd, ok = QInputDialog.getText(self, "Пароль", f"«{e.path.name}»\n{prompt}",
                                               QLineEdit.EchoMode.Password)
                if ok and pwd:
                    e.password = pwd
                    self._start_analyze(e)
                    return
            e.status, e.error = "error", info
            self.log("error", f"{e.path.name}: не удалось подготовить к установке — {info}")
        else:
            e.plan, e.tmp = plan, Path(info) if info else None
            e.status = self._status_for(plan)
        self._update_item(e)
        self._refresh_buttons()
        if self._current() is e:
            self.render_plan()

    def _item_for(self, entry_id):
        for i in range(self.tree.topLevelItemCount()):
            it = self.tree.topLevelItem(i)
            if it.data(0, Qt.ItemDataRole.UserRole) == entry_id:
                return it
        return None

    def _update_item(self, e: Entry):
        it = self._item_for(e.id)
        if it is None:
            return
        label, color = STATUS[e.status]
        it.setText(1, label)
        it.setIcon(1, dot_icon(color))
        it.setForeground(1, QColor(color if e.status != "ready" else C["text"]))
        it.setToolTip(1, e.error or label)

    def _current(self):
        it = self.tree.currentItem()
        return self.entries.get(it.data(0, Qt.ItemDataRole.UserRole)) if it else None

    def _drop_entry(self, e: Entry):
        if e.tmp:
            shutil.rmtree(e.tmp, ignore_errors=True)
        self.entries.pop(e.id, None)
        it = self._item_for(e.id)
        if it:
            self.tree.takeTopLevelItem(self.tree.indexOfTopLevelItem(it))

    def remove_selected(self):
        e = self._current()
        if e and e.id not in self.session_ids:
            self._drop_entry(e)
            self._sync_list()

    def clear_all(self):
        for e in list(self.entries.values()):
            if e.id not in self.session_ids:
                self._drop_entry(e)
        self._sync_list()

    def _sync_list(self):
        n = len(self.entries)
        self.stack.setCurrentIndex(1 if n else 0)
        self.count_label.setText(f"{n}" if n else "")
        self._refresh_buttons()
        self.render_plan()

    def _refresh_buttons(self):
        busy = self.session is not None
        cur = self._current()
        self.ae_combo.setEnabled(not busy and bool(self.ae_combo.currentData()))
        self.btn_ae_folder.setEnabled(not busy)
        self.btn_install.setEnabled(not busy and cur is not None and cur.status in INSTALLABLE)
        self.btn_install_all.setEnabled(not busy and any(e.status == "ready" for e in self.entries.values()))
        self.btn_remove.setEnabled(not busy and cur is not None)
        self.btn_clear.setEnabled(not busy and bool(self.entries))
        self.btn_open.setEnabled(cur is not None and cur.plan is not None and cur.plan.root.is_dir())

    def ae_roots(self):
        return [Path(p) for p in (self.ae_combo.currentData() or [])]

    # ---------- plan view

    def render_plan(self):
        self._refresh_buttons()
        e = self._current()
        H = html.escape
        if e is None:
            self.plan_summary.setText("")
            self.plan_view.setHtml(
                f"<div style='color:{C['dim']}; margin-top:40px' align='center'>"
                "Выберите архив или папку слева, чтобы увидеть план установки.</div>")
            return
        out = [f"<div style='font-size:12pt; font-weight:600; color:{C['bright']}'>{H(e.path.name)}</div>"]
        if e.status == "analyzing":
            text = "Анализ папки и разбор инструкции…" if e.is_folder else "Распаковка архива и разбор инструкции…"
            out.append(f"<p style='color:{C['dim']}'>{text}</p>")
            self.plan_summary.setText("")
            self.plan_view.setHtml("".join(out))
            return
        if e.status == "error":
            out.append(f"<p style='color:{C['red']}'>Не удалось подготовить к установке: {H(e.error)}</p>")
            self.plan_summary.setText("")
            self.plan_view.setHtml("".join(out))
            return

        plan = e.plan
        roots = self.ae_roots()
        hosts = self.hosts()
        if len(plan.instructions) == 1:
            rel = plan.instruction.relative_to(plan.root)
            out.append(f"<div style='color:{C['dim']}'>Инструкция: {H(str(rel))}</div>")
        elif plan.instructions:
            out.append(f"<div style='color:{C['dim']}'>Инструкций: {len(plan.instructions)} — "
                       "у каждой свой раздел</div>")
        for w in plan.warnings:
            out.append(f"<div style='color:{C['yellow']}; margin-top:4px'>⚠ {H(w)}</div>")

        active = plan.only(hosts)
        n_actions = len(active.actions)
        n_manual = sum(1 for s in active.steps if not s.actions and s.text)
        n_skipped = len(plan.actions) - n_actions
        section = object()
        for step in plan.steps:
            off = step.host not in hosts
            if len(plan.instructions) > 1 and step.source != section:
                section = step.source
                rel = step.source.relative_to(plan.root) if step.source else "по типу файлов"
                out.append(f"<div style='margin-top:16px; color:{C['bright']}; font-weight:600'>"
                           f"{HOST_TITLES[step.host]} <span style='color:{C['dim']}; font-weight:normal'>"
                           f"— {H(str(rel))}</span></div>")
            cells = []
            label = (f"ШАГ {step.num}" if step.num is not None
                     else "ИНСТРУКЦИЯ" if step.text else "ПО ТИПУ ФАЙЛОВ")
            if step.host == "ofx":
                label = "OFX · " + label
            cells.append(f"<div style='color:{C['dim'] if off else C['hot']}; font-size:8pt; "
                         f"font-weight:600'>{label}</div>")
            if off and (step.actions or step.text):
                cells.append(f"<div style='color:{C['yellow']}; margin-top:4px'>OFX-плагины выключены — "
                             "этот шаг не выполняется (галочка «OFX-плагины» вверху)</div>")
            if step.text:
                text = "<br>".join(H(l) for l in step.text.splitlines() if l.strip())
                cells.append(f"<div style='color:{'#6f6f6f' if off else '#9d9d9d'}; margin-top:4px'>{text}</div>")
            for a in step.actions:
                cells.append(self._action_html(a, roots))
            if not step.actions and step.text and not off:
                cells.append(f"<div style='color:{C['yellow']}; margin-top:8px'>✋ Этот шаг нужно сделать вручную</div>")
            out.append("<table width='100%' cellspacing='0' cellpadding='10' "
                       f"style='margin-top:10px; background:{'#212121' if off else '#272727'}'>"
                       f"<tr><td>{''.join(cells)}</td></tr></table>")
        self.plan_view.setHtml("".join(out))
        self.plan_view.verticalScrollBar().setValue(0)
        parts = [plural(n_actions, "действие", "действия", "действий") if n_actions else "нет действий"]
        if n_manual:
            parts.append(plural(n_manual, "ручной шаг", "ручных шага", "ручных шагов"))
        if n_skipped:
            parts.append(f"OFX выключен: {n_skipped} пропуск.")
        self.plan_summary.setText(" · ".join(parts))

    def _action_html(self, a, roots):
        H = html.escape
        icon = {"run": "⚙", "reg": "⛭"}.get(a.kind, "▶")
        color = C["yellow"] if a.kind in ("run", "reg") else C["green"]
        lines = [f"<div style='margin-top:9px'><span style='color:{color}'>{icon}</span>&nbsp; "
                 f"{H(core.action_verb(a))} <b style='color:{C['bright']}'>{H(a.item.name)}</b></div>"]
        if a.kind == "reg":
            body = H(core.read_text(a.item).strip())
            lines.append(f"<pre style='color:{C['dim']}; font-size:8pt; margin-left:18px'>{body}</pre>")
        elif a.kind == "run":
            lines.append(f"<div style='color:{C['dim']}; margin-left:18px'>откроется окно установщика — "
                         "пройдите его до конца, следуя тексту шага</div>")
        else:
            targets = core.action_targets(a, roots)
            if not targets:
                lines.append(f"<div style='color:{C['red']}; margin-left:18px'>→ After Effects не найден</div>")
            for t, exists, odd, missing in targets:
                note = ""
                if a.dest.guessed:
                    note += f" <span style='color:{C['dim']}'>(по типу файла)</span>"
                if exists:
                    what = "файлы будут перезаписаны" if a.item.is_dir() else "будет заменён"
                    note += f" <span style='color:{C['yellow']}'>уже есть — {what}</span>"
                if missing:
                    note += f" <span style='color:{C['yellow']}'>папки нет — будет создана</span>"
                if odd:
                    note += f" <span style='color:{C['red']}'>⚠ папка не похожа на папку Adobe</span>"
                lines.append(f"<div style='margin-left:18px'><span style='color:{C['dim']}'>→</span> "
                             f"<span style='color:{C['hot']}'>{H(str(t))}</span>{note}</div>")
        return "".join(lines)

    # ---------- log

    def log(self, kind, msg):
        H = html.escape
        colors = {"ok": C["green"], "warn": C["yellow"], "error": C["red"], "info": C["dim"],
                  "step": C["bright"], "head": C["hot"]}
        prefix = {"ok": "✓ ", "error": "✗ ", "warn": "", "info": "", "step": "", "head": ""}.get(kind, "")
        weight = "600" if kind in ("step", "head") else "normal"
        indent = "16px" if kind in ("ok", "error", "warn", "info") else "0"
        text = "<br>".join(H(l) for l in msg.splitlines()) or "&nbsp;"
        self.log_view.append(f"<div style='color:{colors.get(kind, C['text'])}; font-weight:{weight}; "
                             f"margin-left:{indent}'>{prefix}{text}</div>")
        sb = self.log_view.verticalScrollBar()
        sb.setValue(sb.maximum())

    def open_extracted(self):
        """Открывает папку в Проводнике и выделяет инструкцию, если она есть."""
        e = self._current()
        if not e or not e.plan or not e.plan.root.is_dir():
            return
        if e.plan.instruction and e.plan.instruction.exists():
            subprocess.Popen(["explorer", "/select,", str(e.plan.instruction)])
            return
        folder = e.plan.root
        # пропускаем обёртки вида Plugin_v1\Plugin_v1\ — папки, где лежит только одна папка
        if e.tmp:
            while True:
                children = list(folder.iterdir())
                if len(children) != 1 or not children[0].is_dir():
                    break
                folder = children[0]
        os.startfile(folder)

    def open_log_file(self):
        f = core.LOG_FILE if not self.sandbox else Path(self.sandbox) / "install_log.txt"
        if f.exists():
            os.startfile(f)
        else:
            self.log("info", f"Журнал установок пока пуст ({f})")

    # ---------- install

    def install_selected(self):
        e = self._current()
        if e and e.status in INSTALLABLE:
            self.start_install([e])

    def install_all(self):
        self.start_install([e for e in self.entries.values() if e.status == "ready"])

    def start_install(self, entries):
        hosts = self.hosts()
        # без включённых OFX-плагинов OFX-часть плана в установку не уходит
        entries = [e for e in entries if e.plan and e.plan.only(hosts).actions]
        if (self.session or not entries or
                self._cep_actions is not None and self._cep_actions.dialog is not None):
            return
        if self._aex_ctrl is not None:
            from . import ui_aex_catalog as K
            if self._aex_ctrl.phase is K.Phase.SENT:
                return
            self._expire_catalog()
        plans = [e.plan.only(hosts) for e in entries]
        roots = self.ae_roots()
        if any(a.dest and a.dest.kind == "ae" for p in plans for a in p.actions):
            if not roots or any(core.ae_install_root(root) is None for root in roots):
                self.message_box("After Effects не найден",
                                 "Для установки части файлов укажите действующую папку After Effects "
                                 "через «Папка…» вверху окна.", QMessageBox.Icon.Warning)
                return
        if not self.sandbox and core.ae_running():
            if not self.ask_box("After Effects запущен",
                                "After Effects сейчас открыт. Занятые им файлы не заменятся, а новые плагины "
                                "появятся только после перезапуска AE.\n\nВсё равно установить?",
                                yes="Установить", no="Отмена", default_yes=False):
                return
        elevate = not self.sandbox and not core.is_admin()
        self.session_ids = [e.id for e in entries]
        for e in entries:
            e.status = "waiting"
            self._update_item(e)
        self.progress.setRange(0, len(entries))
        self.progress.setValue(0)
        self.progress.show()
        self.progress_label.setText(f"0 / {len(entries)}")
        if elevate:
            self.log("info", "Запрашиваю права администратора…")

        s = self.session = InstallSession([p.to_dict() for p in plans], [str(r) for r in roots],
                                          self.sandbox, elevate)
        s._extracted_roots = tuple(e.tmp if not e.is_folder else None for e in entries)
        s._install_audit = self._install_audit
        s.message.connect(self._on_message)
        s.archive_started.connect(self._on_archive_started)
        s.archive_finished.connect(self._on_archive_finished)
        s.request.connect(self._on_request)
        s.completed.connect(self._on_completed)
        self._refresh_buttons()
        s.start()

    def _bind_catalog_fixture(self, fixture, root):
        from . import ui_aex_catalog as K
        p = self.inventory_pane
        window = self
        class Current(K.PaneContext):
            def context(self):
                if (window._aex_closing or window._aex_reconcile_pending or p.running or window.workspace_tabs.currentWidget() is not p
                    or window._cep_actions is not None and window._cep_actions.dialog is not None
                    or window._registered_picker is not None):
                    return None
                return super().context()
        context = Current(self, p, self.workspace_tabs, self.ae_combo, str(root))
        self._aex_context = context
        self._aex_ctrl = K.Controller(context, fixture, self)
        panel = self._aex_panel = K.ReviewPanel(self._aex_ctrl)
        self._aex_visual_text = (panel.body.text(), panel.path.text())
        panel.body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse |
                                            Qt.TextInteractionFlag.TextSelectableByKeyboard)
        self._aex_fit_timer = QTimer(self)
        self._aex_fit_timer.setSingleShot(True)
        self._aex_fit_timer.timeout.connect(self._fit_catalog_labels)
        panel.body.installEventFilter(self)
        panel.path.installEventFilter(self)
        p.bind_aex_catalog(self._catalog_claim, self._open_catalog, panel)
        self._aex_ctrl.changed.connect(self._catalog_state_changed)
        # Reconciliation can be signaled synchronously while a tree/filter is
        # rendering. Do not invalidate the inventory within that stack frame.
        self._aex_ctrl.refreshNeeded.connect(self._catalog_result_changed, Qt.ConnectionType.QueuedConnection)
        p.aexContextChanged.connect(self._expire_catalog)
        for signal in (self.workspace_tabs.currentChanged, self.ae_combo.currentIndexChanged,
                       p.tree.itemExpanded, p.tree.itemCollapsed, p.tree.bulk_structure_changed):
            signal.connect(self._expire_catalog)

    def _catalog_claim(self, mode):
        from . import ui_aex_catalog as K
        c = self._aex_ctrl
        if (c is None or self._aex_closing or self._aex_reconcile_pending or c.phase not in
                (K.Phase.IDLE, K.Phase.UNCERTAIN, K.Phase.INSPECTED, K.Phase.DONE)):
            return None
        if mode == "put":
            if c.ledger.pending is not None:
                return None
            selection = self._aex_context()
            context = self._aex_context.context()
            return (context, selection, c.ledger.generation) if context is not None and selection is not None else None
        if mode == "receipts" and (c.ledger.pending is None or c.ledger.uncertain):
            context = self._aex_context.context()
            return (context, None, c.ledger.generation) if context is not None else None
        return None

    def _open_catalog(self, mode, claim):
        if claim is None or self._catalog_claim(mode) != claim:
            return
        c = self._aex_ctrl
        accepted = c.preview() if mode == "put" else c.inspect_receipts()
        if accepted:
            self.inventory_pane.show_aex_review(True)

    def _expire_catalog(self, *_):
        if self._aex_ctrl is None or self._aex_closing or self._aex_expiring:
            return
        self._aex_expiring = True
        try:
            self._aex_context.invalidate()
            self.inventory_pane.expire_aex_menu()
            self._aex_ctrl.cancel()
            self.inventory_pane.show_aex_review(False)
            self.inventory_pane._update_preview_actions()
        finally:
            self._aex_expiring = False

    def _catalog_state_changed(self):
        if self._aex_closing:
            return
        from . import ui_aex_catalog as K
        c = self._aex_ctrl
        # ReviewPanel has just rendered the exact frozen offer. Keep the
        # original strings independent of layout-only wrapping. All facts
        # remain selectable, the digest tooltip stays exact, and every effect
        # gets its complete name as a tooltip when a row is narrower.
        body = self._aex_panel.body
        path = self._aex_panel.path
        raw_path = path.toolTip()
        self._aex_visual_text = (body.text(), path.text().splitlines()[0]+"\n"+raw_path if raw_path else "")
        body.setAccessibleName(self._aex_visual_text[0])
        path.setAccessibleName(self._aex_visual_text[1])
        for i in range(self._aex_panel.effects.count()):
            item = self._aex_panel.effects.item(i)
            item.setToolTip(item.text())
        self._fit_catalog_labels()
        self._aex_fit_timer.start(0)
        if c.phase is K.Phase.SENT:
            self._aex_sent_generation = c.ledger.generation
        elif c.phase in (K.Phase.DONE, K.Phase.UNCERTAIN) and self._aex_sent_generation is not None:
            self._aex_sent_generation = None
            self._aex_reconcile_pending = True
        self.inventory_pane._update_preview_actions()

    def _fit_catalog_labels(self):
        if self._aex_closing or self._aex_panel is None:
            return
        self.inventory_pane.fit_aex_review_width()
        for label, raw in zip((self._aex_panel.body, self._aex_panel.path), self._aex_visual_text):
            if not raw:
                label.setMinimumHeight(0)
                continue
            # QLabel's wordWrap alone does not break legal unspaced strings:
            # use the actual, current content width, not a character limit.
            width = label.contentsRect().width() - 2*label.margin() - max(0, label.indent()) - 4
            if width <= 12 or not label.isVisible():
                continue
            font = label.fontMetrics()
            lines = []
            for line in raw.split("\n"):
                part = ""
                for char in line:
                    if part and font.horizontalAdvance(part+char) > width:
                        lines.append(part)
                        part = char
                    else:
                        part += char
                lines.append(part)
            wrapped = "\n".join(lines)
            if label.text() != wrapped:
                label.setText(wrapped)
            wanted = max(label.heightForWidth(label.width()), font.lineSpacing()*len(lines)+4)
            if label.minimumHeight() != wanted:
                label.setMinimumHeight(wanted)

    def eventFilter(self, obj, event):
        panel = getattr(self, "_aex_panel", None)
        timer = getattr(self, "_aex_fit_timer", None)
        if (panel is not None and timer is not None
                and (obj is panel.body or obj is panel.path)
                and event.type() in (QEvent.Type.Resize, QEvent.Type.Show, QEvent.Type.FontChange,
                                     QEvent.Type.StyleChange)):
            # Defer until the splitter/scroll-area layout assigned the actual
            # width. Height-only events converge without changing consent.
            timer.start(0)
        return super().eventFilter(obj, event)

    def _catalog_result_changed(self):
        if self._aex_closing or not self._aex_reconcile_pending:
            return
        from . import ui_aex_catalog as K
        # A receipt is not a proof of file state. Never refresh by sending a
        # mutation again, and never write Pi history/ownership from this seam.
        c = self._aex_ctrl
        if c.phase not in (K.Phase.DONE, K.Phase.UNCERTAIN):
            return
        p = self.inventory_pane
        p.invalidate()
        self._aex_reconcile_pending = False
        self.log("info", "Тестовый ответ AEX: получена квитанция. Обновите список." if c.phase is K.Phase.DONE else
                 "Исход операции AEX неизвестен. Проверьте квитанции, не повторяйте удаление.")
        if self.isVisible() and not self.isMinimized() and self.workspace_tabs.currentWidget() is p:
            p.show_aex_review(True)
            p._update_preview_actions()

    def _expire_inventory_menu(self, *_):
        self._inventory_menu_epoch += 1
        if self._manual_aex is not None:
            self._manual_aex.invalid.set()
        menu = self._inventory_popup
        if menu is not None:
            menu.close()

    def _inventory_context_ready(self):
        p = self.inventory_pane
        return (self.session is None and self.isVisible() and not self.isMinimized()
                and p.isVisible() and not p.running and self.workspace_tabs.currentWidget() is p
                and self._registered_picker is None
                and not (self._cep_actions and self._cep_actions.dialog is not None)
                and not (self._key_actions and self._key_actions.dialog is not None))

    def _inventory_context_stamp(self):
        p = self.inventory_pane
        if not self._inventory_context_ready() or not p._snapshot_stamp or not p._selected:
            return None
        if not p._selected <= p._leaves.keys() or not p._selected <= p._subjects.keys():
            return None
        return (self._inventory_menu_epoch, p._snapshot_revision, p._snapshot_stamp, p._view_epoch,
                p._key_epoch, frozenset(p._subjects[key] for key in p._selected),
                p._subjects.get(p._active))

    def _inventory_context_leaf(self):
        p = self.inventory_pane
        if p._active is None or p._active not in p._selected:
            return None
        entry = p._leaves.get(p._active)
        if entry is None:
            return None
        item, row = entry
        if item.treeWidget() is not p.tree or item.isHidden():
            return None
        ancestor = item.parent()
        while ancestor is not None:
            if ancestor.isHidden() or not ancestor.isExpanded():
                return None
            ancestor = ancestor.parent()
        return row

    def _private_claim(self, mode):
        profile = self._private_aex or self._machine_catalog
        if profile is None or self._single_dialog is not None:
            return None
        if mode == "receipts":
            return profile
        if mode != "put" or self.inventory_pane.selected_count != 1:
            return None
        row = self._inventory_context_leaf()
        if (profile.candidate(row) is not None if self._machine_catalog else profile.matches(row)):
            pane = self.inventory_pane
            return profile, row, pane._snapshot_stamp, pane._view_epoch

    def _private_open(self, mode, claim):
        if claim is None or not self._inventory_context_ready() or claim != self._private_claim(mode):
            return
        from .ui_single_aex import SingleDialog
        profile = self._private_aex
        stamp = self._inventory_context_stamp()
        catalog = self._machine_catalog
        if catalog:
            from .ui_machine_catalog import choose, prepare
            profile = choose(self, catalog) if mode == "receipts" else prepare(self, catalog, claim[1])
            if profile is None:
                return
        def current():
            return (self._inventory_context_ready() and
                    (self._machine_catalog is catalog if catalog else self._private_aex == profile) and
                    (mode == "receipts" or (stamp is not None and stamp == self._inventory_context_stamp()
                     and self.inventory_pane.selected_count == 1 and self._inventory_context_leaf() == claim[1])))
        if not current():
            return
        dialog = self._single_dialog = SingleDialog(self, profile=profile, restore=mode == "receipts",
                                                    current=current)
        try:
            dialog.exec()
        finally:
            self._single_dialog = None
            dialog.deleteLater()
            if dialog.attempted:
                self.inventory_pane.invalidate()
                self.inventory_pane.refresh()

    def _open_single_test(self):
        if self._single_dialog is not None or not self._inventory_context_ready():
            return
        from .ui_single_aex import SingleDialog
        dialog = self._single_dialog = SingleDialog(self)
        try:
            dialog.exec()
        finally:
            self._single_dialog = None
            dialog.deleteLater()

    def _inventory_delete_reason(self, row):
        p = self.inventory_pane
        if not self._inventory_context_ready():
            return "Завершите текущую проверку или операцию."
        if p.selected_count != 1 or row is None:
            return "Удаление группы или нескольких объектов пока недоступно."
        kind = row.root.kind
        parts = tuple(x.casefold() for x in row.relative.parts)
        if kind == "ae_plugins" and len(parts) >= 2 and parts[:2] == ("effects", "mochaae"):
            return "Mocha AE входит в комплект Adobe: отдельно не удаляется."
        if kind in ("cep_x86", "cep_x64"):
            return "Для общей папки CEP нужен проверенный исполнитель с правами администратора."
        if kind == "cep_user":
            return "Не удалось подтвердить отдельную пользовательскую CEP-папку."
        if row.kind == "aex":
            return "Для этого AEX пока нет проверенного маршрута удаления."
        return "Для этого объекта нет подтверждённого маршрута удаления."

    def _inventory_open_location(self, expected):
        row = self._inventory_context_leaf()
        if row is None or row != expected or not self._inventory_context_ready():
            self.log("warn", "Расположение не открыто: выбор изменился. Удаление не запускалось.")
            return
        folder = row.location.parent
        label = _journal_location(folder)
        def unavailable():
            self.log("warn", f"Расположение не открыто: нет безопасного доступного каталога. Удаление не запускалось.\n{label}")
        try:
            # Always a containing DIRECTORY, never the plugin file, installed
            # program or registry command. Recheck a local non-reparse path.
            if (not folder.is_absolute() or
                    (sys.platform == "win32" and (len(folder.drive) != 2 or folder.drive[1] != ":"))):
                unavailable();return
            if not folder.is_dir() or any(
                    part.is_symlink() or getattr(part.lstat(), "st_file_attributes", 0) & 0x400
                    for part in (folder, *folder.parents)):
                unavailable();return
            if QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder))):
                self.log("info", f"Открытие расположения передано Windows. Удаление не запускалось.\n{label}")
            else:
                self.log("warn", f"Windows не приняла запрос открытия расположения. Удаление не запускалось.\n{label}")
        except (OSError, ValueError):
            unavailable()

    def _show_inventory_context_menu(self, pos):
        p = self.inventory_pane
        # The pane emitted this only for the clicked valid row. This entry
        # never manufactures selection from a raw location or a vendor label.
        if (type(pos) is not QPoint or self._inventory_popup is not None
                or not p.selected_count or not self._inventory_context_ready()):
            return
        # Reuse the exact footer menu's one-shot claims. Opening the context
        # menu is a fresh review boundary, not a deletion or a consent.
        p._capture_preview_menu()
        stamp = self._inventory_context_stamp()
        if stamp is None:
            p._drop_closed_menu()
            return
        row = self._inventory_context_leaf()
        cep_claim = p._cep_menu_claim
        aex_claim = p._aex_claim.get("put")
        cep_allowed = (cep_claim is not None and self._cep_actions is not None
                       and cep_claim == self._current_cep_selection())
        aex_allowed = (aex_claim is not None and self._aex_ctrl is not None
                        and aex_claim == self._catalog_claim("put"))
        private_allowed = aex_claim is not None and aex_claim == self._private_claim("put")
        if cep_allowed:
            route = "cep"
            reason = "Проверка состава, затем отдельное подтверждение переноса папки в карантин."
        elif aex_allowed:
            route = "aex"
            reason = "Только тестовый маршрут: проверка файла и отдельное подтверждение."
        elif private_allowed:
            route = "private"
            reason = ("Вся папка панели для всех пользователей. Проверка состава и подтверждение Windows."
                      if row.kind == "cep" else
                      "Проверка точного файла, новая резервная копия и отдельное подтверждение Windows.")
        else:
            route = None
            reason = self._inventory_delete_reason(row)
        review_claim = p._pending_menu.get("artifact", (None, None))
        review_ready = review_claim[0] is not None and review_claim[0] == p._preview_request("artifact")
        key = self._current_saved_key()
        key_change = key is not None and p.can_offer_key_change(key)
        menu = _InventoryContextMenu(self)
        menu.setObjectName("InventoryContextMenu")
        paths = p.selected_removal_paths()
        def blocked():
            if self._inventory_popup is menu and stamp == self._inventory_context_stamp():
                self.log("warn", f"Удаление недоступно: {reason} Операция не запускалась.\n{paths}")
            else:
                self.log("warn", f"Удаление не запускалось: выбор устарел.\n{paths}")
        menu.blockedDeleteRequested.connect(blocked)
        menu.setToolTipsVisible(True)
        def action(name, text, enabled=True, tip=""):
            a = menu.addAction(text)
            a.setObjectName(name)
            a.setEnabled(bool(enabled))
            if tip:
                a.setToolTip(tip)
                a.setStatusTip(tip)
            return a
        delete = action("InventoryContextDelete", "Удалить (в карантин)…", route is not None, reason)
        if route is None:
            action("InventoryContextReason", reason, False)
        review = action("InventoryContextPreview", "Проверить удаление…", review_ready,
                        "Только предпросмотр последствий. Файлы не перемещаются.")
        manual = None
        if p._native_factory is not None and p.selected_count == 1 and not aex_allowed:
            from .ui_manual_aex import ManualAex, available
            if available(row):
                manual = action("InventoryContextManualAex", "Проводник и проверка AEX…", True,
                                "Ручное действие. Pi проверит исходный путь и идентичность файла.")
        location = action("InventoryContextLocation", "Открыть расположение", row is not None,
                          "Откроется папка, содержащая выбранный объект.")
        programs = action("InventoryContextPrograms", "Программы Windows…", self._cep_actions is not None,
                          "Отдельный ручной поиск зарегистрированной программы; не удаляет текущую строку.")
        menu.addSeparator()
        enable = action("InventoryContextEnable", "Включить в AE…", key_change)
        disable = action("InventoryContextDisable", "Выключить в AE…", key_change)
        info = action("InventoryContextEffectInfo", "Настройки эффекта…", key is not None)
        self._inventory_popup = menu
        try:
            chosen = menu.exec(pos)
            # QMenu.exec has a nested event loop: revalidate even on an
            # action which was enabled when the popup was built.
            if chosen is None:
                return
            if (self._inventory_popup is not menu or stamp != self._inventory_context_stamp()):
                if chosen in (delete, review):
                    self.log("warn", f"Запрос не выполнен: выбор или список изменился. Удаление не запускалось.\n{paths}")
                return
            if not chosen.isEnabled():
                if chosen is delete:
                    blocked()
                return
            if chosen is delete:
                if route == "cep" and cep_claim == p._cep_menu_claim == self._current_cep_selection():
                    p._request_cep()       # original confirmed user-CEP dialog
                elif route == "aex" and aex_claim == p._aex_claim.get("put") == self._catalog_claim("put"):
                    p._request_aex("put")  # existing isolated catalog fixture only
                elif route == "private" and aex_claim == p._aex_claim.get("put") == self._private_claim("put"):
                    p._request_aex("put")
                else:
                    self.log("warn", f"Удаление не запускалось: разрешение для текущего выбора устарело.\n{paths}")
            elif chosen is review and review_claim == p._pending_menu.get("artifact") and review_claim[0] == p._preview_request("artifact"):
                p._request_preview("artifact")  # original read-only preview
            elif chosen is review:
                self.log("warn", f"Предпросмотр недоступен: выбор изменился. Удаление не запускалось.\n{paths}")
            elif chosen is manual:
                def current():
                    return stamp == self._inventory_context_stamp() and row == self._inventory_context_leaf()
                def report(level, text):
                    self.log(level, f"{text}\n{paths}")
                dialog = self._manual_aex = ManualAex(self, row, current, report)
                try:
                    dialog.exec()
                finally:
                    self._manual_aex = None
                    dialog.deleteLater()
            elif chosen is location:
                self._inventory_open_location(row)
            elif chosen is programs and self._cep_actions is not None:
                self._open_registered_picker()  # no leaf, path or selected product passed
            elif chosen in (enable, disable, info) and key is not None and key == self._current_saved_key():
                mode = "info" if chosen is info else chosen is enable
                if mode == "info" or p.can_offer_key_change(key):
                    self._open_saved_key(mode)
        finally:
            self._inventory_popup = None
            p._drop_closed_menu()
            menu.deleteLater()

    def _current_saved_key(self):
        p = self.inventory_pane
        if (self._key_actions is None or self.session is not None or not self.isVisible()
                or self.isMinimized() or not p.isVisible() or self.workspace_tabs.currentWidget() is not p):
            return None
        return p.current_saved_key()

    def _open_saved_key(self, mode):
        if self._current_saved_key() is None:
            return
        if mode == "info":
            self._key_actions.open_info()
        elif type(mode) is bool and self.inventory_pane.can_offer_key_change(self._current_saved_key()):
            self._key_actions.open_change(mode)

    def _open_saved_history(self):
        if (self._key_actions and self.session is None and self.isVisible() and not self.isMinimized()
                and self.workspace_tabs.currentWidget() is self.history_pane):
            self._key_actions.open_recovery()

    def _saved_key_changed(self):
        # A refresh signal includes an uncertain outcome. Forget stale flags and
        # await a new scan, never infer that a running AE has changed.
        pane = self.inventory_pane
        pane.invalidate()
        if self.isVisible() and not self.isMinimized() and pane.isVisible() and not pane.running:
            pane.refresh()

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange and hasattr(self, "_inventory_menu_epoch"):
            self._expire_inventory_menu()
        if event.type() == QEvent.Type.WindowStateChange and getattr(self, "_aex_ctrl", None):
            self._expire_catalog()
        if event.type() == QEvent.Type.WindowStateChange and getattr(self, "_key_actions", None):
            self.inventory_pane.expire_key_context()

    def hideEvent(self, event):
        super().hideEvent(event)
        if hasattr(self, "_inventory_menu_epoch"):
            self._expire_inventory_menu()
        if getattr(self, "_aex_ctrl", None):
            self._expire_catalog()

    def showEvent(self, event):
        super().showEvent(event)
        if getattr(self, "_aex_ctrl", None):
            self.inventory_pane._update_preview_actions()

    def _current_cep_selection(self):
        p = self.inventory_pane
        if (self.session is not None or self.workspace_tabs.currentWidget() is not p
                or not self.isVisible() or self.isMinimized()):
            return None
        return p.current_cep_selection()

    def _open_selected_cep(self, expected):
        if self._cep_actions and expected is not None and expected == self._current_cep_selection():
            self._cep_actions.open_selected()

    def _open_cep_history(self):
        if (self._cep_actions and self.session is None and self.isVisible() and not self.isMinimized()
                and self.workspace_tabs.currentWidget() is self.history_pane):
            self._cep_actions.open_history()

    def _log_cep_outcome(self, note):
        from .ui_cep_mutation import CepOutcome
        if type(note) is not CepOutcome or note.action not in ("quarantine","restore"):
            return
        action = "Карантин CEP" if note.action == "quarantine" else "Восстановление CEP"
        status = {
            "preview": ("info", "Предпросмотр готов; ждём отдельного подтверждения"),
            "started": ("step", "Перенос подтверждён, начата операция"),
            "cancelled": ("info", "Отменено до переноса"),
            "refused": ("warn", "Не выполнено: проверка не пройдена"),
            "quarantined": ("ok", "Успешно перемещена в карантин вся папка"),
            "restored": ("ok", "Успешно восстановлена вся папка"),
            "unknown": ("warn", "Результат не подтверждён. Не повторяйте операцию; проверьте История → Карантин CEP"),
        }.get(note.status)
        if status is None:
            return
        level, heading = status
        operation = f"\nЗапись карантина: {_journal_location(note.operation)}" if note.operation else ""
        self.log(level, f"{action}: {heading}. {note.reason}\n{_journal_location(note.target)}{operation}")

    def _cep_result_changed(self):
        # The service requests reconciliation on both success and uncertain
        # outcomes. Do not equate this notification with a successful move.
        self.inventory_pane.invalidate()
        self.log("info", "Список плагинов требует обновления. Нажмите «Обновить».")

    def _open_registered_picker(self):
        if (self._cep_actions is None or self.session is not None or not self.isVisible() or self.isMinimized()
                or self.workspace_tabs.currentWidget() is not self.inventory_pane):
            return
        if self._registered_picker is not None:
            self._registered_picker.raise_()
            self._registered_picker.activateWindow()
            return
        # No names, selection, program paths or commands are sent to the picker.
        from .ui_registered_products import open_registered_product_picker
        try:
            dlg = open_registered_product_picker(self)
        except Exception:
            self.log("warn", "Список штатных программ не открыт. Удаление не запускалось.")
            return
        self.log("info", "Открыто окно выбора зарегистрированного продукта в Pi. Удаление не запускалось.")
        self._registered_picker = dlg
        dlg.finished.connect(lambda _result: self._forget_registered_picker(dlg))

    def _forget_registered_picker(self, dlg):
        if self._registered_picker is dlg:
            self._registered_picker = None

    def _retire_install_audit(self):
        if self._install_audit is not None:
            self._install_audit.retire()
            self._install_audit = None

    def _mark_history_requested(self, *_):
        self._requested_history = True

    def _on_history_committed(self):
        if self._install_audit is None:
            return  # already closing or an isolated workspace
        h = self.history_pane
        # Opening a tab must never open the user's SQLite. Only automatically
        # refresh an already requested, currently visible and idle history.
        if (self._requested_history and self.isVisible() and not self.isMinimized()
                and h.isVisible() and self.workspace_tabs.currentWidget() is h
                and not h.busy and h.reload.isEnabled()):
            h.reload.click()
        else:
            self.log("info", "Отчёт записан. Во вкладке «История» нажмите «Обновить».")

    def _session_entry(self, i):
        return self.entries.get(self.session_ids[i]) if 0 <= i < len(self.session_ids) else None

    def _on_archive_started(self, i):
        e = self._session_entry(i)
        if e:
            e.status = "installing"
            e.last_result = None
            self._update_item(e)
            self.log("head", f"══ {e.path.name}")

    def _on_archive_finished(self, i, result):
        e = self._session_entry(i)
        if e:
            e.last_result = result
            unconfirmed = getattr(self.session, "_legacy_unconfirmed", False) is True
            e.status = "needs_review" if unconfirmed else result_key(result)
            self._update_item(e)
            level = "warn" if unconfirmed else "error" if result.status == "failed" else "ok" if result.succeeded else "warn"
            self.log(level, ('По сообщению установщика (не подтверждено): ' if unconfirmed else "") + core.describe_result(result))
        self.progress.setValue(i + 1)
        self.progress_label.setText(f"{i + 1} / {len(self.session_ids)}")

    def _on_message(self, kind, m):
        if kind == "step":
            self.log("step", m["msg"].splitlines()[0])
        elif kind == "remaining":
            self.log("warn", "Осталось сделать вручную:")
            for t in m.get("items", []):
                self.log("info", t)
        elif kind in ("ok", "info", "warn", "error"):
            self.log(kind, m["msg"])

    def _on_request(self, kind, text, holder):
        if kind == "manual":
            self.log("warn", "✋ Ждёт ручного шага")
            self.message_box("Сделайте этот шаг вручную", text + "\n\nНажмите «Готово», когда закончите.",
                             QMessageBox.Icon.Information, button="Готово")
            holder["answer"] = True
        else:
            holder["answer"] = self.ask_box(APP_NAME, text, default_yes=holder["answer"])
        holder["event"].set()

    def _on_completed(self, error):
        # A failed or interrupted install can still have changed individual files.
        self.inventory_pane.invalidate()
        for i in range(len(self.session_ids)):
            e = self._session_entry(i)
            if e and e.status in ("waiting", "installing"):
                e.status = "needs_review" if e.status == "installing" else "ready"
                self._update_item(e)
        if error:
            self.log("error", f"Сеанс прерван, проверьте результат незавершённых шагов: {error}")
        elif getattr(self.session, "_legacy_unconfirmed", False) is True:
            self.log("warn", 'Установщик сообщил о завершении. Результат не подтверждён; повторная установка не запущена.')
        else:
            done = sum(1 for i in range(len(self.session_ids))
                       if (e := self._session_entry(i)) and e.status == "installed")
            self.log("head", f"Сеанс завершён. Подтверждённых установок: {done} из {len(self.session_ids)}")
        self.session.wait()
        # Read only after this exact session has finished and the preceding
        # inventory invalidation has cancelled any read of the old revision.
        refresh_committed = self.session._history_commit_durable is True
        self.session = None
        self.session_ids = []
        self.progress.hide()
        self.progress_label.setText("")
        self._refresh_buttons()
        self.render_plan()
        if refresh_committed:
            self._on_history_committed()

    # ---------- dialogs

    def message_box(self, title, text, icon=QMessageBox.Icon.Information, button="OK"):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(icon)
        b = box.addButton(button, QMessageBox.ButtonRole.AcceptRole)
        b.setObjectName("Primary")
        dark_title_bar(box)
        box.exec()

    def ask_box(self, title, text, yes="Да", no="Нет", default_yes=True):
        box = QMessageBox(self)
        box.setWindowTitle(title)
        box.setText(text)
        box.setIcon(QMessageBox.Icon.Question)
        y = box.addButton(yes, QMessageBox.ButtonRole.AcceptRole)
        n = box.addButton(no, QMessageBox.ButtonRole.RejectRole)
        (y if default_yes else n).setObjectName("Primary")
        box.setDefaultButton(y if default_yes else n)
        dark_title_bar(box)
        box.exec()
        return box.clickedButton() is y

    def closeEvent(self, event):
        if self.updates and self.updates.operation == "download":
            self.updates.stop.set()
            event.ignore()
            return
        if (self._manual_aex is not None or self._single_dialog is not None
                or getattr(self._registered_picker, "removing", False)):
            event.ignore()
            return
        if self.session:
            self.message_box("Идёт установка", "Дождитесь окончания установки.", QMessageBox.Icon.Warning)
            event.ignore()
            return
        if self._key_actions is not None and not self._key_actions.request_close():
            event.ignore()
            return
        if self._cep_actions is not None and not self._cep_actions.request_close():
            event.ignore()
            return
        if self._registered_picker is not None:
            self._registered_picker.reject()
        if not self.history_pane.request_close():
            self.workspace_tabs.setCurrentWidget(self.history_pane)
            event.ignore()
            return
        if self.updates and self.updates.staged and not self.updates.apply():
            event.ignore()
            return
        if self._aex_ctrl is not None:
            self._aex_closing = True
            self._aex_ctrl.close()
        if self._origin_panel is not None:
            self._origin_panel.shutdown()
        self.inventory_pane.invalidate()
        self.pool.waitForDone(3000)
        for e in self.entries.values():
            if e.tmp:
                shutil.rmtree(e.tmp, ignore_errors=True)
        self._retire_install_audit()
        event.accept()


# ---------------------------------------------------------------- entry points

def dark_palette():
    pal = QPalette()
    for role, color in (
            (QPalette.ColorRole.Window, C["panel"]), (QPalette.ColorRole.WindowText, C["text"]),
            (QPalette.ColorRole.Base, C["panel2"]), (QPalette.ColorRole.AlternateBase, "#262626"),
            (QPalette.ColorRole.Text, "#d0d0d0"), (QPalette.ColorRole.Button, C["raised"]),
            (QPalette.ColorRole.ButtonText, "#e0e0e0"), (QPalette.ColorRole.Highlight, C["button"]),
            (QPalette.ColorRole.HighlightedText, "#ffffff"), (QPalette.ColorRole.ToolTipBase, C["raised"]),
            (QPalette.ColorRole.ToolTipText, C["bright"]), (QPalette.ColorRole.PlaceholderText, "#6a6a6a"),
            (QPalette.ColorRole.Link, C["blue"])):
        pal.setColor(role, QColor(color))
    return pal


def run_gui(argv):
    paths, sandbox = [], None
    it = iter(argv)
    for a in it:
        if a == "--sandbox" or a.startswith("--sandbox="):
            if sandbox is not None:
                return 2
            value = next(it, None) if a == "--sandbox" else a.partition("=")[2]
            try:
                sandbox = _sandbox_directory(value)
            except ValueError:
                return 2
        else:
            paths.append(a)
    try:  # своя иконка в панели задач, а не иконка python.exe
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("vvvkt.AEPluginInstaller")
    except Exception:
        pass
    app = QApplication(sys.argv[:1])
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    app.setPalette(dark_palette())
    app.setFont(QFont("Segoe UI", 9))
    app.setStyleSheet(QSS)
    app.setWindowIcon(make_icon())
    w = MainWindow(paths, sandbox)
    if sys.platform == "win32" and sandbox is None and not core.is_admin():
        from .ui_updates import UpdateBar
        w.updates = UpdateBar(w)
    w.show()
    return app.exec()


def main(argv=None):
    """Окно; с --worker PORT TOKEN — процесс установки, который окно запускает через UAC."""
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) >= 3 and argv[0] == "--worker":
        return run_worker(argv[1], argv[2])
    return run_gui(argv)
