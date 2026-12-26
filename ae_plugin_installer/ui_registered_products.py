"""Separate whole-product chooser. No AEX input or arbitrary commands.

Host integration: create/open RegisteredProductPicker(parent) from an explicitly
labelled product-list action. The user starts the read, picks the exact Windows
row, reviews and acknowledges the whole program before opening Settings. Opening
Settings does not search for, select, execute or remove anything on the user's behalf.
"""
from __future__ import annotations

from queue import Empty, SimpleQueue
from threading import Thread
import re

from PySide6.QtCore import Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QDialog, QFrame, QHBoxLayout,
                               QHeaderView, QLabel, QMessageBox, QPlainTextEdit, QPushButton, QSplitter,
                               QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)
from . import registered_products as products

_USER=Qt.ItemDataRole.UserRole
_STYLE="""
QDialog#ProductPicker {background:#191919; color:#d5d5d5; font:9pt 'Segoe UI';}
QDialog#ProductPicker QLabel, QDialog#ProductPicker QCheckBox {color:#cecece;}
QDialog#ProductPicker QFrame#PickerPanel {background:#222; border:1px solid #353535;}
QDialog#ProductPicker QLabel#PickerHeading {color:#ececec;font-weight:600;}
QDialog#ProductPicker QLabel#PickerNote {color:#bbb;}
QDialog#ProductPicker QTreeWidget, QDialog#ProductPicker QPlainTextEdit {
  color:#d1d1d1;background:#202020;border:0; selection-background-color:#324d68;}
QDialog#ProductPicker QHeaderView::section {background:#292929;color:#b8b8b8;
  border:0;border-bottom:1px solid #393939; padding:4px;}
QDialog#ProductPicker QTreeWidget::item {height:24px;}
QDialog#ProductPicker QTreeWidget::item:selected {background:#334e69;color:white;}
QDialog#ProductPicker QPushButton {color:#ddd;background:#2c2c2c;border:1px solid #505050;
  border-radius:2px;padding:4px 10px;}
QDialog#ProductPicker QPushButton:hover {background:#383838;}
QDialog#ProductPicker QPushButton:focus {border:1px solid #7bb9ff;}
QDialog#ProductPicker QPushButton#SystemApps:enabled {background:#235e97;color:white;}
QDialog#ProductPicker QPushButton#RemovePackage:enabled {background:#923d37;color:white;}
QDialog#ProductPicker QPushButton:disabled {background:#252525;border-color:#393939;color:#777;}
QDialog#ProductPicker QCheckBox:disabled {color:#858585;}
"""

def _label(text,name=None):
    lab=QLabel(text)
    lab.setTextFormat(Qt.TextFormat.PlainText);lab.setWordWrap(True)
    if name:lab.setObjectName(name)
    return lab


def _pane(title):
    w=QFrame();w.setObjectName('PickerPanel')
    box=QVBoxLayout(w);box.setContentsMargins(8,7,8,7);box.setSpacing(6)
    box.addWidget(_label(title,'PickerHeading'))
    return w,box


def open_windows_apps():
    """Only an OS settings page; no arguments and no registered uninstall strings."""
    return QDesktopServices.openUrl(QUrl('ms-settings:appsfeatures'))


def _background(queue,epoch,fn,args):
    # Never access widgets in this thread.
    try:
        value=fn(*args)
    except Exception:
        value=None
    queue.put((epoch,value))


def _catalog_ok(value):
    if (type(value) is not products.Catalog or value.complete is not True or
        type(value.stamp) is not str or not re.fullmatch('[a-f0-9]{64}',value.stamp)
        or type(value.rows) is not tuple or len(value.rows)>64):
        return False
    ids=set()
    for r in value.rows:
        if (type(r) is not products.Registration or r.hive not in ('HKLM','HKCU') or r.view not in ('32','64')
                or (r.sid is not None if r.hive=='HKLM' else not products.v._sid(r.sid))
                or not products._group(r.publisher,r.name) or not products._text(r.version,128)
                or not products._text(r.subkey,255) or any(c in r.subkey for c in '\\/')
                or type(r.msi) is not bool or not (r.install_location=='' or products._text(r.install_location,1024))
                or r.id in ids):
            return False
        ids.add(r.id)
    return True


def _review_ok(r,v):
    if (type(v) is not products.Preview or v.registration!=r or v.can_execute is not False
            or v.file_binding!='unknown' or v.members!=() or v.hosts!=()):
        return False
    if v.reason=='not_verified_msi':
        return v.route=='windows_apps' and v.identity is None
    if v.reason!='whole_registered_scope_unverified' or not r.msi:return False
    k=v.identity
    return (v.route in ('windows_apps','official_manager') and type(k) is products.v.MsiInstance
            and k.code==r.subkey.upper() and (k.context=='machine')==(r.hive=='HKLM')
            and k.sid==r.sid)


def _context(r):
    return 'Все пользователи' if r.hive=='HKLM' else 'Текущий пользователь'


def _recheck(factory, catalog, row):
    session = factory()
    offer = session.prepare(row.id)
    if offer.catalog != catalog or offer.registration != row or not session.recheck(offer):
        return None
    return session, offer


class RegisteredProductPicker(QDialog):
    observation = Signal(str)

    def __init__(self,parent=None,*,discover=products.discover,preview=products.preview,
                 open_settings=open_windows_apps, _workflow_port=None, session_factory=None, packages=None):
        super().__init__(parent)
        if packages is not None and (_workflow_port is not None or session_factory is None):
            raise ValueError("package removal requires a separate product session")
        self._packages = packages
        self._package = None
        self._session_factory = session_factory
        self._pending_check = None
        self._workflow=None
        if _workflow_port is not None:
            # QA-only dependency injection never pairs a simulation port with
            # actual Windows discovery or Settings. The MainWindow never passes it.
            if discover is products.discover or preview is products.preview or open_settings is open_windows_apps:
                raise ValueError('synthetic picker readers and Settings stub required')
        self.setObjectName('ProductPicker');self.setWindowTitle('Программы Windows для After Effects')
        self.setStyleSheet(_STYLE);self.resize(1040,590);self.setMinimumSize(720,440)
        self._discover=discover;self._preview=preview;self._open=open_settings
        self._jobs=SimpleQueue();self._epoch=0;self._job=None;self._ended=False
        self._catalog=None;self._approved=None;self._rows={}
        box=QVBoxLayout(self);box.setContentsMargins(10,9,10,9);box.setSpacing(8)
        head=QHBoxLayout();head.addWidget(_label('Программы Windows','PickerHeading'));head.addStretch(1)
        self.scan=QPushButton('Найти программы');head.addWidget(self.scan);box.addLayout(head)
        if session_factory is not None:
            self.all_apps = QPushButton("Все приложения Windows…")
            self.all_apps.setAutoDefault(False)
            self.all_apps.setToolTip("Если программы нет в списке Pi, найдите её вручную в Windows. "
                                     "Проверка результата для таких программ недоступна.")
            self.all_apps.clicked.connect(self._all_apps)
            head.addWidget(self.all_apps)
        box.addWidget(_label('Зарегистрированные пакеты эффектов. Сверьте название, версию и издателя. '
                             'Выбор эффекта или папки в Pi сюда не переносится.'))
        split=QSplitter(Qt.Orientation.Horizontal)
        left,a=_pane('Зарегистрированные программы');right,b=_pane('Сведения')
        self.table=QTreeWidget()
        self.table.setHeaderLabels(['Программа','Издатель','Версия','Для кого','Вид реестра'])
        self.table.setRootIsDecorated(False);self.table.setUniformRowHeights(True)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAccessibleName('Зарегистрированные программы Maxon и Boris FX')
        self.table.header().setStretchLastSection(False)
        self.table.header().setSectionResizeMode(0,QHeaderView.ResizeMode.Stretch)
        self.table.header().setSectionResizeMode(1,QHeaderView.ResizeMode.Stretch)
        for i in range(2,5):self.table.header().setSectionResizeMode(i,QHeaderView.ResizeMode.ResizeToContents)
        a.addWidget(self.table)
        self.detail=QPlainTextEdit();self.detail.setReadOnly(True);self.detail.setAccessibleName('Сведения о программе')
        b.addWidget(self.detail)
        split.addWidget(left);split.addWidget(right);split.setChildrenCollapsible(False)
        split.setStretchFactor(0,7);split.setStretchFactor(1,4);split.setSizes([650,360])
        box.addWidget(split,1)
        self.note=_label('Нажмите «Найти программы», чтобы прочитать записи Windows.','PickerNote')
        box.addWidget(self.note)
        self.whole=QCheckBox('Выбираю программу целиком. Следующий шаг выполню вручную в Windows.')
        if packages is not None:
            self.whole.setText("Выбираю весь пакет. Удаление может затронуть другие приложения и проекты.")
        box.addWidget(self.whole)
        actions=QHBoxLayout();self.close_btn=QPushButton('Закрыть');actions.addWidget(self.close_btn)
        actions.addStretch(1);self.review=QPushButton('Проверить программу');actions.addWidget(self.review)
        self.settings=QPushButton('Открыть установленные приложения');self.settings.setObjectName('SystemApps')
        self.verify = QPushButton("Сверить результат")
        self.verify.setAutoDefault(False)
        self.verify.setVisible(session_factory is not None)
        self.verify.clicked.connect(self._verify)
        actions.addWidget(self.verify)
        actions.addWidget(self.settings)
        self.uninstall = QPushButton("Удалить пакет…")
        self.uninstall.setObjectName("RemovePackage")
        self.uninstall.setAutoDefault(False)
        self.uninstall.hide()
        self.uninstall.clicked.connect(self._uninstall)
        actions.addWidget(self.uninstall)
        box.addLayout(actions)
        for btn in (self.scan,self.review,self.settings,self.close_btn):
            btn.setAutoDefault(False);btn.setDefault(False)
        self._timer=QTimer(self);self._timer.setInterval(25);self._timer.timeout.connect(self._receive)
        self.table.itemSelectionChanged.connect(self._selection)
        self.scan.clicked.connect(self._scan);self.review.clicked.connect(self._inspect)
        self.whole.toggled.connect(self._buttons);self.settings.clicked.connect(self._handoff)
        self.close_btn.clicked.connect(self.reject);self._buttons();self.scan.setFocus()
        if _workflow_port is not None:
            from .ui_product_workflow import PickerBinding
            import sys
            self._workflow=PickerBinding(self,_workflow_port,preview,sys.modules[__name__])

    def _row(self):
        chosen=self.table.selectedItems()
        return self._rows.get(chosen[0].data(0,_USER)) if len(chosen)==1 else None

    def _clear(self):
        self._package = None
        self._pending_check = None
        self._approved=None;self.whole.setChecked(False);self.detail.clear()

    def _buttons(self,*_):
        ready=not self._ended and self._job is None
        if self._session_factory is not None:
            self.all_apps.setEnabled(ready and self._pending_check is None)
        row=self._row()
        approved=ready and self._approved is not None and row==self._approved
        self.table.setEnabled(ready);self.scan.setEnabled(ready)
        self.review.setEnabled(ready and row is not None)
        self.whole.setEnabled(approved);self.settings.setEnabled(approved and self.whole.isChecked())
        self.verify.setEnabled(ready and self._pending_check is not None)
        self.uninstall.setVisible(self._package is not None)
        if self._packages is not None:
            self.settings.setText("Через Windows…" if self._package else "Открыть установленные приложения")
        self.uninstall.setEnabled(approved and self._package is not None and self.whole.isChecked())
        self.close_btn.setEnabled(not self.removing)

    @property
    def removing(self):
        return bool(self._job and self._job[0] == "remove")

    def _selection(self):
        self._clear();row=self._row()
        if row:
            self.detail.setPlainText(f'{row.name}\n{row.publisher} · {row.version}\n'
                                     f'{_context(row)} · вид реестра: {row.view} бита')
            self.note.setText('Нажмите «Проверить программу», чтобы сверить эту строку с текущей регистрацией.')
        self._buttons()

    def _start(self,kind,key,fn,args):
        if self._ended or self._job is not None:return
        self._epoch+=1;self._job=(kind,key);self._buttons()
        worker=Thread(target=_background,args=(self._jobs,self._epoch,fn,args),daemon=True)
        try:
            worker.start()
        except RuntimeError:
            self._job=None;self.note.setText('Не удалось начать проверку.');self._buttons();return
        self._timer.start()

    def _scan(self):
        if self._ended or self._job is not None:return
        self._clear();self._rows={};self._catalog=None;self.table.clear()
        self.note.setText('Читаю записи установленных программ…')
        self._start('scan',None,self._discover,())

    def _inspect(self):
        r=self._row()
        if self._ended or self._job is not None or not r or not self._catalog:return
        self._clear();self.note.setText('Сверяю выбранную регистрацию с Windows…')
        self._start('review',r.id,self._preview,(self._catalog,r.id))

    def _receive(self):
        try:epoch,value=self._jobs.get_nowait()
        except Empty:return
        if self._ended or epoch!=self._epoch or self._job is None:return
        kind,key=self._job;self._job=None;self._timer.stop()
        if kind == "package":
            row = self._row()
            if row is not None and row == self._approved and row.id == key:
                if value is not None and value.registration_id == row.id and self._packages.match(row):
                    self._package = value
                    self.detail.appendPlainText(f"\nДеинсталлятор: {value.exe}\nSHA-256: {value.image}\n"
                                                "Перед запуском Pi повторно сверит файлы. Подпись издателя не проверяется.")
                    self.note.setText("Закройте Adobe. «Удалить пакет…» запустит деинсталлятор. "
                                      "Вернуть весь пакет из карантина Pi нельзя.")
                else:
                    self.note.setText("Файлы деинсталлятора не подтверждены. Доступен переход в Windows.")
        elif kind == "remove":
            status, code = value or ("unknown", None)
            text = {
                "registration_absent": "Регистрация исчезла. Удаление всех файлов не подтверждено.",
                "registration_changed": "Регистрация изменилась. Обновите список для сверки.",
                "registration_present": "Программа всё ещё зарегистрирована. Проверьте окно деинсталлятора.",
                "blocked": "Проверка или запуск не удались. Обновите список программ.",
                "busy": "Закройте Adobe и повторно проверьте программу.",
                "cancelled": "Запуск отменён в Windows.",
            }.get(status, "Результат не подтверждён. Проверьте программы Windows перед повтором.")
            if code is not None:
                text += f" Код процесса: {code}."
            self._clear()
            self.note.setText(text)
            self.observation.emit(f"{key.name} {key.version}: {text}")
            self.table.clearSelection()
        elif kind == 'recheck':
            row = self._row()
            if not value or row is None or row.id != key or self._approved != row:
                self._clear()
                self.note.setText("Регистрация или выбор изменились. Обновите список.")
            else:
                self._approved = None
                self._open_settings(value)
        elif kind == 'verify':
            row = self._row()
            if row is not None and row.id == key:
                status = (value.status if type(value) is products.ManualObservation
                          and value.registration_id == key else 'not_verified')
                text = {
                    "registration_present": "Регистрация по-прежнему присутствует.",
                    "registration_absent": "Прежняя регистрация отсутствует. Удаление всех файлов не подтверждено.",
                    "registration_changed": "Регистрация изменилась. Удаление не подтверждено.",
                }.get(status, "Результат не удалось проверить. Автоматического повтора не будет.")
                self.note.setText(text)
                self.observation.emit(f"{row.name} {row.version}: {text}")
        elif kind=='scan':
            if not _catalog_ok(value):
                self.note.setText('Не удалось полностью прочитать регистрации. Обновите список или проверьте приложения в Windows.')
            else:
                self._catalog=value
                for r in value.rows:
                    it=QTreeWidgetItem([r.name,r.publisher,r.version,_context(r),r.view+' бит'])
                    it.setData(0,_USER,r.id);self._rows[r.id]=r;self.table.addTopLevelItem(it)
                self.table.setCurrentItem(None);self.table.clearSelection()
                self.note.setText('Выберите строку программы. Pi ничего не выберет за вас.'
                                  if value.rows else 'Поддерживаемые программы не найдены. Проверьте раздел «Установленные приложения» в Windows.')
        else:
            r=self._row()
            if r is None or r.id!=key or not _review_ok(r,value):
                self._clear();self.note.setText('Не удалось подтвердить выбранную регистрацию. Обновите список и выберите программу заново.')
            else:
                # Windows Settings may not expose MSI identifiers/SIDs. Do not
                # imply an exact manual choice if two different registrations
                # would look identical there. Even mirror-like rows are ambiguous.
                others=[x for x in self._rows.values() if
                        (x.name.casefold(),x.publisher.casefold(),x.version.casefold())==
                        (r.name.casefold(),r.publisher.casefold(),r.version.casefold())]
                ambiguous=len(others)!=1
                self._approved=None if ambiguous else r
                msi=({'machine':'MSI: для компьютера.','managed':'MSI: управляемая установка пользователя.',
                      'unmanaged':'MSI: установка текущего пользователя.'}[value.identity.context]
                     if value.identity else 'Точная регистрация MSI не подтверждена.')
                info=(f'{r.name}\n{r.publisher} · {r.version}\n{_context(r)} · вид реестра: {r.view} бита\n{msi}'
                      '\n\nВы выбираете всю зарегистрированную программу. Список её эффектов и приложений, '
                      'в которых они работают, не подтверждён.')
                if products._group(r.publisher,r.name)=='maxon':
                    info+=('\n\nУ современных Red Giant один установщик для Universe, Magic Bullet, Trapcode и VFX. '
                           'Удаление всего Red Giant может затронуть и другие наборы.')
                info+=f'\n\nЗапись Windows: {r.subkey}'
                self.detail.setPlainText(info)
                if ambiguous:
                    self.note.setText('Есть разные регистрации с одинаковым названием, издателем и версией. '
                                      'В списке Windows их нельзя надёжно различить. Сверьте программу в менеджере издателя.')
                    self._buttons();return
                self.note.setText(f'В Windows найдите «{r.name}» и сверьте издателя и версию. '
                                  'Pi откроет только общий список. За вас она ничего не удалит.')
                if self._packages and self._packages.match(r):
                    self.note.setText("Проверяю деинсталлятор и его файл данных…")
                    self._start("package", r.id, self._packages.preview, (self._catalog, r))
        self._buttons()

    def _uninstall(self):
        row, package, catalog = self._row(), self._package, self._catalog
        if (self._ended or self._job or not package or row is None or row != self._approved
                or not self.whole.isChecked() or package.registration_id != row.id or not self._packages.match(row)):
            return
        prompt = QMessageBox(self)
        prompt.setWindowTitle("Удаление всего пакета")
        prompt.setIcon(QMessageBox.Icon.Warning)
        prompt.setTextFormat(Qt.TextFormat.PlainText)
        prompt.setText(f"Запустить удаление «{row.name}» {row.version} для всех пользователей?\n\n"
                       f"Издатель в Windows: {row.publisher}\n{package.exe}\n\n"
                       "Pi не проверяет цифровую подпись. Совпадение SHA-256 с локальной копией "
                       "не подтверждает издателя. Продолжайте только если доверяете этой установке.\n\n"
                       "Пакет может быть удалён сразу. Восстановление потребует переустановки.")
        yes = prompt.addButton("Запустить удаление", QMessageBox.ButtonRole.DestructiveRole)
        cancel = prompt.addButton("Отмена", QMessageBox.ButtonRole.RejectRole)
        prompt.setDefaultButton(cancel)
        prompt.exec()
        if (prompt.clickedButton() != yes or self._ended or self._job or row != self._row()
                or self._catalog != catalog or self._package is not package or not self.whole.isChecked()):
            return
        self._clear()
        self.note.setText("Повторная проверка и запуск. Завершите действия в окне деинсталлятора…")
        self._start("remove", row, self._packages.remove, (catalog, row, package))
        if self.removing:
            self.observation.emit(f"{row.name} {row.version}: подтверждён запрос на удаление пакета.")

    def _handoff(self):
        if (self._ended or self._job is not None or self._approved is None or self._approved!=self._row()
                or not self.whole.isChecked()):return
        self.whole.setChecked(False)
        if self._session_factory is not None:
            self.note.setText("Повторно сверяю выбранную регистрацию…")
            self._start("recheck", self._approved.id, _recheck,
                        (self._session_factory, self._catalog, self._approved))
            return
        self._open_settings(None)

    def _all_apps(self):
        if self._ended or self._job is not None or self._pending_check is not None:
            return
        self.table.clearSelection()
        self._clear()
        self._open_settings(None)

    def _open_settings(self, pending):
        try:ok=self._open() is True
        except Exception:ok=False
        if ok and pending:
            self._pending_check = pending
            self.note.setText("После ручного действия в Windows нажмите «Сверить результат». "
                              "При смене строки проверка будет отменена.")
            self._buttons()
            return
        self.note.setText('Windows приняла запрос на открытие списка. Pi ничего не удаляла.'
                          if ok else 'Не удалось открыть список. В Windows откройте «Параметры → Приложения → Установленные приложения».')
        self._buttons()

    def _verify(self):
        if self._ended or self._job is not None or not self._pending_check:
            return
        session, offer = self._pending_check
        self._pending_check = None
        if offer.registration != self._row():
            self._buttons()
            return
        self.note.setText("Проверяю состояние исходной регистрации…")
        self._start("verify", offer.registration.id, session.observe, (offer,))

    def done(self,result):
        if self.removing:
            return
        if self._workflow is not None:self._workflow.close()
        self._ended=True;self._epoch+=1;self._job=None;self._timer.stop()
        self._clear();self._buttons()
        super().done(result)


def open_registered_product_picker(parent):
    """Call only from an explicit product action. Keep installation mutually exclusive."""
    if parent is None:raise ValueError('owner window required')
    from . import package_removal
    d=RegisteredProductPicker(parent, session_factory=products.ManualProductSession, packages=package_removal)
    d.setWindowModality(Qt.WindowModality.WindowModal)
    d.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    if callable(getattr(parent, 'log', None)):
        d.observation.connect(lambda text: parent.log("info", text))
    d.show()
    return d
