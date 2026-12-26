"""Qt product chooser: synthetic registrations only. No Windows settings, MSI or registry."""
import os
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
from dataclasses import replace
from threading import Event
from time import monotonic
import pytest
from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtGui import QFont, QFontDatabase, QRawFont
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
from ae_plugin_installer import registered_products as p, ui_registered_products as ui

ROW=p.Registration('HKLM',None,'64','{12345678-CAFE-4111-8555-123456789012}',
                   'Maxon Computer GmbH','Red Giant','2025.0',r'C:\Vendor',True)
ALT=replace(ROW,subkey='SAPPHIRE2025',name='Sapphire',publisher='Boris FX',view='32',msi=False)
CAT=p.Catalog('a'*64,(ROW,ALT),True)
KEY=p.v.MsiInstance(ROW.subkey,'machine',None)

@pytest.fixture(scope='module')
def app():
    existing=QApplication.instance()
    a=existing or QApplication([])
    # Windows offscreen QPA has no system font database. A pixel capture with
    # square placeholders is not a visual check. Load OS fonts only into this
    # test process, mirroring the Segoe UI used by the real desktop application.
    ids=[]
    if os.name=='nt' and 'Segoe UI' not in QFontDatabase.families():
        from pathlib import Path
        fonts=Path(os.environ['SystemRoot'])/'Fonts'
        for face in ('segoeui.ttf','segoeuib.ttf'):
            i=QFontDatabase.addApplicationFont(str(fonts/face))
            assert i>=0
            ids.append(i)
    yield a
    QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete)
    a.processEvents()
    for i in ids:QFontDatabase.removeApplicationFont(i)
    if existing is None:a.shutdown()

@pytest.fixture
def factory(app):
    wins=[];gates=[]
    def create(**kw):
        def read():return CAT
        def preview(c,k):
            r=next(r for r in c.rows if r.id==k)
            return p.Preview('official_manager','whole_registered_scope_unverified',r,KEY) if r==ROW else p.Preview('windows_apps','not_verified_msi',r)
        opened=[]
        w=ui.RegisteredProductPicker(discover=kw.pop('discover',read),preview=kw.pop('preview',preview),
                                     open_settings=kw.pop('open_settings',lambda: opened.append('manual') or True),**kw)
        w.resize(980,600);w.show();wins.append(w)
        return w,opened
    create.gates=gates
    yield create
    for g in gates:g.set()
    for w in wins:
        w.reject();w.deleteLater()
    QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete)
    app.processEvents()


def wait(app,fn):
    end=monotonic()+3
    while not fn() and monotonic()<end:
        app.processEvents();QTest.qWait(8)
    assert fn()

def load(app,w):
    QTest.mouseClick(w.scan,Qt.MouseButton.LeftButton)
    wait(app,lambda:w.table.topLevelItemCount()==2)
    assert not w.table.selectedItems()

def pick(w,i=0):
    item=w.table.topLevelItem(i)
    p=w.table.visualItemRect(item).center()
    assert w.table.itemAt(p)==item
    QTest.mouseClick(w.table.viewport(),Qt.MouseButton.LeftButton,pos=p)

def inspect(app,w):
    QTest.mouseClick(w.review,Qt.MouseButton.LeftButton)
    wait(app,lambda:w.whole.isEnabled())


@pytest.mark.parametrize("confirm", [False, True])
def test_package_explicit_confirmation(app, factory, confirm):
    from types import SimpleNamespace
    from PySide6.QtCore import QTimer
    package = SimpleNamespace(exe="fixed.exe", image="d"*64, registration_id=ALT.id)
    calls = []
    gate = Event()
    factory.gates.append(gate)
    def remove(catalog, row, approval):
        calls.append((catalog, row, approval))
        gate.wait(2)
        return "registration_absent", 0
    packages = SimpleNamespace(match=lambda row: package, preview=lambda c,r: package, remove=remove)
    w, opened = factory(session_factory=object, packages=packages)
    load(app, w)
    pick(w, 1)
    inspect(app, w)
    assert w.uninstall.isVisible() and not w.uninstall.isEnabled()
    w.whole.click()
    def answer():
        box = QApplication.activeModalWidget()
        if confirm:
            next(b for b in box.buttons() if b.text()=="Запустить удаление").click()
        else:
            box.defaultButton().click()
    QTimer.singleShot(0, answer)
    w.uninstall.click()
    assert not opened
    if not confirm:
        assert not calls and not w.removing
        return
    wait(app, lambda: bool(calls))
    w.reject()
    assert w.isVisible() and w.removing and not w.uninstall.isEnabled()
    gate.set()
    wait(app, lambda: not w.removing)
    assert calls == [(CAT, ALT, package)] and "исчезла" in w.note.text()
    assert not w.whole.isChecked()


@pytest.mark.parametrize("changed", [True, False])
def test_manual_result_rechecked_once(app, factory, changed):
    from types import SimpleNamespace
    class Session:
        def prepare(self, key):
            assert key == ALT.id
            return SimpleNamespace(catalog=CAT, registration=ALT)
        def recheck(self, offer):
            return not changed
        def observe(self, offer):
            return p.ManualObservation(ALT.id, "registration_absent", False)
    w, opened = factory(session_factory=Session)
    notes = []
    w.observation.connect(notes.append)
    load(app, w)
    pick(w, 1)
    inspect(app, w)
    w.whole.click()
    w.settings.click()
    wait(app, lambda: w._job is None)
    if changed:
        assert not opened and not w.verify.isEnabled()
        return
    assert opened == ["manual"] and w.verify.isEnabled()
    w.verify.click()
    wait(app, lambda: len(notes) == 1)
    assert "отсутствует" in notes[0] and "не подтверждено" in notes[0]
    assert not w.verify.isEnabled()


def test_no_auto_scan_or_choice_separate_registered_scope(app,factory):
    c=[]
    def read():c.append('read');return CAT
    w,opened=factory(discover=read)
    assert not c and not w.review.isEnabled() and not w.settings.isEnabled()
    load(app,w);assert c==['read']
    assert not w.review.isEnabled() and not w.settings.isEnabled() and not w.whole.isChecked()
    pick(w);assert w.review.isEnabled() and not w.settings.isEnabled()
    inspect(app,w)
    assert all(x in w.detail.toPlainText() for x in ('Red Giant','2025.0','Maxon','64','Universe','Trapcode'))
    assert not w.settings.isEnabled()
    w.whole.click();w.settings.click()
    assert opened==['manual'] and not w.whole.isChecked()
    assert 'не провер' in w.note.text().casefold() or 'не удал' in w.note.text().casefold()


def test_selection_change_invalidates_consent_and_no_autolaunch(app,factory):
    w,opened=factory();load(app,w);pick(w);inspect(app,w);w.whole.click()
    pick(w,1)
    assert not w.whole.isChecked() and not w.settings.isEnabled() and not opened
    inspect(app,w)
    assert 'Sapphire' in w.detail.toPlainText() and '32' in w.detail.toPlainText()
    assert 'Universe' not in w.detail.toPlainText()
    w.whole.click();w.scan.click()
    wait(app,lambda:w.scan.isEnabled() and w.table.topLevelItemCount()==2)
    assert not w.table.selectedItems() and not opened and not w.settings.isEnabled()


@pytest.mark.parametrize('bad',[p.Preview('blocked','catalog_changed'),p.Preview('windows_apps','conflicting_registration',ROW),
                               p.Preview('official_manager','whole_registered_scope_unverified',ALT,KEY),
                               p.Preview('review_msi_product','separate_confirmation_required',ROW,KEY)])
def test_bad_foreign_or_executable_result_never_offers_action(app,factory,bad):
    w,opened=factory(preview=lambda *_:bad);load(app,w);pick(w);w.review.click()
    wait(app,lambda:w.scan.isEnabled())
    assert not w.whole.isEnabled() and not w.settings.isEnabled() and not opened


def test_reject_while_preview_running_leaves_no_handoff(app,factory):
    gate=Event();entered=Event();done=Event();factory.gates.append(gate)
    def slow(*args):
        entered.set();gate.wait(2);done.set()
        return p.Preview('official_manager','whole_registered_scope_unverified',ROW,KEY)
    w,opened=factory(preview=slow);load(app,w);pick(w);w.review.click()
    wait(app,entered.is_set);w.reject();gate.set();wait(app,done.is_set)
    assert not w.isVisible() and not opened and not w.whole.isChecked()


@pytest.mark.parametrize('catalog',[p.Catalog('',(),False),p.Catalog('b'*64,(),True)])
def test_empty_vs_incomplete_visible(app,factory,catalog):
    w,_=factory(discover=lambda:catalog);w.scan.click()
    wait(app,lambda:w.scan.isEnabled())
    assert w.table.topLevelItemCount()==0 and not w.settings.isEnabled()
    assert ('не найден' if catalog.complete else 'не удалось') in w.note.text().lower()


def test_fixed_windows_settings_only(monkeypatch):
    calls=[]
    monkeypatch.setattr(ui.QDesktopServices,'openUrl',lambda url:calls.append(url.toString()) or True)
    assert ui.open_windows_apps() and calls==['ms-settings:appsfeatures']


@pytest.mark.parametrize('width,height',[(1440,900),(1920,1080)])
def test_full_size_manual_flow_render(app,factory,tmp_path,width,height):
    w,opened=factory();w.resize(width,height);load(app,w);pick(w);inspect(app,w)
    app.processEvents()
    if os.name=='nt':
        font=QRawFont.fromFont(QFont('Segoe UI',9))
        assert font.isValid() and all(font.glyphIndexesForString('AaПрограмма'))
    image=w.grab()
    assert image.width()==width and image.height()==height
    assert image.save(str(tmp_path/f'product-picker-{width}x{height}.png'))
    assert w.settings.isVisible() and not opened


def test_indistinguishable_registrations_do_not_offer_named_handoff(app,factory):
    pair=replace(ROW,subkey='{DDDD5678-CAFE-4111-8555-123456789012}')
    cat=replace(CAT,rows=(ROW,pair))
    w,opened=factory(discover=lambda:cat);load(app,w);pick(w);w.review.click()
    wait(app,lambda:w.scan.isEnabled())
    assert 'одинаков' in w.note.text() and ROW.subkey in w.detail.toPlainText()
    assert not w.whole.isEnabled() and not w.settings.isEnabled() and not opened


def test_manual_handoff_failure_reports_only_open_failure(app,factory):
    w,opened=factory(open_settings=lambda:False);load(app,w);pick(w);inspect(app,w)
    w.whole.click();w.settings.click()
    assert 'Не удалось открыть список' in w.note.text() and not w.whole.isChecked() and not opened


@pytest.mark.parametrize('which',[0,1])
def test_two_nonmsi_views_are_not_one_registration(app,factory,which):
    # Identical per-machine ARP labels, publisher, version, subkey and blank
    # location are not a mirror identity. The registry view is distinct.
    a=replace(ALT,install_location='',view='32')
    b=replace(a,view='64')
    assert a.id!=b.id
    w,opened=factory(discover=lambda:replace(CAT,rows=(a,b)))
    load(app,w);pick(w,which);w.review.click()
    wait(app,lambda:w.scan.isEnabled())
    assert 'одинаков' in w.note.text() and not w.whole.isEnabled()
    w.whole.click();w.settings.click()
    assert not w.settings.isEnabled() and not opened


def test_distinct_display_versions_remain_individually_selectable(app,factory):
    a=replace(ALT,install_location='',view='32')
    b=replace(a,view='64',hive='HKCU',sid='S-1-5-21-10-20-30-1001',version='2025.1')
    w,opened=factory(discover=lambda:replace(CAT,rows=(a,b)))
    load(app,w);pick(w,1);inspect(app,w)
    assert '2025.1' in w.detail.toPlainText() and 'Текущий пользователь' in w.detail.toPlainText()
    assert not w.settings.isEnabled()
    w.whole.click();w.settings.click()
    assert opened==['manual']
