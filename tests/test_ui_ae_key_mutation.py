"""W5 Qt through public W4: private synthetic NTFS only; no real AE/profile/registry."""
import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from dataclasses import replace
from threading import Event
from time import sleep, monotonic
import pytest
from PySide6.QtCore import Qt, QCoreApplication, QEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication,QMainWindow
from ae_plugin_installer import saved_effect_key_write as W, ae_effect_native_write as proc
from ae_plugin_installer import ui_ae_key_mutation as U
from test_native_ae_scope import tree
from test_saved_effect_key_write import sandbox

pytestmark=pytest.mark.skipif(os.name!="nt",reason="native NTFS synthetic")
@pytest.fixture(scope="module")
def app():
    existing=QApplication.instance()
    a=existing or QApplication([])
    yield a
    QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete);a.processEvents()
    if existing is None:a.shutdown()

def wait(a,condition):
    end=monotonic()+12
    while not condition() and monotonic()<end:
        a.processEvents();sleep(.008)
    assert condition()

def click(b):QTest.mouseClick(b,Qt.MouseButton.LeftButton)

@pytest.fixture
def setup(tree,app,monkeypatch):
    with sandbox(tree,monkeypatch) as (idx,q,original,p,local):
        select=U.selected_key(idx,q.host_id,q.selection_revision,q.subject_ids,q.visible_ids)
        assert select is not None
        current=[select];refresh=[];notes=[]
        win=QMainWindow();win.resize(1440,900);win.show()
        actions=U.SavedKeyActions(win,current_selection=lambda:current[0])
        actions.refreshNeeded.connect(lambda:refresh.append(1));actions.outcome.connect(notes.append)
        try:yield actions,current,refresh,notes,idx,q,p,original,local
        finally:
            if actions.dialog:
                wait(app,lambda:actions.dialog is None or actions.dialog.phase!="applying")
            actions.request_close();wait(app,lambda:actions.dialog is None)
            win.close();win.deleteLater();QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete)
            app.processEvents()

def ready(app,actions,desired):
    d=actions.open_change(desired);wait(app,lambda:d.phase!="reading")
    assert d.phase=="preview" and d.cancel.isDefault() and not d.apply_btn.isDefault()
    assert not d.consent.isChecked() and not d.apply_btn.isEnabled()
    return d

def test_apply_readback_off_requires_fresh_consent_for_each_direction(app,setup):
    a,current,refresh,notes,idx,q,p,original,local=setup
    d=ready(app,a,True);assert not list(local.iterdir()) and p.read_bytes()==original
    assert "BCC_BORDERS" in d.detail.text() and "525824" in d.detail.text() and "26.3.2.17" in d.detail.text()
    assert "всех" in d.warning.text() and "резерв" in d.warning.text() and "перезапуск" in d.warning.text()
    assert "не проверено" in d.detail.text() and not d.apply_btn.isEnabled()
    assert a.open_change(False) is d
    click(d.consent);click(d.apply_btn);d.submit()
    wait(app,lambda:d.phase=="done");assert refresh==[1] and len(notes)==1 and "перезапуск" in d.status.text()
    assert not d.detail.text() and "включён" not in d.status.text().lower()
    assert p.read_bytes()==original.replace(b'\t"isEnabled" = 00',b'\t"isEnabled" = 01')
    d.reject();wait(app,lambda:a.dialog is None)
    info=a.open_info();wait(app,lambda:info.phase=="info")
    assert "01" in info.detail.text() and not info.apply_btn.isVisible() and not info.consent.isVisible()
    info.reject();wait(app,lambda:a.dialog is None)
    d=ready(app,a,False);click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=="done")
    assert p.read_bytes()==original and refresh==[1,1]
    d.reject();wait(app,lambda:a.dialog is None)
    h=a.open_recovery();wait(app,lambda:h.phase=="history");assert "2" in h.detail.text()
    assert not h.apply_btn.isVisible() and p.read_bytes()==original

def test_enter_and_close_never_consent(app,setup):
    a,c,refresh,_,_,_,p,data,local=setup;d=ready(app,a,True)
    QTest.keyClick(d,Qt.Key.Key_Return);wait(app,lambda:a.dialog is None)
    assert p.read_bytes()==data and not list(local.iterdir()) and not refresh

@pytest.mark.parametrize("reason",["selection","filter","host","snapshot","closed"])
def test_stale_before_click_no_write(app,setup,reason):
    a,c,events,_,idx,q,p,data,local=setup;d=ready(app,a,True);click(d.consent)
    if reason=="closed":a.request_close()
    else:
        changes={"selection":(idx,q.host_id,"later",q.subject_ids,q.visible_ids),
                 "filter":(idx,q.host_id,q.selection_revision,q.subject_ids,()),
                 "snapshot":(replace(idx),q.host_id,q.selection_revision,q.subject_ids,q.visible_ids),
                 "host":(idx,"other-host",q.selection_revision,q.subject_ids,q.visible_ids)}
        c[0]=U.selected_key(*changes[reason]);d.submit()
    wait(app,lambda:a.dialog is None or d.phase=="stale")
    assert not events and p.read_bytes()==data and not list(local.iterdir())

@pytest.mark.parametrize("bad",["running","unknown","unsupported","multiple","missing","already"])
def test_explain_and_settings_without_writer(app,setup,monkeypatch,bad):
    a,c,events,_,idx,q,p,data,local=setup
    if bad in ("running","unknown"):
        monkeypatch.setattr(proc,"_toolhelp_snapshot",lambda:proc.ProcessTable(((77,"AfterFX.exe"),),bad=="running") if bad=="running" else proc.ProcessTable((),False))
    if bad=="unsupported":
        from ae_plugin_installer import ui_preview
        t=ui_preview.subject_id(next(x for x in idx.entries if x.relative.name=="Other.aex"))
        c[0]=U.selected_key(idx,q.host_id,"other",(t,),(t,))
    if bad=="multiple":c[0]=U.selected_key(idx,q.host_id,"multi",q.subject_ids*2,q.visible_ids)
    if bad=="missing":p.write_bytes(data.replace(b"BCC_BORDERS",b"MISSING____"))
    before=p.read_bytes()
    d=a.open_change(bad!="already");wait(app,lambda:d.phase!="reading")
    assert not d.apply_btn.isVisible() and not d.consent.isVisible() and "Manage Effects" in d.guide.text()
    if bad=="already":assert d.phase=="info" and "00" in d.detail.text()
    else:assert d.phase=="blocked" and d.status.text()
    assert not events and before==p.read_bytes() and not list(local.iterdir())

@pytest.mark.parametrize("fault",["ttl","late_host","disk"])
def test_native_refusal_uncertainty_never_show_success(app,setup,monkeypatch,fault):
    a,c,refresh,notes,idx,q,p,original,local=setup;d=ready(app,a,True)
    if fault=="ttl":monkeypatch.setattr(W,"monotonic_ns",lambda:10**24)
    else:
        put=W._put
        def fail(w,s,op,name,data):
            if name=="verified.ok" and fault=="disk":raise OSError("synthetic")
            put(w,s,op,name,data)
            if name=="verified.ok" and fault=="late_host":
                monkeypatch.setattr(proc,"_toolhelp_snapshot",lambda:proc.ProcessTable(((72,"aerender.exe"),),True))
        monkeypatch.setattr(W,"_put",fail)
    click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase in ("review","refused"))
    assert refresh==[1] and len(notes)==1 and not d.detail.text() and not d.apply_btn.isVisible()
    if fault=="ttl":assert d.phase=="refused" and p.read_bytes()==original
    else:
        assert d.phase=="review" and "повтор" in d.status.text() and p.read_bytes()!=original
        after=p.read_bytes();d.reject();wait(app,lambda:a.dialog is None)
        h=a.open_recovery();wait(app,lambda:h.phase=="history")
        assert "ручн" in h.detail.text() and p.read_bytes()==after and len(notes)==1

def test_closing_after_explicit_dispatch_waits_for_outcome(app,setup,monkeypatch):
    a,c,refresh,_,idx,q,p,data,local=setup;d=ready(app,a,True)
    entered,go=Event(),Event();real=W.CurrentUserSavedKeys.apply
    def pause(self,*args,**kwargs):
        entered.set();assert go.wait(4);return real(self,*args,**kwargs)
    monkeypatch.setattr(W.CurrentUserSavedKeys,"apply",pause)
    click(d.consent);click(d.apply_btn);assert entered.wait(1)
    try:assert not a.request_close() and a.open_info() is d and not d.cancel.isEnabled()
    finally:go.set()
    wait(app,lambda:d.phase=="done")
    assert refresh==[1] and p.read_bytes()!=data

def test_cancel_before_preview_finishes_no_detached_ticket(app,setup,monkeypatch):
    a,c,refresh,_,idx,q,p,data,local=setup
    start,go=Event(),Event();preview=U.E.preview_registered_key
    def slow(*args,**kwargs):start.set();assert go.wait(4);return preview(*args,**kwargs)
    monkeypatch.setattr(U.E,"preview_registered_key",slow)
    d=a.open_change(True);assert start.wait(1)
    try:assert not a.request_close() and a.open_change(True) is d
    finally:go.set()
    wait(app,lambda:a.dialog is None)
    assert not refresh and not list(local.iterdir()) and p.read_bytes()==data


@pytest.mark.parametrize("size",[(1440,900),(1920,1080)])
def test_full_dialog_on_production_inventory_and_palette(app,setup,size,tmp_path):
    """Render actual widgets (offscreen on CI), no desktop/personally identifying screen content.
    In CI compare geometry; when explicitly requested, retain full-size fixture PNGs in the stage.
    G4 live integration is a separate acceptance gate.
    """
    from pathlib import Path
    from PySide6.QtCore import QPoint,QRect
    from PySide6.QtGui import QFont,QPainter,QColor,QFontDatabase,QRawFont
    from ae_plugin_installer import gui,ui_inventory
    a,current,refresh,notes,idx,q,p,data,local=setup
    win=a.parent()
    # Windows offscreen QPA has no font database: explicitly load system Segoe in THIS PROCESS.
    # Fail the screenshot test instead of silently publishing empty glyph boxes.
    for font in ("segoeui.ttf","segoeuib.ttf"):
        assert QFontDatabase.addApplicationFont(str(Path(os.environ["SystemRoot"])/"Fonts"/font))>=0
    raw=QRawFont.fromFont(QFont("Segoe UI",9))
    assert raw.isValid() and all(raw.supportsCharacter(ord(c)) for c in "АЯбю01BCC")
    app.setStyle("Fusion");app.setPalette(gui.dark_palette());app.setFont(QFont("Segoe UI",9))
    app.setStyleSheet(gui.QSS)
    pane=ui_inventory.InventoryPane(None);pane.setStyleSheet(ui_inventory.STYLES)
    win.setCentralWidget(pane);pane.show_snapshot(idx);pane.tree.expandAll();win.resize(*size);app.processEvents()
    matches=pane.tree.findItems("Borders",Qt.MatchFlag.MatchContains|Qt.MatchFlag.MatchRecursive,1)
    assert len(matches)==1
    pos=pane.tree.visualRect(pane.tree.indexFromItem(matches[0],1)).center()
    QTest.mouseClick(pane.tree.viewport(),Qt.MouseButton.LeftButton,pos=pos)
    assert pane.selected_count==1
    enable,disable,settings,_=pane.mutation_buttons
    for b in (enable,disable,settings):b.setEnabled(True)
    enable.clicked.connect(lambda:a.open_change(True));disable.clicked.connect(lambda:a.open_change(False))
    settings.clicked.connect(a.open_info);assert win.size().width()==size[0]
    for button,mode in ((enable,"preview"),(settings,"info")):
        click(button);wait(app,lambda:a.dialog is not None and a.dialog.phase==mode)
        d=a.dialog
        # Both GUI workers tested above still call exactly the public W4 or read-only E3 path.
        app.processEvents()
        geo=win.geometry();d.move(geo.center()-d.rect().center());app.processEvents()
        assert d.detail.isVisible() and all(d.rect().contains(w.geometry()) for w in
                  (d.title,d.detail,d.cancel,d.consent if mode=="preview" else d.guide))
        assert not d.detail.text().count("?") and "BCC_BORDERS" in d.detail.text()
        # Separate Qt top-level windows: composite their actual native-size Qt grabs,
        # not desktop captures or simulated HTML; never capture unrelated windows.
        base=win.grab();dialog=d.grab()
        assert base.width()==size[0] and base.height()==size[1] and base.devicePixelRatio()==1
        to=win.mapFromGlobal(d.mapToGlobal(QPoint(0,0)))
        assert win.rect().contains(QRect(to,d.size()))
        painter=QPainter(base);painter.setPen(QColor("#535353"))
        painter.drawRect(QRect(to,d.size()).adjusted(-1,-1,0,0));painter.drawPixmap(to,dialog);painter.end()
        dest=tmp_path
        if os.environ.get("PI_W5_CAPTURE")=="1":
            root=Path(__file__).resolve().parents[1]
            assert root.name=="pi-w5-qt-saved-key-20261223"
            dest=root/"w5-screens";dest.mkdir(exist_ok=True)
            assert not dest.is_symlink() and not dest.is_junction() and dest.resolve().parent==root
        assert base.save(str(dest/f"saved-key-{mode}-{size[0]}x{size[1]}.png"),"PNG")
        d.reject();wait(app,lambda:a.dialog is None)
    assert p.read_bytes()==data and not list(local.iterdir()) and not refresh

