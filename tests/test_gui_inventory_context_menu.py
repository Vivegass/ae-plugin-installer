"""MainWindow context menu: synthetic inventory and accepted controllers only."""
from pathlib import Path
import os
import pytest
from PySide6.QtCore import QPoint, Qt, QTimer
from PySide6.QtGui import QContextMenuEvent, QFont, QFontDatabase
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
from ae_plugin_installer import gui, core, inventory as I, ui_aex_catalog as K
from test_inventory_ui import app, close_fixture_windows, wait_for, click_cell, snap
from test_gui_read_ports import wiring
from test_gui_aex_catalog_binding import model, window, select, offers
from test_ui_aex_catalog import ack, A, B, RA
from test_ui_cep_mutation import package, tree, click, wait

scan_fixture = I.scan


def leaf(p, row):
    return next(it for it,r in p._leaves.values() if r.physical_id==row.physical_id)


def context(app,w,p,it,fn):
    """Send an actual Qt context-menu event to the tree viewport. A timer
    observes/clicks the real nested popup and always dismisses it on failure."""
    point=p.tree.visualRect(p.tree.indexFromItem(it,1)).center()
    assert p.tree.itemAt(point) is it
    errors=[];seen=[]
    def on_popped():
        m=w._inventory_popup
        try:
            assert m is not None and m.isVisible()
            seen.append(True);fn(m)
        except BaseException as e:
            errors.append(e)
            if m is not None:m.close()
        finally:
            if m is not None and m.isVisible():m.close()
    QTimer.singleShot(0,on_popped)
    ev=QContextMenuEvent(QContextMenuEvent.Reason.Mouse,point,p.tree.viewport().mapToGlobal(point))
    QApplication.sendEvent(p.tree.viewport(),ev)
    app.processEvents()
    if errors:raise errors[0]
    assert seen==[True] and w._inventory_popup is None


def act(m,name):
    a=next(x for x in m.actions() if x.objectName()=="InventoryContext"+name)
    return a


def choose(m,name):
    a=act(m,name)
    assert a.isEnabled()
    QTest.mouseClick(m,Qt.MouseButton.LeftButton,pos=m.actionGeometry(a).center())


def test_context_exact_aex_fixture_goes_through_existing_confirm(app,model):
    _,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        # Initially checked A; right-click other B must target B, never A.
        select(p,a);offers(port,a,b)
        context(app,w,p,leaf(p,b),lambda m:choose(m,"Delete"))
        wait_for(app,lambda:w._aex_ctrl.phase is K.Phase.REVIEW)
        c=w._aex_ctrl;panel=w._aex_panel
        assert c.offer.selection.physical==b.physical_id and c.offer.entry.item.key==B
        assert not panel.check.isChecked() and not panel.execute.isEnabled()
        assert not any(v is K.Verb.PUT for v,k in port.calls)
        panel.check.setChecked(True);port.answers.append(ack(K.Verb.PUT,RA));panel.execute.click()
        wait_for(app,lambda:c.phase is K.Phase.DONE and not w._aex_reconcile_pending)
        assert [x for x in port.calls if x[0] is K.Verb.PUT]==[(K.Verb.PUT,B)]
        assert a.location.read_bytes()==b.location.read_bytes()==b"fixture!"
    finally:w.close()


def test_checked_multiselect_retained_without_delete_or_first_file_fallback(app,model):
    _,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        select(p,a);click_cell(p,leaf(p,b),1);assert p.selected_count==2
        before=set(p._selected)
        def inspect(m):
            assert not act(m,"Delete").isEnabled()
            assert "нескольких" in act(m,"Reason").text()
            assert p._selected==before and p.selected_count==2
        context(app,w,p,leaf(p,a),inspect)
        assert p._selected==before and not port.calls and w._aex_ctrl.offer is None
    finally:w.close()


@pytest.mark.parametrize("change",["filter","tab","collapse","new_scan","hide","selection"])
def test_open_menu_cannot_dispatch_after_context_transition(app,model,change):
    _,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        select(p,a);offers(port,a,b)
        def stale(m):
            old=act(m,"Delete");assert old.isEnabled()
            if change=="filter":p.search.setText("missing");p.search.clear()
            elif change=="tab":w.workspace_tabs.setCurrentWidget(w.history_pane);w.workspace_tabs.setCurrentWidget(p)
            elif change=="collapse":p.tree.collapseAll();p.tree.expandAll()
            elif change=="new_scan":p.show_snapshot(sn)
            elif change=="hide":w.hide();w.show()
            else:select(p,b);select(p,a)
            # Even a delayed signal from the old QAction has no direct route.
            old.trigger()
        context(app,w,p,leaf(p,a),stale);app.processEvents()
        assert not port.calls and w._aex_ctrl.offer is None and not l.pending
    finally:w.close()


def test_real_user_cep_context_invokes_existing_quarantine_confirmation_and_restore(package,app,wiring,monkeypatch):
    folder,home,key=package;uid=folder.stat().st_ino
    sn=scan_fixture([I.ScanRoot("cep_user",folder.parent)])
    monkeypatch.setattr(core,"is_admin",lambda:False)
    w=gui.MainWindow([]);w.resize(1440,900);w.show();p=w.inventory_pane;h=w.history_pane
    try:
        w.workspace_tabs.setCurrentWidget(p);p.show_snapshot(sn);p.tree.expandAll()
        it,=tuple(it for it,row in p._leaves.values())
        context(app,w,p,it,lambda m:choose(m,"Delete"))
        d=w._cep_actions.dialog;assert d is not None
        wait(app,lambda:d.phase!="busy")
        assert d.phase=="view" and d.view.origin==str(folder) and folder.exists()
        assert not d.consent.isChecked() and not d.apply_btn.isEnabled()
        click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=="done")
        assert not folder.exists() and not p._entries and not wiring.scan
        d.reject();w.workspace_tabs.setCurrentWidget(h);h.cep_history.click()
        d=w._cep_actions.dialog;wait(app,lambda:d.phase=="history")
        d.list.setCurrentRow(0);click(d.inspect_btn);wait(app,lambda:d.preview_btn.isEnabled())
        click(d.preview_btn);wait(app,lambda:d.phase=="view")
        click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=="done")
        assert folder.stat().st_ino==uid and (folder/"index.html").read_bytes()==b"fixture payload"
        d.reject()
    finally:w.close()


def test_machine_cep_and_aex_and_bundled_mocha_are_not_real_delete_routes(package,app,wiring,monkeypatch,tmp_path):
    folder,home,key=package
    inside=tmp_path/"Adobe After Effects 2026"/"Support Files"/"Plug-ins"
    phys=inside/"physarum.aex";mocha=inside/"Effects"/"mochaAE"/"mochashape4ae_adobe.aex"
    for f in (phys,mocha):f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(b"fixture")
    sn=scan_fixture([I.ScanRoot("cep_x86",folder.parent),I.ScanRoot("ae_plugins",inside)])
    monkeypatch.setattr(core,"is_admin",lambda:False)
    w=gui.MainWindow([]);w.show();p=w.inventory_pane;w.workspace_tabs.setCurrentWidget(p)
    try:
        p.show_snapshot(sn);p.tree.expandAll()
        rows={r.relative.name:(it,r) for it,r in p._leaves.values()}
        for name,expected in [(folder.name,"общей папки CEP"),(phys.name,"AEX"),(mocha.name,"Mocha AE")]:
            def inspect(m):
                assert not act(m,"Delete").isEnabled()
                assert expected in act(m,"Reason").text()
                assert "Только предпросмотр" in act(m,"Preview").toolTip()
            context(app,w,p,rows[name][0],inspect)
            assert w._cep_actions.dialog is None and w._aex_ctrl is None
        assert folder.exists() and phys.exists() and mocha.exists()
    finally:w.close()


def test_open_location_is_containing_folder_only(app,model,monkeypatch):
    _,sn,a,b=model;w,p,port,l=window(app,model);calls=[]
    monkeypatch.setattr(gui.QDesktopServices,"openUrl",lambda url:calls.append(url.toLocalFile()) or True)
    try:
        select(p,a)
        context(app,w,p,leaf(p,b),lambda m:choose(m,"Location"))
        assert calls==[str(b.location.parent)] or calls==[b.location.parent.as_posix()]
        assert not port.calls and a.location.is_file() and b.location.is_file()
    finally:w.close()


def test_registered_products_action_never_passes_selected_file(app,model,wiring,monkeypatch):
    from PySide6.QtWidgets import QDialog
    from ae_plugin_installer import ui_registered_products
    _,sn,a,b=model;calls=[]
    def fake(owner):
        d=QDialog(owner);d.show();calls.append(owner);return d
    monkeypatch.setattr(ui_registered_products,"open_registered_product_picker",fake)
    monkeypatch.setattr(core,"is_admin",lambda:False)
    w=gui.MainWindow([]);w.show();p=w.inventory_pane;w.workspace_tabs.setCurrentWidget(p)
    try:
        p.show_snapshot(sn);p.tree.expandAll()
        context(app,w,p,leaf(p,a),lambda m:choose(m,"Programs"))
        assert calls==[w] and w._registered_picker is not None
        w._registered_picker.reject()
    finally:w.close()


def test_preview_is_existing_read_only_entry_not_a_delete_alias(app,model,wiring,monkeypatch):
    _,sn,a,b=model;calls=[]
    monkeypatch.setattr(core,"is_admin",lambda:False)
    w=gui.MainWindow([]);w.show();p=w.inventory_pane;w.workspace_tabs.setCurrentWidget(p)
    try:
        p.show_snapshot(sn);p.tree.expandAll()
        def spy(kind):
            request,provider=p._pending_menu[kind]
            assert request==p._preview_request(kind)
            calls.append((kind,request.selected))
        monkeypatch.setattr(p,"_request_preview",spy)
        context(app,w,p,leaf(p,a),lambda m:choose(m,"Preview"))
        assert len(calls)==1 and calls[0][0]=="artifact" and len(calls[0][1])==1
        assert w._cep_actions.dialog is None and w._aex_ctrl is None
    finally:w.close()


@pytest.mark.parametrize("size",[(1182,792),(1440,900),(1920,1080)])
def test_context_visible_at_user_and_full_desktop_sizes(app,model,tmp_path,size):
    _,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        for n in ("segoeui.ttf","segoeuib.ttf","seguisb.ttf"):
            assert QFontDatabase.addApplicationFont(str(Path(os.environ["SystemRoot"])/"Fonts"/n))>=0
        app.setStyle("Fusion");app.setPalette(gui.dark_palette());app.setFont(QFont("Segoe UI",9));app.setStyleSheet(gui.QSS)
        w.resize(*size);app.processEvents()
        def capture(m):
            for name in ("Delete","Preview","Location","Enable","Disable","EffectInfo"):
                a=act(m,name);rect=m.actionGeometry(a)
                assert a.isVisible() and not rect.isEmpty() and m.rect().contains(rect)
            assert m.width()<=size[0] and m.height()<=size[1]
            assert w.size().toTuple()==size
            assert w.grab().save(str(tmp_path/f"context-main-{size[0]}.png"))
            assert m.grab().save(str(tmp_path/f"context-popup-{size[0]}.png"))
        context(app,w,p,leaf(p,a),capture)
        assert not port.calls
    finally:w.close()
