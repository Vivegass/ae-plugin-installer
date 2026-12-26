from pathlib import Path
import os,struct,hashlib
import pytest
from PySide6.QtCore import QPoint,Qt,QSettings
from PySide6.QtGui import QFont,QFontDatabase
from PySide6.QtTest import QTest
from ae_plugin_installer import gui,inventory as I,ui_aex_catalog as K
from test_inventory_ui import app,close_fixture_windows,wait_for,click_cell,snap
from test_gui_read_ports import wiring
from test_ui_aex_catalog import item,catalog,detail,ack,A,B,RA,RB,FX

real_scan=I.scan
@pytest.fixture
def model(tmp_path,wiring):
    root=tmp_path/"ProtectedFixtureMediaCore"
    paths=[root/"Universe"/"Glow.aex",root/"Sapphire"/"Glow.aex"]
    for p in paths:p.parent.mkdir(parents=True);p.write_bytes(b"fixture!")
    sn=real_scan([I.ScanRoot("mediacore",root)])
    a,b=sorted(sn.entries,key=lambda r:r.relative.parts)
    return root,sn,a,b

def window(app,model,ledger=None):
    root,sn,a,b=model
    l=ledger or K.Ledger();port=K.FixturePort(l)
    w=gui.MainWindow([],inventory_provider=lambda cancelled:sn,
                     aex_catalog_fixture=port,aex_catalog_root=root)
    w.show();w.workspace_tabs.setCurrentWidget(w.inventory_pane)
    p=w.inventory_pane;p.show_snapshot(sn);p.tree.expandAll();app.processEvents()
    assert w._cep_actions is None and w._key_actions is None and w._origin_panel is None and w._install_audit is None
    return w,p,port,l

def select(p,row):
    p.clear_selection();p.tree.expandAll()
    target,=tuple(it for it,r in p._leaves.values() if r.physical_id==row.physical_id)
    click_cell(p,target,1)
    assert p.selected_count==1

def menu_click(app,p,mode):
    menu=p.preview_button.menu()
    assert p.preview_button.isEnabled() and p._aex_actions[mode].isVisible()
    menu.popup(p.preview_button.mapToGlobal(QPoint(0,0)));app.processEvents()
    action=p._aex_actions[mode]
    assert action.isEnabled() and menu.isVisible()
    QTest.mouseClick(menu,Qt.MouseButton.LeftButton,pos=menu.actionGeometry(action).center())
    app.processEvents()

def offers(port,a,b):
    port.answers.extend([catalog(item(B,'Vendor B'),item(A,'Vendor A')),detail(b,B),detail(a,A)])

@pytest.mark.parametrize('size',[(1440,900),(1920,1080)])
def test_real_mainwindow_select_confirm_reconcile_geometry(app,model,size,tmp_path):
    root,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        # Match existing application palette and full desktop viewport.
        for n in ('segoeui.ttf','segoeuib.ttf','seguisb.ttf'):
            assert QFontDatabase.addApplicationFont(str(Path(os.environ["SystemRoot"])/"Fonts"/n))>=0
        app.setStyle("Fusion");app.setPalette(gui.dark_palette());app.setFont(QFont("Segoe UI",9));app.setStyleSheet(gui.QSS)
        w.resize(*size);app.processEvents()
        select(p,a)
        assert not port.calls and p._aex_actions['put'].isEnabled()
        # Real popup selection, full roster and separate unchecked consent.
        fx=('Crates Glow','Ambient Rays','Long Effect Name Four','Fourth Long Name')
        raw=bytearray(item(A,'Vendor A'));struct.pack_into('<I',raw,376,4)
        port.answers.extend([catalog(item(B,'Vendor B'),bytes(raw)),detail(b,B),detail(a,A,effects=fx)])
        menu_click(app,p,'put')
        wait_for(app,lambda:w._aex_ctrl.phase is K.Phase.REVIEW)
        c=w._aex_ctrl;panel=w._aex_panel;o=c.offer
        assert p._aex_review.isVisible() and not p.detail.isVisible() and panel.isVisible()
        assert o.selection.physical==a.physical_id and o.entry.item.key==A
        assert tuple(panel.effects.item(i).text() for i in range(panel.effects.count()))==fx
        assert panel.path.toolTip()==str(a.location) and ''.join(panel.path.text().splitlines()[1:])==str(a.location)
        assert panel.body.toolTip()==hashlib.sha256(b'fixture!').hexdigest()
        app.processEvents()
        assert panel.body.height() >= panel.body.fontMetrics().lineSpacing()*len(panel.body.text().splitlines())
        assert panel.path.height() >= panel.path.fontMetrics().lineSpacing()*len(panel.path.text().splitlines())
        assert not panel.check.isChecked() and not panel.execute.isEnabled()
        assert w.log_view.isVisible() and p.action_bar.isVisible() and w.size().toTuple()==size
        assert panel.path.isVisible() and panel.effects.isVisible() and panel.check.isVisible()
        png=w.grab();assert not png.isNull() and png.save(str(tmp_path/f'k6-main-{size[0]}.png'))
        QTest.mouseClick(panel.check,Qt.MouseButton.LeftButton)
        assert panel.execute.isEnabled()
        port.answers.append(ack(K.Verb.PUT,RA))
        QTest.mouseClick(panel.execute,Qt.MouseButton.LeftButton)
        wait_for(app,lambda:c.phase is K.Phase.DONE and not w._aex_reconcile_pending and p._saved_snapshot is None)
        assert port.calls[-1]==(K.Verb.PUT,A) and len([v for v,k in port.calls if v is K.Verb.PUT])==1
        assert p.selected_count==0 and l.pending is None and a.location.read_bytes()==b.location.read_bytes()==b'fixture!'
        assert p._aex_review.isVisible() and not panel.check.isChecked()
        assert c.offer is None and "\u043a\u0432\u0438\u0442\u0430\u043d\u0446\u0438\u044f" in w.log_view.toPlainText().lower()
    finally:w.close()

@pytest.mark.parametrize('change',['selection','filter','collapse','host','tab','new_scan','hide'])
def test_mainwindow_retires_confirmed_offer_real_context(app,model,change):
    root,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        select(p,a);offers(port,a,b);p._capture_preview_menu();p._aex_actions['put'].trigger()
        c=w._aex_ctrl;panel=w._aex_panel
        wait_for(app,lambda:c.phase is K.Phase.REVIEW)
        old=c.offer;panel.check.setChecked(True);assert panel.execute.isEnabled()
        if change=='selection':select(p,b);select(p,a)
        elif change=='filter':p.search.setText("not present");p.search.clear()
        elif change=='collapse':p.tree.collapseAll();p.tree.expandAll()
        elif change=='host':w.ae_combo.setCurrentIndex(1);w.ae_combo.setCurrentIndex(0)
        elif change=='tab':w.workspace_tabs.setCurrentWidget(w.history_pane);w.workspace_tabs.setCurrentWidget(p)
        elif change=='new_scan':p.show_snapshot(sn)
        else:w.hide();w.show()
        app.processEvents()
        assert c.offer is None and not c.submit(old) and not panel.check.isChecked()
        assert not p._aex_review.isVisible() and not l.pending and not any(v is K.Verb.PUT for v,k in port.calls)
    finally:w.close()

def test_stale_menu_does_not_dispatch_other_row(app,model):
    root,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        select(p,a);p._capture_preview_menu();select(p,b)
        p._aex_actions['put'].trigger();app.processEvents()
        assert not port.calls and w._aex_ctrl.offer is None
        p._capture_preview_menu();p._drop_closed_menu();p._aex_actions['put'].trigger();app.processEvents()
        assert not port.calls
    finally:w.close()

def test_fresh_window_receipts_without_inventory_selection(app,model):
    root,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        p.invalidate();assert p._saved_snapshot is None and p.selected_count==0
        port.answers += [catalog(item(RA,state=2),v=K.Verb.RECEIPTS),detail(a,RA,2)]
        menu_click(app,p,'receipts')
        c=w._aex_ctrl;panel=w._aex_panel
        wait_for(app,lambda:c.phase is K.Phase.INSPECTED)
        assert panel.isVisible() and panel.effects.count()==1 and not panel.execute.isEnabled()
        QTest.mouseClick(panel.effects.viewport(),Qt.MouseButton.LeftButton,pos=panel.effects.visualItemRect(panel.effects.item(0)).center())
        assert panel.execute.isEnabled()
        QTest.mouseClick(panel.execute,Qt.MouseButton.LeftButton)
        assert c.phase is K.Phase.REVIEW and c.offer.entry.item.key==RA and not panel.check.isChecked()
        panel.check.setChecked(True);port.answers.append(ack(K.Verb.RESTORE,RA));panel.execute.click()
        wait_for(app,lambda:c.phase is K.Phase.DONE and not w._aex_reconcile_pending)
        assert port.calls==[(K.Verb.RECEIPTS,b''),(K.Verb.DESCRIBE,RA),(K.Verb.RESTORE,RA)]
    finally:w.close()

def test_unknown_no_retry_and_recover_exact_new_receipt(app,model):
    root,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        select(p,a);offers(port,a,b);p._capture_preview_menu();p._aex_actions['put'].trigger()
        c=w._aex_ctrl;panel=w._aex_panel;wait_for(app,lambda:c.phase is K.Phase.REVIEW)
        panel.check.setChecked(True);port.answers.append(RuntimeError("lost ack"));panel.execute.click()
        wait_for(app,lambda:c.phase is K.Phase.UNCERTAIN and not w._aex_reconcile_pending)
        assert l.pending and l.uncertain and not c.preview() and p._saved_snapshot is None
        assert [v for v,k in port.calls].count(K.Verb.PUT)==1
        w.close()
        z,q,second,_=window(app,model,l)
        try:
            q.invalidate();second.answers.extend([catalog(item(RA,state=2),v=K.Verb.RECEIPTS),detail(a,RA,2)])
            q._capture_preview_menu();q._aex_actions['receipts'].trigger()
            d=z._aex_ctrl;pw=z._aex_panel;wait_for(app,lambda:d.phase is K.Phase.INSPECTED)
            pw.effects.setCurrentRow(0);pw.execute.click()
            assert d.phase is K.Phase.REVIEW and d.offer.entry.item.key==RA and not pw.check.isChecked()
            pw.check.setChecked(True);second.answers.append(ack(K.Verb.RESTORE,RA));pw.execute.click()
            wait_for(app,lambda:d.phase is K.Phase.DONE and not z._aex_reconcile_pending)
            assert not l.pending and second.calls[-1]==(K.Verb.RESTORE,RA)
        finally:z.close()
    finally:w.close()

def test_default_production_no_capability_and_old_routes_unchanged(app,model,wiring,monkeypatch):
    root,sn,a,b=model
    monkeypatch.setattr(gui.core,'is_admin',lambda:False)
    w=gui.MainWindow([])
    try:
        w.show();p=w.inventory_pane;w.workspace_tabs.setCurrentWidget(p);p.show_snapshot(sn);select(p,a)
        assert w._aex_ctrl is None and w._aex_panel is None
        assert p._aex_actions['put'].isVisible() and not p._aex_actions['put'].isEnabled()
        assert not p._aex_actions['receipts'].isVisible()
        assert "\u043a\u0430\u0442\u0430\u043b\u043e\u0433" in p.detail.text().lower()
        assert w._cep_actions is not None and w._key_actions is not None and w._origin_panel is not None
        assert p._native_factory is not None and p.preview_actions['artifact'].isEnabled()
        assert p.registered_programs.isVisible() and not p._aex_claim
        p._capture_preview_menu();p._aex_actions['put'].trigger();app.processEvents()
        assert w._aex_ctrl is None and p.last_preview is None
    finally:w.close()

@pytest.mark.parametrize('wrong',[None,object()])
def test_not_possible_to_inject_fixture_into_production(app,model,wrong):
    root,sn,a,b=model
    with pytest.raises(TypeError):gui.MainWindow([],aex_catalog_fixture=K.FixturePort(K.Ledger()),aex_catalog_root=root)
    with pytest.raises(TypeError):gui.MainWindow([],inventory_provider=lambda cancelled:sn,aex_catalog_fixture=wrong,aex_catalog_root=root)

def test_visual_wrapping_preserves_full_facts_during_splitter_resize(app,model):
    from PySide6.QtWidgets import QSplitter
    root,sn,a,b=model;w,p,port,l=window(app,model)
    try:
        # Maximum-width legal names, not merely a long narrow string.
        w.resize(1440,900);app.processEvents();select(p,a)
        raw=bytearray(item(A,'W'*40));struct.pack_into('<I',raw,376,4)
        fx=tuple('W'*38+str(i) for i in range(4))
        port.answers.extend([catalog(bytes(raw),item(B,'Other')),detail(a,A,effects=fx),detail(b,B)])
        menu_click(app,p,'put');wait_for(app,lambda:w._aex_ctrl.phase is K.Phase.REVIEW)
        panel=w._aex_panel;c=w._aex_ctrl;o=c.offer
        wait_for(app,lambda:panel.body.heightForWidth(panel.body.width())<=panel.body.height())
        raw_body=panel.body.accessibleName();assert 'W'*40 in raw_body and o.digest[:32] in raw_body
        assert panel.body.textInteractionFlags()&Qt.TextInteractionFlag.TextSelectableByMouse
        panel.check.setChecked(True);assert panel.execute.isEnabled()
        split=p._detail_box.parentWidget().parentWidget();assert isinstance(split,QSplitter)
        for widths in ([170,680,440],[170,1000,190],[170,740,330]):
            before=panel.body.width();split.setSizes(widths);app.processEvents()
            wait_for(app,lambda:panel.body.width()!=before)
            wait_for(app,lambda:not w._aex_fit_timer.isActive())
            for label in (panel.body,panel.path):
                fm=label.fontMetrics()
                actual=label.contentsRect().width()-2*label.margin()-max(0,label.indent())
                assert all(fm.horizontalAdvance(line)<=actual for line in label.text().splitlines())
                assert label.heightForWidth(label.width())<=label.height()
            assert ''.join(panel.body.text().splitlines())==''.join(raw_body.splitlines())
            assert ''.join(panel.path.text().splitlines()[1:])==str(a.location)
            assert panel.body.toolTip()==o.digest and panel.path.toolTip()==str(a.location)
            assert tuple(panel.effects.item(i).toolTip() for i in range(4))==fx
            viewport=p._aex_review.viewport()
            assert panel.width()<=viewport.width()
            assert panel.execute.mapTo(viewport,QPoint(panel.execute.width(),0)).x()<=viewport.width()
            assert panel.body.mapTo(viewport,QPoint(panel.body.width(),0)).x()<=viewport.width()
            assert c.offer is o and panel.check.isChecked() and panel.execute.isEnabled()
        assert not any(v is K.Verb.PUT for v,k in port.calls)
        sidebar=p._detail_box.parentWidget()
        assert sidebar.minimumWidth()>p._detail_min_width
        p.clear_selection();app.processEvents()
        assert not p._aex_review.isVisible() and sidebar.minimumWidth()==p._detail_min_width
    finally:w.close()
