"""G4: explicit real MainWindow routes on private fixture trees; no Adobe, Windows Settings, or user profile."""
from dataclasses import replace
from threading import current_thread, main_thread
from unittest.mock import Mock
import json
import shutil
import pytest
from PySide6.QtCore import Qt
from ae_plugin_installer import gui, core, inventory as I, install_origin as O, install_audit as A
from ae_plugin_installer import ui_registered_products as products
from test_install_origin import job, case, roots
from test_install_audit import inspect_db
from test_gui_read_ports import wiring
from test_gui_install_audit import wire, Wire
from test_inventory_ui import app, snap, wait_for, close_fixture_windows
from test_ui_cep_mutation import package, tree, click, wait
from test_native_preview_ui import idle

scan_fixture = I.scan


def test_legacy_gui_never_observes_or_claims_copy_even_if_file_changed(app,wiring,job,monkeypatch):
    c=job; sequence=[]; real_before=O.before_copy;real_after=O.after_copy
    def before(*args,**kw):
        sequence.append(('before',kw['request_id']))
        return real_before(*args,**kw)
    def after(*args,**kw):
        sequence.append(('after',kw['request_id']))
        return real_after(*args,**kw)
    monkeypatch.setattr(O,'before_copy',before);monkeypatch.setattr(O,'after_copy',after)
    def dispatch():
        sequence.append(('dispatch',None));shutil.copy2(c.file,c.target)
    launch=wire(monkeypatch,('copy',),after_send=dispatch)
    def events(_):
        yield '{"t":"archive_start","i":0}'
        yield json.dumps(dict(t='archive_done',i=0,result=c.outcome.to_dict()))
        yield '{"t":"done"}'
    monkeypatch.setattr(Wire,'__iter__',events)
    monkeypatch.setattr(core,'ae_running',lambda:False)
    monkeypatch.setattr(core,'ae_install_root',lambda path:c.host if path==c.host else None)
    w=gui.MainWindow([]);monkeypatch.setattr(w,"message_box", lambda *args:None);monkeypatch.setattr(w,'ae_roots',lambda:[c.host])
    e=gui.Entry(1,c.plan.archive,tmp=c.src,plan=c.plan,status='ready');w.entries[e.id]=e
    try:
        w.start_install([e]);wait(app,lambda:w.session is None)
        assert e.last_result==c.outcome and e.status=='needs_review' and launch.call_count==1
        assert sequence==[('dispatch',None)] and c.target.read_bytes()==c.file.read_bytes()
        from ae_plugin_installer import user_history_store as H
        assert not (c.home/H.APP_DIR/H.NAMES['receipts']).exists()
    finally:
        w.close()


def select_panel(p, sn):
    p.show_snapshot(sn)
    (item,_),=p._leaves.values()
    assert item.parent() is not None  # CEP type folder must be explicitly opened.
    p.tree.expandAll()
    rect=p.tree.visualItemRect(item)
    assert not item.isHidden() and rect.isValid() and p.tree.viewport().rect().intersects(rect)
    p._activate(item,1)
    p._capture_preview_menu()
    assert p.current_cep_selection() is not None


def test_mainwindow_selected_cep_confirm_restore_refresh_only(package,app,wiring,monkeypatch):
    folder,home,key=package;uid=folder.stat().st_ino
    sn=scan_fixture([I.ScanRoot('cep_user',folder.parent)])
    monkeypatch.setattr(core,'is_admin',lambda:False)
    w=gui.MainWindow([]);w.resize(1440,900);w.show();p=w.inventory_pane;h=w.history_pane
    try:
        w.workspace_tabs.setCurrentWidget(p);select_panel(p,sn)
        assert p.cep_quarantine.isEnabled() and w._cep_actions.dialog is None
        p.cep_quarantine.trigger();d=w._cep_actions.dialog;wait(app,lambda:d.phase!='busy')
        assert d.phase=='view' and d.view.origin==str(folder) and folder.exists() and not d.apply_btn.isEnabled()
        click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=='done')
        assert not folder.exists() and not p._entries and not wiring.scan
        d.reject();w.workspace_tabs.setCurrentWidget(h);h.cep_history.click()
        d=w._cep_actions.dialog;wait(app,lambda:d.phase=='history')
        assert d.list.count()==1 and not d.preview_btn.isEnabled()
        d.list.setCurrentRow(0);click(d.inspect_btn);wait(app,lambda:d.preview_btn.isEnabled())
        click(d.preview_btn);wait(app,lambda:d.phase=='view');assert not d.apply_btn.isEnabled()
        click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=='done')
        assert folder.stat().st_ino==uid and (folder/'index.html').read_bytes()==b'fixture payload'
        d.reject()
    finally:w.close()


def test_menu_claim_changes_do_not_retarget_and_group_not_explicit_leaf(package,app,wiring,monkeypatch):
    folder,home,key=package;sn=scan_fixture([I.ScanRoot('cep_user',folder.parent)])
    monkeypatch.setattr(core,'is_admin',lambda:False)
    w=gui.MainWindow([]);p=w.inventory_pane;w.show();w.workspace_tabs.setCurrentWidget(p)
    try:
        select_panel(p,sn);p.search.setText('missing');p.cep_quarantine.trigger()
        assert w._cep_actions.dialog is None and folder.exists()
        p.search.clear();p.show_snapshot(sn)
        p._selected=set(p._leaves);p._active=None;p._sync();p._capture_preview_menu()
        assert not p.cep_quarantine.isEnabled()
        p.cep_quarantine.trigger();assert w._cep_actions.dialog is None
    finally:w.close()


def test_registered_picker_uses_explicit_owner_only_no_selected_paths(app,wiring,monkeypatch):
    from PySide6.QtWidgets import QDialog
    calls=[]
    def fake(owner):
        d=QDialog(owner);d.show();calls.append(owner);return d
    monkeypatch.setattr(products,'open_registered_product_picker',fake);monkeypatch.setattr(core,'is_admin',lambda:False)
    w=gui.MainWindow([]);w.show();w.workspace_tabs.setCurrentWidget(w.inventory_pane)
    try:
        assert not calls
        w.inventory_pane.registered_programs.click();w.inventory_pane.registered_programs.click()
        assert calls==[w]
        w._registered_picker.reject();w.inventory_pane.registered_programs.click()
        assert calls==[w,w]
    finally:w.close()


@pytest.mark.parametrize('which',['sandbox','inventory','history','elevated'])
def test_nonproduction_has_no_cep_capability(app,wiring,tmp_path,monkeypatch,which):
    monkeypatch.setattr(core,'is_admin',lambda:which=='elevated')
    kwargs=({'sandbox':tmp_path/'sandbox'} if which=='sandbox' else
            {'inventory_provider':lambda _:wiring.snap} if which=='inventory' else
            {'history_sources':gui.ui_history.HistorySources()} if which=='history' else {})
    w=gui.MainWindow([],**kwargs)
    try:
        assert w._cep_actions is None and not w.history_pane.cep_history.isVisibleTo(w.history_pane)
        assert not w.inventory_pane.cep_quarantine.isEnabled() and not w.inventory_pane.registered_programs.isVisibleTo(w.inventory_pane)
    finally:w.close()


@pytest.mark.parametrize('change',['collapse_expand','individual','hidden'])
def test_grouped_panel_consent_expires_before_submit(package,app,wiring,monkeypatch,change):
    folder,home,_=package
    sn=scan_fixture([I.ScanRoot('cep_user',folder.parent)])
    sn=replace(sn,entries=(replace(sn.entries[0],group=('Suite',)),))
    monkeypatch.setattr(core,'is_admin',lambda:False)
    w=gui.MainWindow([]);p=w.inventory_pane;w.show();w.workspace_tabs.setCurrentWidget(p)
    try:
        p.show_snapshot(sn);p.tree.expandAll();(item,_),=p._leaves.values()
        p._activate(item,1);p._capture_preview_menu();old=w._current_cep_selection();assert old
        p.cep_quarantine.trigger();d=w._cep_actions.dialog;wait(app,lambda:d.phase=='view')
        click(d.consent);assert d.apply_btn.isEnabled()
        # No intervening event loop, and still the same physical target.
        if change=='collapse_expand':
            p.tree.collapseAll();p.tree.expandAll()
        elif change=='individual':
            item.parent().setExpanded(False);item.parent().setExpanded(True)
        else:
            item.setHidden(True)
        d.submit();assert d.phase=='error' and not d.busy and not d.apply_btn.isEnabled()
        assert old!=w._current_cep_selection() and folder.exists() and not list(home.iterdir())
        d.reject()
        if change!='hidden':
            p._capture_preview_menu();assert p.cep_quarantine.isEnabled() and w._current_cep_selection()
    finally:w.close()
