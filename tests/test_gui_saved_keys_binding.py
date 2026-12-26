"""G6a: real lower bar -> W5 -> W4 in a test-minted NTFS+prefs scope only."""
from contextlib import contextmanager
from time import sleep, monotonic
from threading import Event
import pytest
from PySide6.QtCore import QCoreApplication,QEvent,QPoint,Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication
from ae_plugin_installer import core, gui, inventory as I, native_ae_scope as H, saved_effect_key_write as W
from test_gui_read_ports import wiring
from test_inventory_ui import app, snap, wait_for, close_fixture_windows
from test_native_ae_scope import tree
from test_saved_effect_key_write import sandbox
from test_ui_ae_key_mutation import wait, click
scan=I.scan
open_display=H.open_registered_display

@pytest.fixture
def rig(tree,wiring,app,monkeypatch):
    # Win32 KnownFolders, registered host, users, process table and SQLite readers
    # are replaced by known private scopes before creating the first MainWindow.
    monkeypatch.setattr(core,"is_admin",lambda:False)
    monkeypatch.setattr(I,"scan",scan)
    with sandbox(tree,monkeypatch) as (idx,q,original,prefs,local):
        monkeypatch.setattr(core,"find_ae_installs",lambda:list(idx.ae_hosts))
        monkeypatch.setattr(H,"open_registered_display",open_display)
        monkeypatch.setattr(I,"scan",lambda *_a,**_k: idx)
        w=gui.MainWindow([]);w.resize(1440,900);w.show();p=w.inventory_pane;w.workspace_tabs.setCurrentWidget(p)
        try:
            p.show_snapshot(idx);p.tree.expandAll();app.processEvents()
            it=next(it for it,r in p._leaves.values() if r.relative.name=="Borders.aex")
            p._activate(it,1);wait(app,lambda:not p._saved_jobs)
            yield w,p,it,prefs,original,local,idx
        finally:
            a=getattr(w,"_key_actions",None)
            if a and a.dialog:
                wait(app,lambda:a.dialog.phase!="applying");a.request_close();wait(app,lambda:a.dialog is None)
            wait(app,lambda:not p.running and not p._saved_jobs)
            w.close();app.processEvents()

def test_real_bottom_bar_info_apply_and_reconcile(rig,app):
    w,p,it,prefs,old,local,idx=rig
    enable,disable,info=p.mutation_buttons[:3]
    assert all(b.isEnabled() for b in (enable,disable,info))
    assert all(b.parentWidget() is p.action_bar for b in (enable,disable,info,p.clear_button,p.preview_button))
    info.click();d=w._key_actions.dialog;wait(app,lambda:d.phase=="info")
    assert "00" in d.detail.text() and "Manage Effects" in d.guide.text() and not d.apply_btn.isVisible()
    d.reject();wait(app,lambda:w._key_actions.dialog is None)
    enable.click();d=w._key_actions.dialog;wait(app,lambda:d.phase=="preview")
    assert d.cancel.isDefault() and not d.apply_btn.isEnabled() and not list(local.iterdir())
    click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=="done");wait_for(app,lambda:not p.running)
    assert prefs.read_bytes()==old.replace(b'\t"isEnabled" = 00',b'\t"isEnabled" = 01') and "перезапуск" in d.status.text()
    assert p.selected_count==0 and not enable.isEnabled()
    d.reject();wait(app,lambda:w._key_actions.dialog is None)
    p.tree.expandAll();row=next(it for it,r in p._leaves.values() if r.relative.name=="Borders.aex")
    p._activate(row,1);wait(app,lambda:not p._saved_jobs);disable.click();d=w._key_actions.dialog
    wait(app,lambda:d.phase=="preview");assert not d.apply_btn.isEnabled()
    click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=="done");wait(app,lambda:not p.running)
    assert prefs.read_bytes()==old
    d.reject();wait(app,lambda:w._key_actions.dialog is None)
    w.workspace_tabs.setCurrentWidget(w.history_pane);w.history_pane.key_history.click()
    d=w._key_actions.dialog;wait(app,lambda:d.phase=="history");assert not d.apply_btn.isVisible()
    d.reject()

@pytest.mark.parametrize("event",["collapse_expand","filter_back","tab_back","host_back","rescan","hidden"])
def test_stale_cannot_submit_after_ui_transition(rig,app,event):
    w,p,it,prefs,old,local,idx=rig;a=w._key_actions;p.mutation_buttons[0].click();d=a.dialog
    wait(app,lambda:d.phase=="preview");click(d.consent);assert d.apply_btn.isEnabled()
    if event=="collapse_expand":p.tree.collapseAll();p.tree.expandAll()
    if event=="filter_back":p.search.setText("Borders");p.search.clear()
    if event=="tab_back":w.workspace_tabs.setCurrentWidget(w.history_pane);w.workspace_tabs.setCurrentWidget(p)
    if event=="host_back":
        current=p._saved_host;p.set_saved_host(None);p.set_saved_host(current)
    if event=="rescan":p.show_snapshot(idx)
    if event=="hidden":it.setHidden(True)
    d.submit();assert d.phase=="stale" and prefs.read_bytes()==old and not list(local.iterdir())

def test_accepted_operation_blocks_main_close(rig,app,monkeypatch):
    w,p,it,prefs,old,local,idx=rig; entered=Event();release=Event();_put=W._put
    def hold(*args):
        if args[3]=="prepared.json":entered.set();assert release.wait(5)
        return _put(*args)
    monkeypatch.setattr(W,"_put",hold);p.mutation_buttons[0].click();d=w._key_actions.dialog
    wait(app,lambda:d.phase=="preview");click(d.consent);click(d.apply_btn)
    try:
        wait(app,lambda:entered.is_set());assert d.phase=="applying" and not w.close() and w.isVisible()
    finally:release.set()
    wait(app,lambda:d.phase=="done")

@pytest.mark.parametrize("mode",["sandbox","injected","admin"])
def test_no_writer_in_other_modes(wiring,app,monkeypatch,tmp_path,mode):
    monkeypatch.setattr(core,"is_admin",lambda:mode=="admin")
    kw={"sandbox":tmp_path} if mode=="sandbox" else {"inventory_provider":lambda c: wiring.snap} if mode=="injected" else {}
    w=gui.MainWindow([],**kw);w.show();w.workspace_tabs.setCurrentWidget(w.inventory_pane)
    assert w._key_actions is None and not any(b.isEnabled() for b in w.inventory_pane.mutation_buttons[:3])
    assert not w.history_pane.key_history.isVisible();w.close()
