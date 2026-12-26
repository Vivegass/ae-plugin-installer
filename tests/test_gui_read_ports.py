"""G1: real MainWindow routing, synthetic native endpoints; never visit an Adobe/profile path."""
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from threading import current_thread, Event
from types import SimpleNamespace
import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QPushButton

from ae_plugin_installer import gui, inventory, ui_history as hist, ui_preview, native_ae_scope as scope
from ae_plugin_installer import native_user_import as importer
from ae_plugin_installer.legacy_history import SourceSlot, HistoryRow
from test_inventory_ui import app, close_fixture_windows, snap, wait_for
from test_ae_effect_display import BASE, MemoryPort
from test_saved_display_ui import idle, item


@pytest.fixture
def wiring(monkeypatch, tmp_path, snap, request):
    # This fixture substitutes the inventory+history ports. The independently added
    # native projection must not read the user's receipt store in the older GUI tests.
    # G6b native-default integration explicitly supplies the H7b "job" fixture
    # (real projection over private NTFS/SQLite, with known OS locators replaced).
    if "job" not in request.fixturenames:
        from ae_plugin_installer import install_origin
        original_begin = install_origin.begin_projection
        monkeypatch.setattr(install_origin, "begin_projection",
                            lambda snapshot, host: original_begin(snapshot, host, sandbox=tmp_path))

    hosts=[tmp_path/"Adobe After Effects 2026",tmp_path/"Adobe After Effects (Beta)"]
    snap=replace(snap,ae_hosts=tuple(hosts))
    seen=[]; opened=[]; scan=[]; writes=[]; reads=[]; links=[]; old=[]
    monkeypatch.setattr(gui,"QSettings",lambda *_:QSettings(str(tmp_path/"pi.ini"),QSettings.Format.IniFormat))
    monkeypatch.setattr(gui.core,"find_ae_installs",lambda:list(reversed(hosts)))
    monkeypatch.setattr(gui.core,"ofx_hosts_installed",lambda:False)
    monkeypatch.setattr(gui.core,"extractor_summary",lambda:"fixture")
    monkeypatch.setattr(gui,"dark_title_bar",lambda *_:None)
    monkeypatch.setattr(gui.MainWindow,"open_log_file",lambda *_:old.append(True))
    monkeypatch.setattr(inventory,"windows_roots",lambda:"fixed fixture only")
    def fake_scan(roots,*,cancelled):
        assert roots=="fixed fixture only" and current_thread().name=="PiInventoryReadOnly"
        scan.append(True)
        return snap
    monkeypatch.setattr(inventory,"scan",fake_scan)
    @contextmanager
    def open_saved(s,req):
        assert s is snap and current_thread().name=="PiSavedFlagsReadOnly"
        seen.append((s,req))
        if req.host_id != scope.registered_host_id(hosts[0]):
            yield SimpleNamespace(port=None,reason="unsupported_host_edition")
            return
        yield SimpleNamespace(port=MemoryPort(req,{key:(BASE,len(BASE),i+40) for i,key in enumerate(req.subject_ids)}))
    monkeypatch.setattr(scope,"open_registered_display",open_saved)
    class Storage:
        def readers(self,supplier):
            links.append(supplier)
            def legacy(control):
                reads.append((supplier(),current_thread().name))
                return (HistoryRow(SourceSlot.SOURCE,1,1,None,"not_observed",None,None,False),)
            return hist.HistorySources(hist.ReadOnly(lambda control:()),hist.ReadOnly(legacy),None,"user")
        def import_legacy(self,slot,control):
            assert type(slot) is SourceSlot and type(control) is hist.ReadControl and 0<control.remaining()<=3.0
            writes.append((slot,current_thread().name))
            return SimpleNamespace(added=1,pending_tail=False,diagnostic="")
    def get():
        opened.append(current_thread().name)
        return Storage()
    monkeypatch.setattr(importer,"current_user_history",get)
    return SimpleNamespace(**locals())


def tick(app,w):
    wait_for(app,lambda:not w.inventory_pane.running and idle(w.inventory_pane))


def test_default_production_connects_only_explicitly_and_reads_without_creating_on_open(app,wiring):
    f=wiring;w=gui.MainWindow([]);w.show()
    assert not (f.scan or f.seen or f.reads or f.writes)
    h=w.history_pane
    w.workspace_tabs.setCurrentWidget(h)
    assert h.reload.isEnabled() and h.import_button.isEnabled() and not f.reads
    h.reload.click();wait_for(app,lambda:not h.busy)
    before,thread=f.reads[-1]
    assert before.cancelled and not before.entries and thread=="PiHistoryReadOnly"
    w.workspace_tabs.setCurrentWidget(w.inventory_pane)
    w.inventory_pane.refresh_button.click();tick(app,w)
    assert f.scan==[True] and f.seen[-1][1].host_id==scope.registered_host_id(f.hosts[0])
    assert f.links[0]() is f.snap
    assert item(w.inventory_pane,"Independent.aex").text(2)=="\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e: \u0432\u044b\u043a\u043b."
    w.workspace_tabs.setCurrentWidget(h);h.reload.click();wait_for(app,lambda:not h.busy)
    assert f.reads[-1]==(f.snap,"PiHistoryReadOnly") and not f.writes
    next(b for b in w.findChildren(QPushButton) if b.text()=="\u0416\u0443\u0440\u043d\u0430\u043b \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043e\u043a").click()
    assert w.workspace_tabs.currentWidget() is h
    h.old_txt.click();assert f.old==[True]
    w.close()


def test_combo_and_blocked_folder_reset_invalidate_reads_without_reusing_authority(app,wiring,monkeypatch):
    f=wiring;w=gui.MainWindow([]);w.show();p=w.inventory_pane;w.workspace_tabs.setCurrentWidget(p)
    p.refresh_button.click();tick(app,w)
    assert f.seen[-1][1].host_id==scope.registered_host_id(f.hosts[0])
    w.ae_combo.setCurrentIndex(1)
    assert f.links[0]().cancelled and not p._entries and not p._saved_observed
    p.refresh_button.click();tick(app,w)
    assert f.seen[-1][1].host_id==scope.registered_host_id(f.hosts[1])
    assert item(p,"Independent.aex").text(2)=="\u041d\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u043d\u043e"
    prior=len(f.seen)
    w.ae_combo.setCurrentIndex(2)
    p.refresh_button.click();tick(app,w)
    assert len(f.seen)==prior and p._entries
    assert "\u043e\u0434\u043d\u0443 \u0432\u0435\u0440\u0441\u0438\u044e" in p.saved_status.text()
    w.settings.setValue("ae_folder",str(f.hosts[0]))
    monkeypatch.setattr(gui.core,"ae_install_root",lambda p:f.hosts[0])
    w._refresh_ae_combo()
    assert not p._entries and f.links[0]().cancelled
    p.refresh_button.click();tick(app,w)
    assert len(f.seen)==prior
    assert "\u043f\u0430\u043f\u043a" in p.saved_status.text().lower()
    w._reset_ae_folder();assert not p._entries and not p._saved_observed
    p.refresh_button.click();tick(app,w)
    assert f.seen[-1][1].host_id==scope.registered_host_id(f.hosts[0])
    w.close()


def test_sandbox_or_injected_sources_cannot_construct_native_clients(app,wiring,tmp_path):
    f=wiring
    for kwargs in ({"sandbox":str(tmp_path)}, {"inventory_provider":lambda cancelled:f.snap},
                   {"history_sources":hist.HistorySources()}):
        w=gui.MainWindow([],**kwargs);w.show()
        assert not w.history_pane.import_button.isEnabled()
        assert not f.opened and not f.seen and not f.writes
        w.close()


@pytest.mark.parametrize("slot",[SourceSlot.SOURCE,SourceSlot.EXE])
def test_one_confirmed_slot_only_cancel_no_action_then_import_then_reread(app,wiring,monkeypatch,slot):
    f=wiring;w=gui.MainWindow([]);w.show();h=w.history_pane;w.workspace_tabs.setCurrentWidget(h)
    choices=iter((False,True));asked=[]
    def confirm(me,s):
        asked.append(s)
        return next(choices)
    monkeypatch.setattr(hist.HistoryPane,"_confirm_native_txt",confirm)
    h.import_actions[slot].trigger();assert not f.writes and not h.busy and not f.reads
    h.import_actions[slot].trigger()
    wait_for(app,lambda:len(f.writes)==1 and not h.busy)
    assert asked==[slot,slot] and f.writes==[(slot,"PiHistoryUserImport")]
    assert len(f.reads)==1
    assert not w.inventory_pane._selected and not any(b.isEnabled() for b in w.inventory_pane.mutation_buttons)
    w.close()


def test_missing_sqlite_capability_does_not_disable_inventory(app,wiring,monkeypatch):
    f=wiring;monkeypatch.setattr(gui,"_history_sqlite_ready",lambda:False)
    w=gui.MainWindow([]);w.show();p=w.inventory_pane;w.workspace_tabs.setCurrentWidget(p)
    assert not w.history_pane.reload.isEnabled() and not w.history_pane.import_button.isEnabled()
    assert "SQLite" in w.history_pane.status.text() and not f.opened
    p.refresh_button.click();tick(app,w)
    assert f.seen and item(p,"Independent.aex").text(2)=="\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e: \u0432\u044b\u043a\u043b."
    w.close()



def test_cancelled_confirmation_on_close_cannot_start_worker(app,wiring,monkeypatch):
    f=wiring;w=gui.MainWindow([]);w.show();h=w.history_pane
    def close_during_dialog(me,slot):
        assert w.close()
        return True
    monkeypatch.setattr(hist.HistoryPane,"_confirm_native_txt",close_during_dialog)
    h.import_actions[SourceSlot.EXE].trigger()
    assert not h.busy and not f.writes and not w.isVisible()


def test_stale_negative_history_and_pending_read_on_invalidated_inventory(app,wiring,monkeypatch):
    f=wiring;w=gui.MainWindow([]);w.show();p=w.inventory_pane;h=w.history_pane
    w.workspace_tabs.setCurrentWidget(p);p.refresh();tick(app,w)
    h.reload.click();wait_for(app,lambda:not h.busy)
    assert h.table.item(0,4).text()==hist._LEGACY["not_observed"]
    p.invalidate()
    assert "\u043f\u043e\u0432\u0442\u043e\u0440\u043d\u0430\u044f \u0441\u0432\u0435\u0440\u043a\u0430" in h.table.item(0,4).text()
    assert f.links[0]().cancelled
    p.refresh();tick(app,w)
    assert "\u043f\u043e\u0432\u0442\u043e\u0440\u043d\u0430\u044f \u0441\u0432\u0435\u0440\u043a\u0430" in h.table.item(0,4).text()
    started=Event();release=Event();stopped=Event()
    def old_read(control):
        started.set();release.wait(3)
        if control.cancelled:
            stopped.set()
        return (HistoryRow(SourceSlot.SOURCE,1,1,None,"matched_by_path",None,None,False),)
    h._sources=replace(h._sources,legacy=hist.ReadOnly(old_read))
    h.reload.click();wait_for(app,started.is_set)
    p.invalidate();release.set();wait_for(app,stopped.is_set)
    assert "\u043f\u043e\u0432\u0442\u043e\u0440\u043d\u0430\u044f \u0441\u0432\u0435\u0440\u043a\u0430" in h.table.item(0,4).text()
    w.close()


def test_frozen_exe_offers_only_its_own_txt_and_asks_once_with_no_default(app,wiring,monkeypatch):
    f=wiring;monkeypatch.setattr(gui.sys,"frozen",True,raising=False)
    prompt=[]
    def no(parent,title,body,buttons,default):
        prompt.append((title,body,default))
        return hist.QMessageBox.StandardButton.No
    monkeypatch.setattr(hist.QMessageBox,"question",no)
    w=gui.MainWindow([]);w.show();h=w.history_pane
    assert not h.import_actions[SourceSlot.SOURCE].isEnabled()
    assert "dist" not in h.import_actions[SourceSlot.EXE].text()
    h._start(SourceSlot.SOURCE);assert not prompt and not f.writes
    h.import_actions[SourceSlot.EXE].trigger()
    assert len(prompt)==1 and prompt[0][2]==hist.QMessageBox.StandardButton.No
    assert "\u0440\u044f\u0434\u043e\u043c \u0441 \u043f\u0440\u043e\u0433\u0440\u0430\u043c\u043c\u043e\u0439" in prompt[0][1] and "\n\n" in prompt[0][1] and not f.writes
    w.close()



def test_invalid_gui_sandbox_never_starts_qt(monkeypatch, tmp_path):
    from unittest.mock import Mock
    made = []
    # The parser is the boundary under test; the desktop is never touched.
    monkeypatch.setattr(gui, "ctypes", object())
    monkeypatch.setattr(gui, "QApplication", lambda *_: made.append("app") or Mock(**{"exec.return_value":0}))
    monkeypatch.setattr(gui, "MainWindow", lambda *args: made.append(args) or Mock())
    for name in ("make_icon","dark_palette","QFont"):
        monkeypatch.setattr(gui,name,lambda *_:None)
    valid = str(tmp_path)
    bad_file=tmp_path/"file.txt";bad_file.write_text("fixture")
    for args in (["--sandbox"], ["--sandbox", ""], ["--sandbox= "], ["--sandbox", " \t"],
                 ["--sandbox", valid, "--sandbox"], ["--sandbox", valid, "--sandbox", valid],
                 ["--sandbox", "--sandbox"], ["--sandbox", str(bad_file)], ["--sandbox", "bad\0path"]):
        try:
            result = gui.run_gui(args)
        except (ValueError,SystemExit):
            pass
        else:
            assert result != 0
        assert made == []
    for args in (["clip.zip","--sandbox",valid],["--sandbox="+valid,"clip.zip"]):
        assert gui.run_gui(args)==0
        assert made==["app",(["clip.zip"],valid)]
        made.clear()


def test_only_default_main_window_can_receive_native_import(app,wiring,tmp_path):
    f=wiring;reader=hist.ReadOnly(lambda control: ())
    supplied=hist.HistorySources(legacy=reader,import_slot=hist.NativeTxtImporter())
    for sandbox,provider in ((str(tmp_path),None),(None,None),(None,lambda cancelled:f.snap)):
        w=gui.MainWindow([],sandbox=sandbox,inventory_provider=provider,history_sources=supplied)
        h=w.history_pane
        assert h._sources.legacy is reader and h.reload.isEnabled()
        assert h._sources.import_slot is None and not h._native_import and not h.import_button.isEnabled()
        assert not f.opened and not f.writes
        w.close()
    # Pure synthetic imports remain possible and are never upgraded to native.
    from ae_plugin_installer.legacy_history import Scope
    fixture=hist.FixtureTxtImporter(tmp_path,Scope("user","S-1-5-21-19"))
    w=gui.MainWindow([],sandbox=str(tmp_path),history_sources=replace(supplied,import_slot=fixture))
    assert w.history_pane._sources.import_slot is fixture and w.history_pane.import_button.isEnabled()
    assert not w.history_pane._native_import and not f.opened and not f.writes
    w.close()
