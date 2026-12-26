"""History UI: explicit fixture sources, no user DB/files or external program."""
import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from threading import Event, enumerate as threads
import sqlite3
import time

import pytest
from PySide6.QtCore import QCoreApplication, QEvent, QSettings, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton
from ae_plugin_installer import gui, inventory, ui_history as H
from ae_plugin_installer.receipts import ReceiptStore, Scope
from ae_plugin_installer.legacy_history import LegacyHistory, SourceSlot

@pytest.fixture(scope="module")
def app():
    existing = QApplication.instance()
    a = existing or QApplication([])
    yield a
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    a.processEvents()
    if existing is None:
        a.shutdown()

@pytest.fixture(autouse=True)
def close_fixture_widgets(app):
    yield
    for w in app.topLevelWidgets():
        if isinstance(w, (H.HistoryPane,gui.MainWindow)):
            w.close()
            w.deleteLater()
    QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete)
    app.processEvents()

def wait(app, test):
    end = time.monotonic()+5
    while time.monotonic()<end and not test():
        QTest.qWait(8)
        app.processEvents()
    assert test()

def shown(w):
    return " ".join(w.table.item(r,c).text()
                    for r in range(w.table.rowCount()) for c in range(w.table.columnCount()))

def test_default_main_no_reads_and_logs_separate(app, tmp_path, monkeypatch):
    monkeypatch.setattr(gui,"QSettings",lambda *a:QSettings(str(tmp_path/"prefs.ini"),QSettings.Format.IniFormat))
    monkeypatch.setattr(gui.core,"find_ae_installs", lambda:[])
    monkeypatch.setattr(gui.core,"ofx_hosts_installed", lambda:False)
    monkeypatch.setattr(gui.core,"extractor_summary",lambda:"fixture")
    monkeypatch.setattr(gui,"dark_title_bar",lambda *_:None)
    def denied(*a,**kw):
        pytest.fail("unexpected profile or DB open")
    monkeypatch.setattr(ReceiptStore,"open_fixture",denied)
    monkeypatch.setattr(LegacyHistory,"open_fixture",denied)
    old=[]
    monkeypatch.setattr(gui.MainWindow,"open_log_file",lambda self:old.append(True))
    w=gui.MainWindow([],sandbox=str(tmp_path))
    w.show()
    w.log("info","live-fixture")
    next(b for b in w.findChildren(QPushButton) if b.text()=="Журнал установок").click()
    h=w.history_pane
    assert w.workspace_tabs.currentWidget() is h
    assert not h.reload.isEnabled() and not h.import_button.isEnabled() and h.table.rowCount()==0
    assert "не подключ" in h.status.text().lower() and "live-fixture" in w.log_view.toPlainText()
    h.old_txt.click()
    assert old==[True]
    w.log_view.clear()
    assert h.table.rowCount()==0
    w.close()

def test_explicit_import_two_sources_project_fields_only(app,tmp_path):
    scope=Scope("user","S-1-5-21-22")
    db=tmp_path/"receipts.sqlite"
    importer=H.FixtureTxtImporter(tmp_path,scope);legacy=importer.database
    with ReceiptStore.open_fixture(db,scope) as r:
        r.begin_run("R1","secret-instance","Secret Plugin","install",scope.sid)
        r.finish_run("R1")
    root=tmp_path/"FixtureMedia"
    root.mkdir(); (root/"One.aex").write_bytes(b"fixture")
    snap=inventory.scan([inventory.ScanRoot("mediacore",root)])
    line=f"2026-10-22 08:38:10  PrivateArchive.zip: One.aex -> {root/'One.aex'}\r\n"
    (importer.root/"install_log.txt").write_bytes(line.encode())
    (importer.root/"dist"/"install_log.txt").write_bytes(line.encode())
    read_calls=[]
    def receipts(control):
        read_calls.append("receipt")
        with ReceiptStore.open_fixture(db,scope) as r:
            events=list(r.history())
            events[0]=H.ReceiptView(events[0],"Sample FX")
            return events
    def logs(control):
        read_calls.append("legacy")
        with LegacyHistory.open_fixture(legacy,scope) as r:return r.history(snap)
    w=H.HistoryPane(H.HistorySources(H.ReadOnly(receipts),H.ReadOnly(logs),importer,"user"))
    w.show()
    assert read_calls==[]
    w.reload.click(); wait(app,lambda:not w.busy)
    assert w.table.rowCount()==2
    w.import_actions[SourceSlot.EXE].trigger(); wait(app,lambda:not w.busy)
    assert w.table.rowCount()==3 and "TXT · исходники" not in shown(w)
    w.import_actions[SourceSlot.SOURCE].trigger(); wait(app,lambda:not w.busy)
    w.import_actions[SourceSlot.SOURCE].trigger(); wait(app,lambda:not w.busy)
    assert w.table.rowCount()==4
    raw=shown(w)
    for secret in ("PrivateArchive","secret-instance",str(root),"S-1-5","Secret Plugin"):
        assert secret not in raw
    assert "Sample FX" in raw
    assert all(w.table.item(r,1).text()=="—" for r in (2,3))
    assert "UTC" in raw and "местное" in raw and "копия" in raw
    assert "установлен" not in raw.lower()
    w.set_inventory_revision(snap.revision)
    assert "путь" in shown(w).lower()
    w.set_inventory_revision("new-inventory")
    assert "повторная сверка" in shown(w).lower()
    assert not w.table.isSortingEnabled()  # do not mix local clock with receipt UTC
    for width,height in ((1440,900),(1920,1080)):
        w.resize(width,height);app.processEvents()
        assert w.table.width()>width*.8 and w.old_txt.isVisible()
    w.close()

def test_busy_error_private_disconnected_and_pages(app):
    seen,release=Event(),Event()
    def broken(control):
        raise ValueError("private path and token")
    def receipts(control):
        seen.set(); release.wait(3)
        return [{"sequence":n,"event_type":"report","utc":"2026-10-22T12:00:00+00:00",
                 "request_id":"secret","subject":"secret","data":{"step_count":1,"private":"secret"}}
                for n in range(1,212)]
    w=H.HistoryPane(H.HistorySources(H.ReadOnly(receipts),H.ReadOnly(broken),None,"user"))
    w.reload.click();wait(app,seen.is_set)
    assert not w.reload.isEnabled() and not w.import_button.isEnabled()
    release.set();wait(app,lambda:not w.busy)
    assert w.table.rowCount()==100 and w.next_page.isEnabled()
    assert "недоступ" in w.status.text().lower() and "private" not in w.status.text()
    w.next_page.click();w.next_page.click()
    assert w.table.rowCount()==11 and not w.next_page.isEnabled()
    assert "secret" not in shown(w)
    w.kind_filter.setCurrentIndex(2)
    assert w.table.rowCount()==0 and not w.previous_page.isEnabled()
    w.close()

def test_raw_writer_never_enters_history_callback(app):
    invoked=[]
    w=H.HistoryPane(H.HistorySources(lambda:(),lambda:(),lambda slot:invoked.append(slot),"user"))
    assert not w.import_button.isEnabled()
    w.import_actions[SourceSlot.EXE].trigger()
    assert not invoked
    w.close()

def test_main_defers_close_during_locked_atomic_import(app,tmp_path,monkeypatch):
    s=Scope("user","S-1-5-21-19")
    source=H.FixtureTxtImporter(tmp_path,s)
    (source.root/"install_log.txt").write_bytes(b"2026-10-22 08:38:10  Test.zip: ls -> C:/Fixture.aex\r\n")
    monkeypatch.setattr(gui,"QSettings",lambda *a:QSettings(str(tmp_path/"prefs.ini"),QSettings.Format.IniFormat))
    monkeypatch.setattr(gui.core,"find_ae_installs", lambda:[])
    monkeypatch.setattr(gui.core,"ofx_hosts_installed", lambda:False)
    monkeypatch.setattr(gui.core,"extractor_summary",lambda:"fixture")
    monkeypatch.setattr(gui,"dark_title_bar",lambda *_:None)
    w=gui.MainWindow([],sandbox=str(tmp_path),history_sources=H.HistorySources(
                       None,H.ReadOnly(lambda control:()),source,"user"))
    w.show()
    h=w.history_pane
    entered=Event()
    orig=LegacyHistory.open_fixture.__func__
    def traced(cls,*args,**kwargs):
        entered.set()
        return orig(cls,*args,**kwargs)
    monkeypatch.setattr(LegacyHistory,"open_fixture",classmethod(traced))
    lock=sqlite3.connect(source.database,isolation_level=None)
    try:
        lock.execute("BEGIN IMMEDIATE")
        h.import_actions[SourceSlot.SOURCE].trigger()
        assert entered.wait(1)
        assert not w.close() and w.isVisible()
        assert w.workspace_tabs.currentWidget() is h and "не закрыто" in h.status.text()
        wait(app,lambda:not h.busy)
        assert "не подтверждён" in h.status.text()
        assert w.close() and not w.isVisible()
        assert not any(t.name=="PiHistoryFixtureWrite" for t in threads())
        lock.execute("ROLLBACK")
        assert lock.execute("select count(*) from observations").fetchone()==(0,)
    finally:
        lock.close()

def test_read_deadline_close_and_no_late_page(app):
    started,release,stopped=Event(),Event(),Event()
    def read(control):
        started.set()
        # Even a defective read-only port cannot hold shutdown or update a later view.
        release.wait(2)
        assert control.cancelled
        stopped.set()
        return [{"sequence":1,"event_type":"report"}]
    w=H.HistoryPane(H.HistorySources(H.ReadOnly(read,.14)))
    w.show()
    w.reload.click()
    assert started.wait(1)
    wait(app,lambda:not w.busy)
    assert "истекло" in w.status.text()
    assert w.close()
    assert all(t.daemon for t in threads() if t.name=="PiHistoryReadOnly")
    release.set();wait(app,stopped.is_set)
    assert w.table.rowCount()==0
