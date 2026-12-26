"""Read-only deletion feedback; synthetic snapshots, no protected executor."""
import os
from pathlib import Path
from threading import Event

import pytest
from PySide6.QtCore import QPoint, QRect, Qt
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QSplitter

from ae_plugin_installer import core, gui, inventory, removal_impact, ui_inventory as ui, ui_preview
from ae_plugin_installer.uninstall import Revisions
from test_inventory_ui import app, close_fixture_windows, snap, click_cell, wait_for
from test_gui_read_ports import wiring


UNAVAILABLE = "Удаление отдельных AEX-файлов недоступно: проверенный защищённый исполнитель не подключён."
CHECKED = "Проверка — файлы не изменены."
real_scan = inventory.scan


class ReadOnly:
    def __init__(self):
        self.opened = Event()
        self.release = Event()
        self.stall = self.fail = False
        self.blocker = ''
        self.calls = []
    def __call__(self, snapshot):
        context = ui_preview.Context(Revisions(snapshot.revision,"fixture","fixture","fixture"),
                                     "fixture",ui_preview.snapshot_key(snapshot))
        def read(request, *, cancelled):
            self.calls.append(request)
            self.opened.set()
            if self.stall:
                assert self.release.wait(3)
            if self.fail:
                raise RuntimeError("PRIVATE fixture")
            if self.blocker:
                return ui_preview.Report(request,blocker=self.blocker)
            return ui_preview.Report(request,tuple(ui_preview.Item(k,True,"Проверенная строка fixture")
                                     for k in request.selected),context=context)
        read.context = context
        return read


def leaf(p, name):
    return next(it for it,r in p._leaves.values() if r.relative.name==name)


def note_fits(p):
    note=p.removal_status
    assert note.isVisible() and note.wordWrap() and note.width() > 300
    # The label is outside both sidebar scroll and horizontally scrolling action strip.
    assert not p._detail_scroll.isAncestorOf(note) and not p.action_bar.isAncestorOf(note)
    rect=note.contentsRect()
    need=note.fontMetrics().boundingRect(QRect(0,0,rect.width()-6,5000),
                    Qt.TextFlag.TextWordWrap,note.text()).height()
    assert need <= rect.height(), (need,rect.height(),note.text())
    assert note.mapTo(p,QPoint(0,note.height())).y() <= p.action_bar.mapTo(p,QPoint(0,0)).y()


def choose(app,p):
    menu=p.preview_button.menu()
    assert p.preview_button.isEnabled() and p.preview_actions["artifact"].isEnabled()
    menu.popup(p.preview_button.mapToGlobal(QPoint(0,0)));app.processEvents()
    assert menu.isVisible()
    QTest.mouseClick(menu,Qt.MouseButton.LeftButton,pos=menu.actionGeometry(p.preview_actions["artifact"]).center())
    app.processEvents()


def test_disabled_aex_reason_scope_and_sort(app,tmp_path):
    root=tmp_path/"fixture-media"
    paths=[root/"IAteMushrooms.aex",root/"Universe"/"Glow.aex",root/"Universe"/"Shake.aex"]
    for path in paths:
        path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(b"fixture")
    p=ui.InventoryPane();p.bind_aex_catalog();p.resize(1182,792);p.show()
    try:
        p.show_snapshot(real_scan([inventory.ScanRoot("mediacore",root)]));p.tree.expandAll();app.processEvents()
        assert p.removal_status.isHidden()
        click_cell(p,leaf(p,"IAteMushrooms.aex"),1)
        assert not p.preview_button.isEnabled() and not p._aex_actions["put"].isEnabled()
        assert UNAVAILABLE in p.removal_status.text() and "Выбран 1 файл." in p.removal_status.text()
        assert "Проверка состава недоступна" in p.removal_status.text()
        note_fits(p)
        prior=(p._view_epoch,p._selected.copy(),p.removal_status.text())
        p.tree.header().sectionClicked.emit(1);app.processEvents()
        assert (p._view_epoch,p._selected,p.removal_status.text())==prior
        p.clear_selection();assert p.removal_status.isHidden()
        p.tree.expandAll()
        group=p._groups[("Red Giant","Universe")][0]
        click_cell(p,group,0)
        assert p.selected_count==2 and p._active is None
        assert 'Группа «Red Giant / Universe»: 2 поз.' in p.removal_status.text()
        assert "не всего продукта" in p.removal_status.text()
        p.clear_selection()
        click_cell(p,leaf(p,"Glow.aex"),1);click_cell(p,leaf(p,"Shake.aex"),1)
        assert "Отмечено файлов: 2." in p.removal_status.text() and "Группа «" not in p.removal_status.text()
        assert not p.preview_actions["product"].isEnabled()
        p.invalidate();assert p.removal_status.isHidden() and not p.selected_count
        assert all(path.read_bytes()==b"fixture" for path in paths)
    finally:
        p.close()


@pytest.mark.parametrize("size",[(1182,792),(1440,900),(1920,1080)])
def test_mainwindow_readonly_feedback_at_real_size(app,wiring,monkeypatch,tmp_path,size):
    source=wiring.snap
    before={r.location:r.location.read_bytes() for r in source.entries}
    factory=ReadOnly()
    monkeypatch.setattr(core,"is_admin",lambda:False)
    monkeypatch.setattr(removal_impact,"PreparedImpact",factory)
    for font in ("segoeui.ttf","segoeuib.ttf","seguisb.ttf"):
        assert QFontDatabase.addApplicationFont(str(Path(os.environ["SystemRoot"])/"Fonts"/font)) >= 0
    prior=(app.style().objectName(),app.palette(),app.font(),app.styleSheet())
    app.setStyle("Fusion");app.setFont(QFont("Segoe UI",9));app.setPalette(gui.dark_palette());app.setStyleSheet(gui.QSS)
    w=gui.MainWindow([])
    try:
        w.resize(*size);w.show();p=w.inventory_pane;w.workspace_tabs.setCurrentWidget(p)
        p.show_snapshot(source);p.tree.expandAll();app.processEvents()
        # Explicitly squeeze the detail column: explanation must remain above footer.
        split=next(s for s in p.findChildren(QSplitter) if s.count()==3)
        split.setSizes([170,max(170,split.width()-325),155]);app.processEvents()
        assert w.size().toTuple()==size
        click_cell(p,leaf(p,"Independent.aex"),1)
        assert not factory.calls
        assert UNAVAILABLE in p.removal_status.text() and "Проверка состава только для чтения" in p.removal_status.text()
        assert p._aex_actions["put"].isVisible() and not p._aex_actions["put"].isEnabled()
        assert p.preview_button.isEnabled() and p.preview_actions["artifact"].isEnabled()
        note_fits(p)
        choose(app,p)
        wait_for(app,lambda:p.last_preview is not None and not p._native_jobs)
        assert len(factory.calls)==1 and not p.last_preview.can_execute
        assert CHECKED in p.removal_status.text() and UNAVAILABLE in p.removal_status.text()
        assert CHECKED in p.detail.text()
        note_fits(p)
        assert w.grab().save(str(tmp_path/f"deletion-feedback-{size[0]}.png"))
        assert all(path.read_bytes()==content for path,content in before.items())
        p.clear_selection();assert p.removal_status.isHidden()
    finally:
        w.close();app.setStyle(prior[0]);app.setPalette(prior[1]);app.setFont(prior[2]);app.setStyleSheet(prior[3])


def test_failure_and_stale_preview_never_report_success(app,snap):
    factory=ReadOnly();factory.stall=True
    p=ui.InventoryPane(native_preview_factory=factory);p.bind_aex_catalog();p.resize(1440,900);p.show()
    try:
        p.show_snapshot(snap);p.tree.expandAll();app.processEvents()
        click_cell(p,leaf(p,"Independent.aex"),1);choose(app,p)
        wait_for(app,factory.opened.is_set)
        assert "Проверка… файлы не изменяются." in p.removal_status.text()
        p.clear_selection();factory.release.set()
        wait_for(app,lambda:not p._native_jobs)
        assert not p.last_preview and p.removal_status.isHidden()
        factory.stall=False;factory.fail=True
        click_cell(p,leaf(p,"Independent.aex"),1);choose(app,p)
        wait_for(app,lambda:not p._native_jobs)
        assert not p.last_preview and "Проверка недоступна — файлы не изменены." in p.removal_status.text()
        assert CHECKED not in p.removal_status.text() and "PRIVATE" not in p.removal_status.text()
    finally:
        factory.release.set();p.close()


@pytest.mark.parametrize("route",["native","direct"])
def test_valid_typed_refusal_is_not_successful_check(app,snap,route):
    reason="Состав выбранных файлов не подтверждён."
    if route=="native":
        factory=ReadOnly();factory.blocker=reason
        p=ui.InventoryPane(native_preview_factory=factory)
    else:
        class Direct:
            context=ui_preview.Context(Revisions(snap.revision,"fixture","fixture","fixture"),
                                       "fixture",ui_preview.snapshot_key(snap))
            def __call__(self, request):
                return ui_preview.Report(request,blocker=reason)
        p=ui.InventoryPane(preview_provider=Direct())
    p.bind_aex_catalog();p.resize(1182,792);p.show()
    try:
        p.show_snapshot(snap);p.tree.expandAll();app.processEvents()
        click_cell(p,leaf(p,"Independent.aex"),1)
        choose(app,p)
        wait_for(app,lambda:p.last_preview is not None and not p._native_jobs)
        assert p.last_preview.blocker==reason and not p.last_preview.can_execute and not p.last_preview.items
        assert p._removal_feedback=="blocked"
        msg=p.removal_status.text()
        assert CHECKED in msg and "Проверка остановлена: "+reason in msg and UNAVAILABLE in msg
        assert reason in p.detail.text() and not p._aex_actions["put"].isEnabled()
        note_fits(p)
        p.clear_selection();assert p.removal_status.isHidden()
    finally:
        p.close()

