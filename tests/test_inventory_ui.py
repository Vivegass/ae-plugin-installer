"""PI-10 interaction tests: synthetic inputs only, no profile scan or plugin writes."""
import os
import time
from dataclasses import replace
from threading import Event

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
from PySide6.QtCore import QCoreApplication, QEvent, QSettings, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QPushButton

from ae_plugin_installer import gui, inventory as inv, ui_inventory as view


@pytest.fixture(scope="module")
def app():
    existing = QApplication.instance()
    application = existing or QApplication([])
    yield application
    # In pytest there is no normal QApplication.exec/quit loop. Drain native
    # deferred deletes while Python objects and their signal callbacks are valid.
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    application.processEvents()
    if existing is None:
        application.shutdown()


@pytest.fixture(autouse=True)
def close_fixture_windows(app):
    yield
    for window in app.topLevelWidgets():
        if isinstance(window, (view.InventoryPane, gui.MainWindow)):
            window.close()
            window.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()


@pytest.fixture
def snap(tmp_path):
    root = tmp_path / "MediaCore"
    for rel in ["Universe/Glow.aex", "Universe/Shake.aex", "Independent.aex"]:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"fixture")
    return inv.scan([inv.ScanRoot("mediacore", root)])


def wait_for(app, condition):
    stop = time.monotonic() + 5
    while not condition() and time.monotonic() < stop:
        app.processEvents()
        QTest.qWait(5)
    assert condition()


def click_cell(widget, item, col):
    t = widget.tree
    idx = t.indexFromItem(item, col)
    pos = t.visualRect(idx).center()
    assert t.itemAt(pos) is item
    QTest.mouseClick(t.viewport(), Qt.MouseButton.LeftButton, pos=pos)
    QApplication.processEvents()


def test_row_group_filter_and_distinct_ae_state(app, snap):
    w = view.InventoryPane(None, pi_owned=lambda row: row.relative.name == "Glow.aex")
    w.resize(1200, 620)
    w.show()
    w.show_snapshot(snap)
    family = w.tree.topLevelItem(0)
    assert family.text(1) == "Red Giant" and not family.isExpanded()
    click_cell(w, family, 1)
    sub = family.child(0)
    assert sub.text(1) == "Universe" and family.isExpanded()
    click_cell(w, sub, 1)
    glow, shake = sub.child(0), sub.child(1)
    click_cell(w, shake, 3)
    assert w.selected_count == 1 and shake.checkState(0) == Qt.CheckState.Checked
    assert family.checkState(0) == Qt.CheckState.PartiallyChecked
    assert shake.text(2) == "Неизвестно" and "Shake" in w.detail.text()
    click_cell(w, sub, 0)
    assert w.selected_count == 2 and glow.checkState(0) == Qt.CheckState.Checked
    click_cell(w, glow, 0)
    assert w.selected_count == 1
    w.only_pi.setChecked(True)
    assert w.selected_count == 0 and "Shake" not in w.detail.text()
    assert not any(btn.isEnabled() for btn in w.mutation_buttons)
    group = w.tree.topLevelItem(0)
    w.tree.setCurrentItem(group)
    QTest.keyClick(w.tree, Qt.Key.Key_Space)
    assert w.selected_count == 1
    QTest.keyClick(w.tree, Qt.Key.Key_Space)
    assert w.selected_count == 0
    w.search.setText("absent")
    assert w.tree.topLevelItemCount() == 0 and not w.selected_count
    w.close()


def test_refresh_explicit_partial_failure_and_stale_result(app, snap):
    started, release = Event(), Event()
    captured = []
    def scan(cancelled):
        captured.append(cancelled)
        started.set()
        release.wait(3)
        return snap
    w = view.InventoryPane(scan)
    assert not started.is_set() and w.tree.topLevelItemCount() == 0
    w.refresh_button.click()
    wait_for(app, started.is_set)
    assert not w.refresh_button.isEnabled()
    w.invalidate()
    assert captured[0]()
    release.set()
    wait_for(app, lambda: not w.running)
    assert w.tree.topLevelItemCount() == 0 and w.refresh_button.isEnabled()
    w.show_snapshot(replace(snap, issues=(inv.Issue("denied", snap.entries[0].location),)))
    assert "Неполн" in w.scan_status.text() and not any(b.isEnabled() for b in w.mutation_buttons)
    w.invalidate()
    assert w.tree.topLevelItemCount() == 0 and not w.selected_count
    w.close()


def test_main_preserves_install_log_history_and_sandbox(app, monkeypatch, tmp_path, snap):
    monkeypatch.setattr(gui, "QSettings", lambda *a: QSettings(str(tmp_path/"ui.ini"), QSettings.Format.IniFormat))
    monkeypatch.setattr(gui.core, "find_ae_installs", lambda: [])
    monkeypatch.setattr(gui.core, "ofx_hosts_installed", lambda: False)
    monkeypatch.setattr(gui.core, "extractor_summary", lambda: "fixture")
    monkeypatch.setattr(gui, "dark_title_bar", lambda *_: None)
    monkeypatch.setattr(inv, "windows_roots", lambda **kw: pytest.fail("live roots"))
    w = gui.MainWindow([], sandbox=tmp_path)
    w.show()
    names = [w.workspace_tabs.tabText(i) for i in range(w.workspace_tabs.count())]
    assert names == ["Установка", "Установлено", "История"]
    assert w.archives_panel.isVisible() and w.plan_panel.isVisible()
    w.workspace_tabs.setCurrentIndex(1)
    assert w.log_view.isVisible() and not w.inventory_pane.refresh_button.isEnabled()
    w.inventory_pane.show_snapshot(snap)
    w.log("info", "fixture log")
    w.log_view.clear()
    assert w.inventory_pane.tree.topLevelItemCount() == 2
    footer = next(b for b in w.findChildren(QPushButton) if b.text() == "Журнал установок")
    footer.click()
    assert w.workspace_tabs.currentIndex() == 2 and w.log_view.isVisible()
    for width, height in [(1440, 900), (1920, 1080)]:
        w.resize(width, height)
        w.workspace_tabs.setCurrentIndex(1)
        app.processEvents()
        assert w.size().toTuple() == (width, height)
        pane = w.inventory_pane
        assert pane.tree.isVisible() and pane.detail.isVisible()
        assert pane.tree.width() > width * .4
        # No dead strip beyond the final column on wide windows.
        assert pane.tree.columnAt(pane.tree.viewport().width()-2) == 7
        row = pane.tree.topLevelItem(1)
        assert row.childCount() == 0
        pt = pane.tree.visualItemRect(row).center()
        pt.setX(pane.tree.viewport().width()-2)
        prior = pane.selected_count
        QTest.mouseClick(pane.tree.viewport(), Qt.MouseButton.LeftButton, pos=pt)
        assert pane.selected_count != prior
        assert pane.action_bar.isAncestorOf(pane.clear_button)
        assert all(pane.action_bar.isAncestorOf(b) and b.isVisible() for b in pane.mutation_buttons)
        assert [b.text() for b in pane.mutation_buttons] == ["Включить в AE", "Выключить в AE",
                            "Настройки эффекта…", "Проверить удаление"]
        menu = pane.mutation_buttons[-1].menu()
        assert [a.text() for a in menu.actions()] == ["Удаление выбранных файлов…", "Удаление продукта целиком…"]
        assert not any(a.isEnabled() for a in menu.actions())
        assert pane.clear_button.focusPolicy() != Qt.FocusPolicy.NoFocus
    # Even an interrupted install can have copied a file. Never reuse that selection.
    from unittest.mock import Mock
    active = pane.tree.topLevelItem(1)
    if not pane.selected_count:
        click_cell(pane, active, 2)
    assert pane.selected_count and pane.tree.topLevelItemCount()
    w.session = Mock()
    w._on_completed("fixture interruption")
    assert not pane.selected_count and not pane.tree.topLevelItemCount()
    assert pane.detail.text() == "Выберите плагин в списке."
    w.close()
