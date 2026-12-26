import os
from dataclasses import replace
from hashlib import sha256

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from ae_plugin_installer import core, gui, inventory, private_aex as api, single_aex, ui_single_aex
from ae_plugin_installer.machine_panel import capture
from ae_plugin_installer import machine_catalog, ui_machine_catalog
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QTreeWidget
from test_gui_inventory_context_menu import context, choose, scan_fixture
from test_gui_read_ports import wiring
from test_inventory_ui import app, close_fixture_windows, snap


def panel_at(folder):
    (folder / "CSXS").mkdir(parents=True)
    manifest = folder / "CSXS/manifest.xml"
    manifest.write_bytes(
        b'<ExtensionManifest ExtensionBundleId="pi.test" ExtensionBundleVersion="1" Version="7">'
        b'<ExtensionList><Extension Id="pi.test.ui"/>'
        b'</ExtensionList><ExecutionEnvironment><HostList><Host Name="AEFT"/></HostList>'
        b'</ExecutionEnvironment></ExtensionManifest>')
    return manifest


def test_panel_manifest_and_extras(tmp_path):
    folder = tmp_path / "pi.test"
    manifest = panel_at(folder)
    before = capture(folder, folder.name)
    with pytest.raises(ValueError):
        capture(folder, "other")
    (folder / "notes.txt").write_text("extra")
    assert capture(folder, folder.name)[0] != before[0]
    manifest.write_bytes(manifest.read_bytes().replace(b"AEFT", b"PHXS"))
    with pytest.raises(ValueError):
        capture(folder, folder.name)


def test_catalog_gui_review_and_return(app, wiring, tmp_path, monkeypatch):
    cat = machine_catalog.Catalog(tmp_path, tmp_path, tmp_path / "bin",
                                  {"PiFile.exe": "1"*64, "PiPanel.exe": "2"*64})
    root = cat.roots[3][1]
    for sub in ("One", "Two"):
        (root / sub).mkdir(parents=True)
        (root / sub / "Example.aex").write_bytes(b"test")
    snapshot = scan_fixture([inventory.ScanRoot("mediacore", root)])
    items = [cat.prepare(row) for row in snapshot.entries]
    monkeypatch.setattr(core, "is_admin", lambda: False)
    monkeypatch.setattr(gui.sys, "frozen", True, raising=False)
    monkeypatch.setattr(api, "enrolled", lambda: None)
    monkeypatch.setattr(machine_catalog, "bundled", lambda: cat)
    monkeypatch.setattr(machine_catalog.Item, "inspect", lambda self: 0)
    calls = []
    def review(dialog):
        calls.append((dialog.source, dialog.current(), dialog.action.isEnabled()))
        return 0
    monkeypatch.setattr(ui_single_aex.SingleDialog, "exec", review)
    w = gui.MainWindow([])
    try:
        w.resize(1440, 900)
        w.show()
        p = w.inventory_pane
        w.workspace_tabs.setCurrentWidget(p)
        p.show_snapshot(snapshot)
        p.tree.expandAll()
        item = next(it for it, row in p._leaves.values() if row.location == items[0].source)
        context(app, w, p, item, lambda menu: choose(menu, "Delete"))
        assert calls == [(items[0].source, True, True)]
        monkeypatch.setattr(ui_machine_catalog, "_read", lambda *args: (items, 0))
        def pick():
            dialog = QApplication.activeModalWidget()
            tree = dialog.findChild(QTreeWidget)
            tree.setCurrentItem(tree.topLevelItem(1))
            dialog.accept()
        QTimer.singleShot(0, pick)
        assert ui_machine_catalog.choose(w, cat) == items[1]
        assert all(i.source.read_bytes() == b"test" for i in items)
    finally:
        w.close()


@pytest.mark.parametrize("scope", ["mediacore", "cep_x86"])
def test_private_menu_and_receipt(app, wiring, tmp_path, monkeypatch, scope):
    root = tmp_path / ("private-" + scope)
    root.mkdir()
    panel = scope == "cep_x86"
    source = root / ("pi.test" if panel else "example.aex")
    if panel:
        panel_at(source)
        data, members = capture(source, source.name)
    else:
        data, members = b"inert", ()
        source.write_bytes(data)
    def ident(path):
        st = path.stat()
        return f"{st.st_dev:x}:{st.st_ino:x}"
    monkeypatch.setitem(api.SOURCES, scope, root)
    profile = api.Profile(scope, source.name, ident(source), ident(root),
                          sha256(data).hexdigest(), len(data), "a"*64)
    snap = scan_fixture([inventory.ScanRoot(scope, root)])
    row, = snap.entries
    assert profile.matches(row)
    assert not profile.matches(replace(row, physical_id="fs:1:2"))
    assert not profile.matches(replace(row, display_origin="adobe_builtin"))
    calls = []
    def inspect(dialog):
        calls.append((dialog.restore, dialog.current(), dialog.action.isEnabled(),
                      dialog.details.toPlainText()))
        return 0
    monkeypatch.setattr(core, "is_admin", lambda: False)
    monkeypatch.setattr(gui.sys, "frozen", True, raising=False)
    monkeypatch.setattr(api, "enrolled", lambda: profile)
    monkeypatch.setattr(single_aex, "installed", lambda: False)
    monkeypatch.setattr(api.Profile, "observe", lambda _: single_aex.Evidence(
        False, "id", 0, bytes(32), "", None, members))
    monkeypatch.setattr(ui_single_aex.SingleDialog, "exec", inspect)
    w = gui.MainWindow([])
    try:
        w.resize(1440, 900)
        w.show()
        p = w.inventory_pane
        w.workspace_tabs.setCurrentWidget(p)
        p.show_snapshot(snap)
        p.tree.expandAll()
        item, = (it for it, _ in p._leaves.values())
        context(app, w, p, item, lambda menu: choose(menu, "Delete"))
        assert calls[0][:3] == (False, True, True)
        assert str(source) in calls[0][3]
        if panel:
            assert "CSXS/manifest.xml" in calls[0][3]
        w._private_open("receipts", profile)
        assert calls[1][:3] == (True, True, False)
    finally:
        w.close()
