"""Sorting/folder presentation and context-menu targeting; entirely synthetic Qt views."""
from dataclasses import dataclass, replace
import os
from pathlib import Path

import pytest
from PySide6.QtCore import QPoint, Qt
from PySide6.QtGui import QContextMenuEvent, QFont, QFontDatabase
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QHeaderView

from ae_plugin_installer import gui, inventory as inv, ui_inventory as ui, ui_preview
from test_inventory_ui import app, close_fixture_windows, click_cell, snap
from test_gui_read_ports import wiring


@dataclass(frozen=True)
class ObservedEntry(inv.InventoryEntry):
    # Same contract as the display-only provider; synthetic evidence is inert.
    display_origin: str = "unknown"
    origin_evidence: tuple = ()
    origin_confidence: str = "unknown"


def row(base, kind, rel, *, root_kind=None, group=(), version=None, origin="unknown",
        confidence="unknown", evidence=(), state=None, product=None):
    root = inv.ScanRoot(root_kind or ("mediacore" if kind == "aex" else kind),
                        base / (root_kind or kind))
    manifest = (inv.Manifest("fixture." + rel, version, "1", ("AEFT",)) if version is not None
                else None)
    return ObservedEntry(root, Path(rel), kind, "fixture:" + str(root.path / rel), "file_id",
                         group, "directory:fixture" if group else None,
                         manifest=manifest, native_status=state or ("unknown" if kind == "aex" else "unavailable"),
                         product_id=product, display_origin=origin, origin_confidence=confidence,
                         origin_evidence=evidence)


def snapshot(rows):
    return inv.InventorySnapshot("fixture-sort", (), (), tuple(rows), (), (), False)


def make(app, rows):
    w = ui.InventoryPane(pi_owned=lambda r: r.relative.name.startswith("Pi"))
    w.resize(1440, 900)
    w.show()
    w.show_snapshot(snapshot(rows))
    w.tree.expandAll()
    app.processEvents()
    return w


def child_names(item):
    return [item.child(i).text(1) for i in range(item.childCount())]


def top_names(w):
    return child_names(w.tree.invisibleRootItem())


def header_click(w, col):
    # Exercise the actual header event, even when a far-right column is scrolled.
    h = w.tree.header()
    left = h.sectionViewportPosition(col)
    right = left + h.sectionSize(col)
    if left < 0:
        w.tree.horizontalScrollBar().setValue(w.tree.horizontalScrollBar().value()+left)
    elif right > h.viewport().width():
        w.tree.horizontalScrollBar().setValue(w.tree.horizontalScrollBar().value()+right-h.viewport().width())
    QApplication.processEvents()
    left = h.sectionViewportPosition(col)
    x = max(0, left)+max(1, (min(left+h.sectionSize(col), h.viewport().width())-max(0,left))//2)
    assert h.logicalIndexAt(x) == col
    QTest.mouseClick(h.viewport(), Qt.MouseButton.LeftButton, pos=QPoint(x,h.height()//2))
    QApplication.processEvents()
    assert h.sortIndicatorSection()==col and h.isSortIndicatorShown()


def test_type_and_origin_groups_are_presentation_only(app,tmp_path):
    vendor = ("Red Giant","Universe")
    rows = [
        row(tmp_path,"aex","Universe/Glow.aex",group=vendor),
        row(tmp_path,"aex","Effects/Physarum.aex",root_kind="ae_plugins"),
        row(tmp_path,"aex","Effects/NotProven.aex",root_kind="ae_plugins",origin="adobe_builtin",
            confidence="unknown",evidence=("claimed",)),
        row(tmp_path,"aex","Effects/MissingEvidence.aex",root_kind="ae_plugins",origin="adobe_builtin",
            confidence="confirmed"),
        row(tmp_path,"aex","Effects/Probable.aex",root_kind="ae_plugins",origin="adobe_builtin",
            confidence="probable",evidence=("fixture",)),
        row(tmp_path,"aex","Effects/Proven.aex",root_kind="ae_plugins",origin="adobe_builtin",
            confidence="confirmed",evidence=("fixture",)),
        row(tmp_path,"aex","Effects/Mocha.aex",root_kind="ae_plugins",group=("Mocha",),
            origin="bundled_third_party",confidence="confirmed",evidence=("fixture",)),
        row(tmp_path,"cep","com.example.extension",root_kind="cep_user",version="2.10"),
        row(tmp_path,"ffx","Go.ffx",root_kind="presets"),
        row(tmp_path,"jsx","Script.jsx",root_kind="scripts"),
        row(tmp_path,"jsxbin","Script.jsxbin",root_kind="startup"),
        row(tmp_path,"js","Script.js",root_kind="scriptui"),
        row(tmp_path,"aex","Pretend.aex",group=("Встроенное Adobe",)),
    ]
    w=make(app,rows)
    try:
        assert set(w._groups)=={
            vendor[:1],vendor,
            ("Вероятно в комплекте AE",),("Встроенное Adobe",),
            ("В комплекте AE",),("В комплекте AE","Mocha"),
            ("CEP-расширения",),("Пресеты",),("Скрипты",),("Семейство: Встроенное Adobe",)}
        assert w._groups[("Скрипты",)][1]=={ui._key(r) for r in rows[9:12]}
        for r in rows:
            key=ui._key(r);item,original=w._leaves[key]
            assert original is r and w._subjects[key]==ui_preview.subject_id(r)
            assert item.data(0,ui.USER)==("row",key)
        for r in rows[1:4]:
            assert w._leaves[ui._key(r)][0].parent() is None
        assert w._groups[("Встроенное Adobe",)][1]=={ui._key(rows[5])}
        assert w._groups[("В комплекте AE",)][1]=={ui._key(rows[6])}
        assert w._groups[("Вероятно в комплекте AE",)][1]=={ui._key(rows[4])}
        w.search.setText("Пресеты")
        assert set(w._leaves)=={ui._key(rows[8])}
        w.search.setText("Встроенное Adobe")
        # A purported vendor name is escaped and is never the confirmed folder.
        assert w._groups[("Встроенное Adobe",)][1]=={ui._key(rows[5])}
        w.search.clear()
        assert set(w._leaves)=={ui._key(r) for r in rows}
        assert not w.selected_count
    finally:
        w.close()


def test_numeric_versions_names_and_folder_sort(app,tmp_path):
    rows=[row(tmp_path,"cep",name,root_kind="cep_user",version=version) for name,version in
          (("Item2","1.2"),("Item10","1.10"),("Item1","1.0-rc.2"),("Item3","1.0"),
           ("Item11",None),("Item4","1.0-rc.10"))]
    rows += [row(tmp_path,"aex","Universe/Glow.aex",group=("Red Giant","Universe")),
             row(tmp_path,"aex","Independent.aex")]
    w=make(app,rows)
    try:
        folder=w._groups[("CEP-расширения",)][0]
        before={key:item for key,(item,r) in w._leaves.items()}
        selected=ui._key(rows[1]);click_cell(w,before[selected],1)
        epoch=w._view_epoch
        header_click(w,4)
        assert child_names(folder)==["Item1","Item4","Item3","Item2","Item10","Item11"]
        header_click(w,4)
        assert child_names(folder)==["Item10","Item2","Item3","Item4","Item1","Item11"]
        assert w.tree.topLevelItem(w.tree.topLevelItemCount()-1).text(1)=="Independent.aex"
        header_click(w,1)
        assert child_names(folder)==["Item1","Item2","Item3","Item4","Item10","Item11"]
        header_click(w,1)
        assert child_names(folder)==["Item11","Item10","Item4","Item3","Item2","Item1"]
        assert folder.isExpanded() and w._selected=={selected} and w._active==selected and w._view_epoch==epoch
        assert all(w._leaves[k][0] is item for k,item in before.items())
        assert w.tree.currentItem() is before[selected]
        w.search.setText("Item")
        folder2=w._groups[("CEP-расширения",)][0]
        assert child_names(folder2)==["Item11","Item10","Item4","Item3","Item2","Item1"]
    finally:
        w.close()


def test_all_header_columns_and_context_do_not_change_identity(app,tmp_path):
    rows=[row(tmp_path,"aex","Pi10.aex",state="per_effect",version="2.10"),
          row(tmp_path,"aex","Pi2.aex",state="unknown",version="2.2"),
          row(tmp_path,"ffx","Preset10.ffx",root_kind="presets"),
          row(tmp_path,"jsx","Script2.jsx",root_kind="scripts"),
          row(tmp_path,"aex","None.aex",root_kind="ae_plugins",state="unavailable"),
          row(tmp_path,"ffx","Preset2.ffx",root_kind="presets")]
    w=make(app,rows)
    try:
        # Distinguish dynamic saved states of the original top-level files.
        a,b,preset,_,e,preset2=[w._leaves[ui._key(r)][0] for r in rows]
        click_cell(w,a,1);click_cell(w,b,1)
        selected=set(w._selected);stamp=w._snapshot_stamp
        checks={key:item.checkState(0) for key,(item,r) in w._leaves.items()}
        tokens=dict(w._subjects);before=w._view_epoch
        expected={0:["None.aex","Pi2.aex","Pi10.aex"],1:["None.aex","Pi2.aex","Pi10.aex"],
                  2:["Pi10.aex","Pi2.aex","None.aex"],3:["None.aex","Pi2.aex","Pi10.aex"],
                  4:["Pi2.aex","Pi10.aex","None.aex"],5:["Pi2.aex","Pi10.aex","None.aex"],
                  6:["None.aex","Pi2.aex","Pi10.aex"],7:["None.aex","Pi2.aex","Pi10.aex"]}
        for col in range(8):
            header_click(w,col)
            assert [w.tree.topLevelItem(i).text(1) for i in range(w.tree.topLevelItemCount())
                    if not w.tree.topLevelItem(i).childCount()]==expected[col]
            header_click(w,col)
            # Missing versions remain last even descending; other file order reverses.
            rev=list(reversed(expected[col])) if col!=4 else ["Pi10.aex","Pi2.aex","None.aex"]
            assert [w.tree.topLevelItem(i).text(1) for i in range(w.tree.topLevelItemCount())
                    if not w.tree.topLevelItem(i).childCount()]==rev
            assert w._selected==selected and w._active==ui._key(rows[1])
            assert w._view_epoch==before and w._snapshot_stamp==stamp and w._subjects==tokens
            assert all(item.checkState(0)==checks[key] for key,(item,r) in w._leaves.items())
        # A real Qt ContextMenu event binds the row under the pointer.
        requested=[]
        w.contextMenuRequested.connect(requested.append)
        w.tree.horizontalScrollBar().setValue(0)
        def right(item):
            pos=w.tree.visualItemRect(item).center()
            pos.setX(35)
            assert w.tree.itemAt(pos) is item
            expected_global=w.tree.viewport().mapToGlobal(pos)
            event=QContextMenuEvent(QContextMenuEvent.Reason.Mouse,pos,expected_global)
            QApplication.sendEvent(w.tree.viewport(),event)
            QApplication.processEvents()
            assert requested[-1]==expected_global
        right(a)
        assert w._selected==selected and w._active==ui._key(rows[0])
        right(e)
        assert w._selected=={ui._key(rows[4])} and w._active==ui._key(rows[4])
        group=w._groups[("Пресеты",)][0]
        click_cell(w,preset,1)
        assert group.checkState(0)==Qt.CheckState.PartiallyChecked
        assert w._selected=={ui._key(rows[4]),ui._key(rows[2])}
        right(group)
        assert w._selected=={ui._key(rows[2]),ui._key(rows[5])} and w._active is None
        # A fully checked group is itself an inside-selection click.
        click_cell(w,e,1)
        assert group.checkState(0)==Qt.CheckState.Checked
        right(group)
        assert w._selected=={ui._key(rows[2]),ui._key(rows[4]),ui._key(rows[5])}
        assert w._active is None
        prior=len(requested)
        pos=QPoint(35,w.tree.viewport().height()-2)
        assert w.tree.itemAt(pos) is None
        QApplication.sendEvent(w.tree.viewport(),QContextMenuEvent(QContextMenuEvent.Reason.Mouse,pos,
                                 w.tree.viewport().mapToGlobal(pos)))
        assert len(requested)==prior and w._active is None
    finally:
        w.close()


@pytest.mark.parametrize("size",[(1440,900),(1920,1080)])
def test_visual_real_qt_group_sort(app,tmp_path,size,wiring):
    rows=[row(tmp_path,"aex","BCC/Blur.aex",group=("BCC",),state="per_effect"),
          row(tmp_path,"aex","Sapphire/Glow.aex",group=("Sapphire",)),
          row(tmp_path,"aex","Solo.aex"),
          row(tmp_path,"cep","Panel2",root_kind="cep_user",version="1.2"),
          row(tmp_path,"cep","Panel10",root_kind="cep_user",version="1.10"),
          row(tmp_path,"jsx","Script.jsx",root_kind="scripts"),
          row(tmp_path,"ffx","Look.ffx",root_kind="presets"),
          row(tmp_path,"aex","Effects/Example.aex",root_kind="ae_plugins",
              origin="adobe_builtin",confidence="confirmed",evidence=("fixture",)),
          row(tmp_path,"aex","Effects/Mocha.aex",root_kind="ae_plugins",
              origin="bundled_third_party",confidence="probable",evidence=("fixture",))]
    snap=snapshot(rows)
    for font in ("segoeui.ttf","segoeuib.ttf","seguisb.ttf"):
        assert QFontDatabase.addApplicationFont(str(Path(os.environ["SystemRoot"])/"Fonts"/font)) >= 0
    prior=(app.style().objectName(),app.palette(),app.font(),app.styleSheet())
    app.setStyle("Fusion");app.setPalette(gui.dark_palette())
    app.setFont(QFont("Segoe UI",9));app.setStyleSheet(gui.QSS)
    window=gui.MainWindow([],inventory_provider=lambda cancelled:snap)
    try:
        window.resize(*size);window.show()
        w=window.inventory_pane;window.workspace_tabs.setCurrentWidget(w)
        w.show_snapshot(snap);w.tree.expandAll();app.processEvents()
        header_click(w,4)
        w.tree.horizontalScrollBar().setValue(0)
        app.processEvents()
        assert window.size().toTuple()==size
        folder=w._groups[("CEP-расширения",)][0]
        assert child_names(folder)==["Panel2","Panel10"]
        for gp,(item,keys) in w._groups.items():
            assert w.tree.visualItemRect(item).height()>0
        assert window.log_view.isVisible() and all(b.isVisible() for b in w.mutation_buttons)
        assert window.grab().save(str(tmp_path/f"inventory-sort-{size[0]}.png"))
    finally:
        window.close()
        app.setStyle(prior[0]);app.setPalette(prior[1]);app.setFont(prior[2]);app.setStyleSheet(prior[3])

