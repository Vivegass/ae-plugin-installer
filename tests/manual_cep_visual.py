"""Manual render-only QA. Draws the real sandboxed MainWindow and modal Qt
surface at actual window sizes; never captures any part of the user's screen."""
from pathlib import Path
import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
import pytest
from PySide6.QtCore import Qt,QPoint,QSettings
from PySide6.QtGui import QImage,QPainter,QFont,QFontDatabase
from PySide6.QtWidgets import QApplication
from ae_plugin_installer import gui,inventory,ui_cep_mutation as U
from test_native_cep_admission import tree,Ctl
from test_native_cep_quarantine import package
from test_ui_cep_mutation import app,claim_for,wait

@pytest.mark.parametrize("size",[(1440,900),(1920,1080)],ids=["1440","1920"])
def test_full_frame(size,package,app,monkeypatch,tmp_path):
    p,h,key=package
    (p/"index.js").write_bytes(b"fixture script")
    (p/"settings.json").write_bytes(b"fixture settings")
    (p/"user-preset.txt").write_bytes(b"fixture preset")
    sn,subject,selection=claim_for(p)
    monkeypatch.setattr(gui,"QSettings",lambda *a:QSettings(str(tmp_path/"ui.ini"),QSettings.Format.IniFormat))
    monkeypatch.setattr(gui.core,"find_ae_installs",lambda:[])
    monkeypatch.setattr(gui.core,"ofx_hosts_installed",lambda:False)
    monkeypatch.setattr(gui.core,"extractor_summary",lambda:"7-Zip")
    monkeypatch.setattr(gui,"dark_title_bar",lambda *_:None)
    monkeypatch.setattr(inventory,"windows_roots",lambda **kw:pytest.fail("no live discovery"))
    prev=app.styleSheet()
    # Windows offscreen QPA has no OS fonts. Load the OS's Segoe UI into
    # this synthetic QA process only; no font is shipped or installed.
    for font in ("segoeui.ttf","segoeuib.ttf","seguisb.ttf"):
        assert QFontDatabase.addApplicationFont(str(Path(os.environ["SystemRoot"])/"Fonts"/font))>=0
    app.setStyle("Fusion");app.setPalette(gui.dark_palette());app.setFont(QFont("Segoe UI",9))
    app.setStyleSheet(gui.QSS)
    w=gui.MainWindow([],sandbox=tmp_path,inventory_provider=lambda cancel:sn)
    w.resize(*size);w.move(0,0);w.show();w.workspace_tabs.setCurrentIndex(1)
    w.inventory_pane.show_snapshot(sn)
    leaf,_=next(iter(w.inventory_pane._leaves.values()));w.inventory_pane._activate(leaf,0)
    api=U.CepActions(w,current_selection=lambda:selection)
    out=Path(__file__).parent.parent/"qa"
    def capture(label,d):
        app.processEvents()
        # Two actual, independent Qt windows. Offscreen plugin has no OS compositor;
        # compose at the same client coordinates, without scaling either surface.
        w.move(0,0);d.move(w.mapToGlobal(QPoint((w.width()-d.width())//2,(w.height()-d.height())//2)))
        app.processEvents()
        im=w.grab().toImage();assert (im.width(),im.height())==size
        dx=d.mapToGlobal(QPoint(0,0))-w.mapToGlobal(QPoint(0,0))
        shot=d.grab();assert shot.width()==d.width() and shot.height()==d.height()
        assert 0<=dx.x()<=im.width()-shot.width() and 0<=dx.y()<=im.height()-shot.height()
        for widget in (d.title,d.sub,d.path_text,d.list,d.warning,d.status,d.consent,d.apply_btn,d.cancel):
            if widget.isVisible():
                pos=widget.mapTo(d,QPoint(0,0))
                assert pos.x()>=0 and pos.y()>=0 and pos.x()+widget.width()<=d.width()
                assert pos.y()+widget.height()<=d.height()
        pa=QPainter(im);pa.drawPixmap(dx,shot);pa.end()
        assert im.save(str(out/f"cep-{size[0]}x{size[1]}-{label}.png"))
    try:
        d=api.open_selected();wait(app,lambda:d.phase=="view")
        capture("quarantine",d)
        d.consent.setChecked(True);d.apply_btn.click();wait(app,lambda:d.phase=="done")
        d.reject();wait(app,lambda:api.dialog is None)
        w.workspace_tabs.setCurrentIndex(2)
        d=api.open_history();wait(app,lambda:d.phase=="history");d.list.setCurrentRow(0)
        d.inspect_btn.click();wait(app,lambda:d.phase=="history" and d.preview_btn.isEnabled())
        capture("history",d)
        d.preview_btn.click();wait(app,lambda:d.phase=="view")
        capture("restore",d)
        d.reject();wait(app,lambda:api.dialog is None)
    finally:
        api.request_close();w.close();w.deleteLater();app.processEvents();app.setStyleSheet(prev)
