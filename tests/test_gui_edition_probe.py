from dataclasses import replace
from pathlib import Path
import pytest
from PySide6.QtTest import QTest
from PySide6.QtCore import Qt
from test_gui_saved_keys_binding import rig,tree,app,wiring,snap,close_fixture_windows,wait,click
from ae_plugin_installer import gui, core

@pytest.mark.parametrize("edition",["Adobe After Effects (Beta)","Adobe After Effects 2025"])
def test_other_edition_buttons(rig,app,edition):
    w,p,_,prefs,original,local,idx=rig
    fake=idx.ae_hosts[0].parent/edition
    w.ae_combo.addItem(edition,[str(fake)]);w.ae_combo.setCurrentIndex(w.ae_combo.count()-1)
    p.show_snapshot(replace(idx,ae_hosts=(*idx.ae_hosts,fake)));p.tree.expandAll();app.processEvents()
    row=next(i for i,e in p._leaves.values() if e.relative.name=="Borders.aex")
    p._activate(row,1);wait(app,lambda:not p._saved_jobs)
    active=tuple(b.isEnabled() for b in p.mutation_buttons[:2]);print(edition,active)
    if active[0]:
        p.mutation_buttons[0].click();dlg=w._key_actions.dialog;wait(app,lambda:dlg.phase!="reading")
        print("worker phase for wrong edition:",dlg.phase)
        assert not dlg.apply_btn.isEnabled() and not dlg.apply_btn.isVisible()
        dlg.reject();wait(app,lambda:w._key_actions.dialog is None)
    assert prefs.read_bytes()==original and not list(local.iterdir())
    assert active==(False,False)

@pytest.mark.parametrize("switch",["hide_show","minimize_restore","clear_reselect","group_checked"])
def test_stale_extra(rig,app,switch):
    w,p,it,prefs,original,local,idx=rig
    p.mutation_buttons[0].click();d=w._key_actions.dialog;wait(app,lambda:d.phase=="preview")
    click(d.consent);assert d.apply_btn.isEnabled()
    if switch=="hide_show":p.hide();p.show()
    if switch=="minimize_restore":w.showMinimized();app.processEvents();w.showNormal()
    if switch=="clear_reselect":p.clear_selection();p._activate(it,1)
    if switch=="group_checked":p.clear_selection();p._activate(it.parent(),0)
    d.submit()
    assert d.phase=="stale" and prefs.read_bytes()==original and not list(local.iterdir())
    wait(app,lambda:not p._saved_jobs and not p.running)
    d.reject();wait(app,lambda:w._key_actions.dialog is None)

def test_history_never_writes(rig,app,monkeypatch):
    from ae_plugin_installer import saved_effect_key_write as W
    w,p,it,prefs,original,local,idx=rig
    touched=[]
    def refuse(*a):touched.append(True);raise AssertionError("history must not write")
    monkeypatch.setattr(W,"_put",refuse)
    before=prefs.read_bytes()
    w.workspace_tabs.setCurrentWidget(w.history_pane)
    w.history_pane.key_history.click();d=w._key_actions.dialog
    wait(app,lambda:d.phase=="history")
    assert not d.apply_btn.isVisible() and not d.consent.isVisible()
    d.submit();assert d.phase=="history" and not touched and prefs.read_bytes()==before and not list(local.iterdir())
    d.reject();wait(app,lambda:w._key_actions.dialog is None)

