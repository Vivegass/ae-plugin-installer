"""G6b: explicit accepted MainWindow refresh; provenance is presentation, never ownership."""
from dataclasses import replace
from threading import Event,current_thread
from time import sleep,monotonic
import pytest
from ae_plugin_installer import core, gui, inventory as I, install_origin as O, ui_install_origin as U
from test_install_origin import job,case,roots
from test_install_origin_pages import leaves
from test_gui_read_ports import wiring
from test_inventory_ui import app, snap, close_fixture_windows
from test_ui_install_origin import wait_for
real_scan=I.scan

@pytest.fixture
def rig(job,wiring,app,monkeypatch):
    j=job;leaves(j,2);(j.local/"Outside.aex").write_bytes(b"fixture")
    monkeypatch.setattr(I,"scan",real_scan); sn=j.scan()
    monkeypatch.setattr(core,"find_ae_installs",lambda:[j.host])
    scans=[];gate=[None]
    def provider(scope,*,cancelled):
        assert current_thread().name=="PiInventoryReadOnly"
        scans.append(1)
        if gate[0]:gate[0].wait(4)
        return sn
    monkeypatch.setattr(I,"scan",provider)
    starts=[];begin=O.begin_projection
    def observed(*args,**kw):
        assert current_thread().name=="PiOriginReadOnly";starts.append(1);return begin(*args,**kw)
    monkeypatch.setattr(O,"begin_projection",observed)
    w=gui.MainWindow([]);w.resize(1440,900);w.show();p=w.inventory_pane;w.workspace_tabs.setCurrentWidget(p)
    try:yield w,p,sn,scans,starts,gate
    finally:
        if gate[0]:gate[0].set()
        w.close();app.processEvents()

def test_explicit_matches_filter_and_no_new_authority(rig,app):
    w,p,sn,scan,starts,_=rig;b=w._origin_panel
    assert b and not starts and not scan and p.only_pi.isEnabled()
    # Direct snapshot injection (including the same object) cannot start history reads.
    p.show_snapshot(sn);app.processEvents();assert not starts
    p.refresh();wait_for(app,lambda:not p.running);assert not starts
    p.refresh_button.click();wait_for(app,lambda:b.state.complete);assert starts==[1]
    assert b.state.checked==3 and b.state.unknown==1 and len(b.state.subjects)==2
    assert not any(e.owner or p._pi_owned(e) for e in sn.entries)
    p.tree.expandAll();row=next(it for it,r in p._leaves.values() if r.relative.name=="Leaf-1.aex")
    p._activate(row,1);p.only_pi.setChecked(True)
    assert p.selected_count==1 and len(p._leaves)==2 and all(it.text(5)==U.SOURCE for it,r in p._leaves.values())
    p.search.setText("Leaf-1");assert len(p._leaves)==1 and p.selected_count==1
    assert "Показано строк: 1" in p.origin_count.text() and len(b.state.subjects)==2
    p.search.clear();p.only_pi.setChecked(False);p.catalog.setCurrentRow(1)
    assert len(p._leaves)==2 and starts==[1] and p.selected_count==1
    p.invalidate();assert not b.state.subjects and p.selected_count==0

@pytest.mark.parametrize("event",["replace","host","filter"])
def test_stale_ticket_cannot_read_after_concurrent_change(rig,app,event):
    w,p,sn,scan,starts,gate=rig;b=w._origin_panel
    gate[0]=Event();p.refresh_button.click();wait_for(app,lambda:bool(scan))
    assert b.state.phase=="pending"
    if event=="replace":p.show_snapshot(replace(sn))
    elif event=="host":w._reset_inventory_host()
    else:p.search.setText("Leaf")
    gate[0].set();wait_for(app,lambda:not p.running);app.processEvents()
    assert not starts and not b.state.subjects and b.state.phase!="done"

@pytest.mark.parametrize("mode",["sandbox","injected","history","admin"])
def test_original_window_inputs_gate_native_reads(wiring,app,monkeypatch,tmp_path,mode):
    monkeypatch.setattr(core,"is_admin",lambda:mode=="admin")
    kw={"sandbox":tmp_path} if mode=="sandbox" else {"inventory_provider":lambda c: wiring.snap} if mode=="injected" else {"history_sources":gui.ui_history.HistorySources()} if mode=="history" else {}
    w=gui.MainWindow([],**kw);w.show()
    assert w._origin_panel is None and not w.inventory_pane.only_pi.isEnabled()
    w.close()
