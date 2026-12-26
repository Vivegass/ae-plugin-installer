"""G5: real Qt/controller and native provenance on synthetic NTFS/SQLite, no AE."""
from dataclasses import replace
from threading import Event, current_thread
import time

import pytest
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QVBoxLayout, QWidget
from ae_plugin_installer import install_origin as O, inventory as I, native_ae_scope as N
from ae_plugin_installer import ui_install_origin as U, ui_preview
from test_install_origin import job, case, roots
from test_install_origin_pages import leaves, history_tail
from test_inventory_ui import app


def wait_for(app,predicate):
    deadline=time.monotonic()+12.
    while not predicate() and time.monotonic()<deadline:
        app.processEvents();time.sleep(.008)  # let the native I/O thread reacquire the GIL
    assert predicate(),[cell.cell_contents.state for cell in (predicate.__closure__ or ()) if isinstance(cell.cell_contents,U.OriginPanel)]


@pytest.fixture
def screen(job,app):
    j=job;holder=[None,None]
    bar=U.OriginPanel.for_window(parent=None,context=lambda:tuple(holder),sandbox=None,supplied_inventory_provider=None,supplied_history_sources=None);bar.show()
    def accept():
        sn=j.scan();hid=N.registered_host_id(j.host);holder[:]=[sn,hid]
        ticket=bar.arm_refresh(hid)
        assert bar.accept_refresh(ticket,sn,hid)
        return sn,hid
    yield j,bar,holder,accept
    bar.shutdown();wait_for(app,lambda:not bar.running);bar.close()


def test_explicit_worker_large_and_projected_filter_only(screen,app,monkeypatch):
    j,b,scope,accept=screen;leaves(j,21);history_tail(j,260)
    for i in range(20):(j.local/("external-"+str(i)+".aex")).write_bytes(b"untouched")
    seen=[];adv=O.advance_projection
    def call(*args,**kw):
        assert current_thread().name=="PiOriginReadOnly";seen.append(1)
        return adv(*args,**kw)
    monkeypatch.setattr(O,"advance_projection",call)
    assert not seen and not b.running
    sn,host=accept();wait_for(app,lambda:b.state.phase=="done")
    assert b.state.checked==41 and b.state.unknown==20 and b.state.reports==281
    subjects=[ui_preview.subject_id(e) for e in sn.entries]
    assert sum(b.include(s,only_pi=True) for s in subjects)==21 and all(b.include(s,only_pi=False) for s in subjects)
    assert sum(b.cell(s,"disk")[0]==U.SOURCE for s in subjects)==21
    assert all(not e.owner for e in sn.entries)
    n=len(seen);b.filter_changed(True)
    assert not b.running and n==len(seen) and len(b.state.subjects)==21
    assert not b.accept_refresh(object(),sn,host)


def test_partial_budget_page_replaces_old_ids_and_resumes(screen,app,monkeypatch):
    j,b,scope,accept=screen;leaves(j,8)
    prev=O.advance_projection;release=Event();once=[]
    def pause(cur,sn,host,control):
        if cur.index==4 and not once:
            release.wait(2)
            once.append(True)
            from test_native_user_import import Ctl
            class Spent(Ctl):
                def remaining(self):return 0.
            return prev(cur,sn,host,Spent())
        return prev(cur,sn,host,control)
    monkeypatch.setattr(O,"advance_projection",pause)
    sn,host=accept()
    try:
        wait_for(app,lambda:len(b.state.subjects)==4)
        assert current_thread().name!="PiOriginReadOnly"
        release.set();wait_for(app,lambda:b.state.phase=="budget")
        assert b.state.subjects==frozenset() and b.state.checked==4 and b.state.withheld==4
        assert b.resume_button.isVisible() and not b.state.complete and "0 из" not in b.status.text()
        b.resume_button.click();wait_for(app,lambda:b.state.phase=="done")
        assert len(b.state.subjects)==8
    finally:release.set()


@pytest.mark.parametrize("reason",["host","snapshot","filter","close"])
def test_worker_cancelled_and_late_mail_dropped(screen,app,monkeypatch,reason):
    j,b,scope,accept=screen;leaves(j,1);started=Event();release=Event();closed=Event()
    adv=O.advance_projection;end=O.close_projection
    def wait(*a):
        started.set();release.wait(2);return adv(*a)
    def finish(c):end(c);closed.set()
    monkeypatch.setattr(O,"advance_projection",wait);monkeypatch.setattr(O,"close_projection",finish)
    sn,host=accept()
    try:
        wait_for(app,started.is_set)
        if reason=="host":scope[1]="different"
        elif reason=="snapshot":scope[0]=replace(sn,revision="new")
        elif reason=="filter":b.filter_changed(True)
        else:b.close()
        release.set();wait_for(app,lambda:closed.is_set() and not b.running)
        assert not b.state.subjects and b.state.phase not in ("done","files")
    finally:release.set()


def test_unsupported_sandbox_and_missing_ticket_do_not_open_native(job,app,monkeypatch):
    j=job;sn=j.scan();h=N.registered_host_id(j.host)
    def forbidden(*_):pytest.fail("native I/O not allowed")
    monkeypatch.setattr(O,"begin_projection",forbidden)
    for live,sandbox in [(False,None),(True,j.tmp_path)]:
        b=U.OriginPanel.for_window(parent=None,context=lambda:(sn,h),sandbox=sandbox,supplied_inventory_provider=None if live else object(),supplied_history_sources=None)
        t=b.arm_refresh(h);assert t is None and not b.accept_refresh(t,sn,h)
        assert b.state.phase=="disabled" and not b.running
        b.close()


@pytest.mark.parametrize("size",[(1440,900),(1920,1080)])
def test_full_size_inventory_host_with_origin_strip(job,app,monkeypatch,tmp_path,size):
    """Real Pi MainWindow, test-only host hooks, no shared file edits or profile I/O."""
    import os
    from pathlib import Path
    from PySide6.QtCore import QSettings
    from PySide6.QtGui import QFont, QFontDatabase
    from ae_plugin_installer import gui
    j=job;leaves(j,21);history_tail(j,260)
    for i in range(8):(j.local/("External-"+str(i)+".aex")).write_bytes(b"fixture")
    sn=j.scan();hid=N.registered_host_id(j.host)
    for fname in ("segoeui.ttf","segoeuib.ttf","seguisb.ttf","consola.ttf"):
        assert QFontDatabase.addApplicationFont(str(Path("C:/Windows/Fonts")/fname))>=0
    app.setStyle("Fusion");app.setFont(QFont("Segoe UI",9));app.setPalette(gui.dark_palette())
    app.setStyleSheet(gui.QSS)
    monkeypatch.setattr(gui,"QSettings",lambda *_:QSettings(str(tmp_path/"fixture.ini"),QSettings.Format.IniFormat))
    monkeypatch.setattr(gui.core,"find_ae_installs",lambda:[j.host])
    monkeypatch.setattr(gui.core,"ofx_hosts_installed",lambda:False)
    monkeypatch.setattr(gui.core,"extractor_summary",lambda:"7-Zip")
    monkeypatch.setattr(gui,"dark_title_bar",lambda *_:None)
    class Host(gui._WorkspaceInventory):
        # Equivalent narrow host hooks for this fixture only. Report observations
        # are not passed to _pi_owned or any preview/removal source.
        origin=None
        def _visible_rows(self):
            if self.origin is not None and self.only_pi.isChecked():
                return (e for e in self._entries if self.origin.include(ui_preview.subject_id(e),only_pi=True))
            return super()._visible_rows()
        def paint_origin(self):
            b=self.origin
            if b is None:return
            for key,(item,row) in self._leaves.items():
                text,tip=b.cell(self._subjects[key],"Найдено на диске")
                item.setText(5,text);item.setToolTip(5,tip)
        def _render(self,*args):
            super()._render(*args);self.paint_origin()
    monkeypatch.setattr(gui,"_WorkspaceInventory",Host)
    w=gui.MainWindow([],inventory_provider=lambda cancelled:sn)
    pane=w.inventory_pane
    b=pane.origin=U.OriginPanel.for_window(parent=pane,context=lambda:(pane._saved_snapshot,hid),sandbox=None,supplied_inventory_provider=None,supplied_history_sources=None)
    body=pane.scan_status.parentWidget().layout()
    body.insertWidget(body.indexOf(pane.scan_status)+1,b)
    ticket=[]
    pane.refresh_button.pressed.connect(lambda:ticket.append(b.arm_refresh(hid)))
    pane.accepted.connect(lambda s:b.accept_refresh(ticket.pop(),s,hid) if s is not None and ticket else None)
    pane.only_pi.setEnabled(True)  # this fixture installs its own explicit, synthetic projection controller
    pane.only_pi.setToolTip(U.FILTER_TIP);pane.only_pi.toggled.connect(b.filter_changed)
    b.rowsChanged.connect(lambda:pane._render() if pane.only_pi.isChecked() else pane.paint_origin())
    pane.catalog.setCurrentRow(0)
    w.workspace_tabs.setCurrentWidget(pane);w.resize(*size);w.show();app.processEvents()
    try:
        # arm from the explicit button, use production inventory scan signals
        pane.refresh_button.click()
        wait_for(app,lambda:b.state.complete and not pane.running)
        assert b.state.checked==29 and b.state.reports==281
        if size[0]==1440:pane.only_pi.click()
        app.processEvents()
        assert len(pane._leaves)==(21 if size[0]==1440 else 29)
        assert sum(it.text(5)==U.SOURCE for it,e in pane._leaves.values())==21
        assert all(it.toolTip(5)==U.TOOLTIP for it,e in pane._leaves.values() if it.text(5)==U.SOURCE)
        assert not pane._selected  # viewing origin does not select or enable an action
        assert b.status.isVisible() and b.status.width()>350 and not b.resume_button.isVisible()
        assert pane.action_bar.isVisible() and pane.refresh_button.isVisible()
        pix=w.grab()
        assert (pix.width(),pix.height())==size
        artifact=tmp_path/("inventory-origin-%dx%d.png"%size)
        assert pix.save(str(artifact),"PNG")
        if os.environ.get("PI_G5_CAPTURE")=="1":
            out=Path.cwd()/"visual-g5"
            assert out.parent.name=="Pi-G5-OriginUi-1d3f" and out.is_dir()
            assert pix.save(str(out/artifact.name),"PNG")
    finally:b.shutdown();wait_for(app,lambda:not b.running);w.close();w.deleteLater();app.processEvents()

def test_factory_never_adds_native_origin_to_injected_workspace(job,app,monkeypatch):
    j=job;sn=j.scan();hid=N.registered_host_id(j.host)
    def no(*a):pytest.fail("injected or sandbox native I/O")
    monkeypatch.setattr(O,"begin_projection",no)
    for provider,history,sandbox in [(object(),None,None),(None,object(),None),(None,None,j.tmp_path)]:
        bar=U.OriginPanel.for_window(parent=None,context=lambda:(sn,hid),sandbox=sandbox,
                                     supplied_inventory_provider=provider,supplied_history_sources=history)
        assert not bar.accept_refresh(bar.arm_refresh(hid),sn,hid)
        assert bar.state.phase=="disabled" and not bar.running
        bar.close()


def test_superseded_scan_consumes_only_new_ticket_and_closes_old_cursor(screen,app,monkeypatch):
    j,b,scope,first=screen;leaves(j,1);started=Event();release=Event();seen=[];closed=[]
    advance=O.advance_projection;close=O.close_projection
    def pause(c,s,h,k):
        if not started.is_set():started.set();release.wait(3)
        seen.append(s.revision);return advance(c,s,h,k)
    def finish(c):closed.append(c);close(c)
    monkeypatch.setattr(O,"advance_projection",pause);monkeypatch.setattr(O,"close_projection",finish)
    sn,h=first()
    try:
        wait_for(app,started.is_set)
        stale=b.arm_refresh(h);new=b.arm_refresh(h)
        fresh=replace(sn,revision="fresh-accepted");scope[0]=fresh
        assert not b.accept_refresh(stale,sn,h)
        assert b.accept_refresh(new,fresh,h)
        release.set();wait_for(app,lambda:b.state.complete and not b.running)
        assert len(b.state.subjects)==1 and seen[-1]==fresh.revision
        assert len(closed)==2 and closed[0] is not closed[1]
    finally:release.set()


def test_malformed_partial_cannot_appear_complete(screen,app,monkeypatch):
    j,b,scope,accept=screen;leaves(j,1)
    def bad(cursor,sn,h,ctl):
        return O.Projection(sn.revision,"partial",(),h,0,1,1,"done")
    monkeypatch.setattr(O,"advance_projection",bad)
    accept();wait_for(app,lambda:not b.running)
    assert b.state.phase=="unavailable" and not b.state.complete and not b.state.subjects


@pytest.mark.parametrize("first,second", [
    (("partial","history",0,2,2),("checked","done",1,1,2)),  # false smaller completion
    (("partial","history",0,1,1),("checked","done",2,2,2)),  # total must not grow either
    (("partial","files",0,2,2),("partial","history",0,2,2)),
    (("partial","history",0,2,3),("partial","history",0,2,2)),
    (("partial","files",1,2,2),("partial","files",0,2,2)),
    (("partial","files",0,2,2),("partial","files",1,2,3)),  # history is already sealed
    (("partial","history",0,2,2),("partial","history",0,2,2)),
    (("partial","files",0,2,2),("partial","files",0,2,2)),
])
def test_bad_stream_terminates_without_repainting_or_reopening(screen,app,monkeypatch,first,second):
    j,b,scope,accept=screen;leaves(j,2);pages=[first,second];seen=[];closed=[]
    close=O.close_projection
    def advance(cur,snapshot,host,ctl):
        seen.append(cur)
        if not pages:raise AssertionError("an invalid page must finish its lane")
        reason,phase,checked,total,reports=pages.pop(0)
        return O.Projection(snapshot.revision,reason,(),host,checked,total,reports,phase)
    def finish(cur):
        closed.append(cur);close(cur)
    monkeypatch.setattr(O,"advance_projection",advance);monkeypatch.setattr(O,"close_projection",finish)
    accept();wait_for(app,lambda:not b.running)
    assert b.state==U.View("unavailable") and len(seen)==2 and seen[0] is seen[1] and closed==seen[:1]


def test_two_explicit_budget_resumes_at_same_checkpoint(screen,app,monkeypatch):
    j,b,scope,accept=screen;leaves(j,2);adv=O.advance_projection;closed=[];calls=[];close=O.close_projection
    from test_native_user_import import Ctl
    class Elapsed(Ctl):
        def remaining(self):return 0.
    def pause(cur,snapshot,host,control):
        calls.append(cur)
        return adv(cur,snapshot,host,Elapsed() if len(calls)<=2 else control)
    def finish(cur):closed.append(cur);close(cur)
    monkeypatch.setattr(O,"advance_projection",pause);monkeypatch.setattr(O,"close_projection",finish)
    accept();wait_for(app,lambda:b.state.phase=="budget")
    first=b.state;assert not first.subjects and len(calls)==1
    b.resume_button.click();wait_for(app,lambda:b.state.phase=="budget")
    assert b.state==first and len(calls)==2 and not closed
    b.resume_button.click();wait_for(app,lambda:not b.running)
    assert b.state.complete and len(b.state.subjects)==2 and closed==calls[:1]
