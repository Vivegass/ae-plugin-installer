"""Production parent routing with an in-memory wire; no worker, external installation or live profile."""
from contextlib import closing
from io import StringIO
import json
from pathlib import Path
import sqlite3
import sys
import time
from threading import Event, current_thread, main_thread
from unittest.mock import Mock
from uuid import UUID

import pytest
from ae_plugin_installer import native_user_import as storage, ui_history as views
from ae_plugin_installer.native_user_import import current_user_history as real_history
from PySide6.QtCore import QTimer
from ae_plugin_installer import core, gui, install_audit as A, removal_impact, user_history_store as H
from test_gui_read_ports import wiring
from test_inventory_ui import app, close_fixture_windows, snap, wait_for
from test_native_user_import import roots
from test_native_preview_ui import choose, idle, leaf


def jobs(folder, kinds=("copy","msi_cancelled","msi_reboot","msi_failed")):
    plans=[]
    for i,kind in enumerate(kinds):
        a=(core.Action("copy",folder/"one.aex",core.Dest("abs",str(folder/"Target")))
           if kind=="copy" else core.Action("run",folder/"example.msi"))
        plans.append(core.Plan(folder/f"Pack{i}.zip",folder,None,[core.Step(0,"PRIVATE README",[a])],[]))
    return plans


class Wire(StringIO):
    def __init__(self,kinds,mode,after_send=None):
        super().__init__();self.kinds=kinds;self.mode=mode;self.after_send=after_send
    def readline(self,*_):return json.dumps({"token":"fixture"})
    def write(self,data):
        n=super().write(data)
        if self.after_send:
            hook=self.after_send;self.after_send=None;hook()
        return n
    def __iter__(self):
        sent=json.loads(self.getvalue().splitlines()[0])
        for i,k in enumerate(self.kinds):
            plan=core.Plan.from_dict(sent["plans"][i]);a=plan.actions[0]
            yield json.dumps({"t":"archive_start","i":i})
            if k=="copy":
                target=str(Path(a.dest.path)/a.item.name)
                step=core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",
                                     str(plan.root/"wrong") if self.mode=="forged" else target)
            else:
                code={"msi_cancelled":1602,"msi_reboot":3010,"msi_failed":5}[k]
                status,reason=core._process_status(True,code)
                step=core.StepResult(0,0,"run",status,reason,code=code)
            row=json.dumps({"t":"archive_done","i":i,"result":core.RunResult((step,)).to_dict()})
            if self.mode=="orphan":return
            yield row
            if self.mode=="duplicate":yield row
        if self.mode=="missing_done":return
        yield '{"t":"done"}'
        if self.mode=="extra_after_done":yield '{"t":"archive_done","i":0}'


def wire(monkeypatch,kinds,mode="ok",after_send=None):
    stream=Wire(kinds,mode,after_send)
    conn=Mock();conn.makefile.return_value=stream
    srv=Mock();srv.accept.return_value=(conn,("127.0.0.1",1))
    srv.getsockname.return_value=("127.0.0.1",1)
    monkeypatch.setattr(gui.socket,"socket",lambda *_:srv)
    monkeypatch.setattr(gui.secrets,"token_hex",lambda *_:"fixture")
    fn=Mock(return_value=None)
    if mode=="uac":fn.side_effect=OSError("fixture: worker never started")
    monkeypatch.setattr(gui,"launch_worker",fn)
    return fn


def test_legacy_gui_reports_are_provisional_and_never_audited(app,wiring,roots,monkeypatch):
    _,home,pr=roots;kinds=("copy","msi_cancelled","msi_reboot","msi_failed");plans=jobs(pr,kinds)
    sent=[]
    def after_send():
        sent.append(plans[0].actions[0].dest.path)
        plans[0].actions[0].dest.path=str(pr/"Changed")
    launch=wire(monkeypatch,kinds,after_send=after_send)
    monkeypatch.setattr(core,"is_admin",lambda:False);monkeypatch.setattr(core,"ae_running",lambda:False)
    w=gui.MainWindow([]);w.show();assert w._install_audit is not None
    monkeypatch.setattr(w,"message_box",lambda *_:None)
    entries=[gui.Entry(i+1,p.archive,plan=p,status="ready") for i,p in enumerate(plans)]
    w.entries.update({e.id:e for e in entries})
    spy=Mock(wraps=A.record_completed);monkeypatch.setattr(A,"record_completed",spy)
    errors=[];awake=Event()
    monkeypatch.setattr(sys,"excepthook",lambda typ,exc,tb:errors.append(str(exc)))
    w.start_install(entries)
    QTimer.singleShot(0,awake.set)
    deadline=time.monotonic()+12
    while w.session is not None and not errors and time.monotonic()<deadline:
        app.processEvents()
        time.sleep(.01)
    assert w.session is None and not errors and awake.is_set()
    assert launch.call_count==1 and sent==[str(pr/"Target")]
    assert not spy.called and not (home/H.APP_DIR/H.NAMES["receipts"]).exists()
    assert all(e.status=="needs_review" for e in entries)
    assert [e.last_result.status for e in entries]==["applied","cancelled","reboot_pending","failed"]
    assert not (pr/"Target").exists()
    w.close()


@pytest.mark.parametrize("mode,count",[("ok",0),("forged",0),("orphan",0),("uac",0),("duplicate",0),("missing_done",0),("extra_after_done",0)])
def test_bad_transport_cannot_invent_audit_or_repeat_install(app,roots,monkeypatch,mode,count):
    _,_,pr=roots;launch=wire(monkeypatch,("copy",),mode);monkeypatch.setattr(core,"is_admin",lambda:False)
    spy=Mock(return_value=A.AuditResult("recorded","observation_only"));monkeypatch.setattr(A,"record_completed",spy)
    s=gui.InstallSession([jobs(pr,("copy",))[0].to_dict()],[],None,True)
    s._install_audit=gui._InstallAuditGate()
    s.archive_finished.emit(0,"forged Qt event")
    assert spy.call_count==0
    s.run()
    assert spy.call_count==count and launch.call_count==1


def test_warning_without_retry_and_no_refresh_on_unconfirmed_legacy_result(app,roots,monkeypatch):
    _,_,pr=roots;launch=wire(monkeypatch,("copy",));monkeypatch.setattr(core,"is_admin",lambda:False)
    spy=Mock(side_effect=RuntimeError("PRIVATE_DIAGNOSTIC"))
    monkeypatch.setattr(A,"record_completed",spy)
    s=gui.InstallSession([jobs(pr,("copy",))[0].to_dict()],[],None,True)
    s._install_audit=gui._InstallAuditGate()
    messages=[];results=[];refresh=[];end=[]
    s.message.connect(lambda k,m:messages.append((k,str(m))))
    s.archive_finished.connect(lambda i,r:results.append(r))
    s.history_committed.connect(lambda:refresh.append(1));s.completed.connect(end.append)
    s.run()
    assert launch.call_count==1 and results[0].succeeded and end==[""] and not refresh
    assert not spy.called and not s._history_commit_durable
    assert len(messages)==1 and messages[0][0]=="warn" and "PRIVATE" not in messages[0][1]
    assert "SQLite" in messages[0][1]


def test_legacy_worker_prose_never_green_or_unqualified_and_prompt_reply_unchanged(app,roots,monkeypatch):
    _,_,pr=roots;launch=wire(monkeypatch,("copy",))
    monkeypatch.setattr(core,"is_admin",lambda:False)
    outcomes=[];messages=[];requests=[];response=[]
    normal=Wire.__iter__
    def legacy_events(stream):
        for kind in ("ok","step","info","warn","error"):
            yield json.dumps({"t":kind,"msg":"worker says "+kind})
        yield json.dumps({"t":"remaining","items":["worker says remaining"]})
        yield json.dumps({"t":"ask","msg":"worker asks","default":False})
        response.append(json.loads(stream.getvalue().splitlines()[-1]))
        yield from normal(stream)
    monkeypatch.setattr(Wire,"__iter__",legacy_events)
    s=gui.InstallSession([jobs(pr,("copy",))[0].to_dict()],[],None,True)
    s.archive_finished.connect(lambda i,r:outcomes.append(r))
    s.message.connect(lambda k,m:messages.append((k,m)))
    def answer(kind,prompt,holder):
        requests.append((kind,prompt,holder["answer"]));holder["answer"]=True;holder["event"].set()
    s.request.connect(answer)
    s.run()
    worker=[(k,m.get("msg",str(m.get("items","")))) for k,m in messages if "worker says" in m.get("msg","") or "worker says" in str(m.get("items",""))]
    assert len(worker)==6 and all(k=="warn" and m.startswith("Pi: ") for k,m in worker)
    assert requests[0][0]=="ask" and requests[0][2] is False and requests[0][1].startswith("Pi: ")
    assert response==[{"answer":True}] and outcomes[0].succeeded and launch.call_count==1 and not s._history_commit_durable


@pytest.mark.parametrize("scope",["sandbox","injected","elevated","retired"])
def test_other_workspaces_never_write_install_audit(app,wiring,tmp_path,monkeypatch,scope):
    import ae_plugin_installer.ui_history as ui
    monkeypatch.setattr(core,"is_admin",lambda:scope=="elevated")
    w=gui.MainWindow([],str(tmp_path) if scope=="sandbox" else None,
                     history_sources=ui.HistorySources() if scope=="injected" else None)
    if scope in ("sandbox","injected"):
        assert w._install_audit is None and w.inventory_pane._native_factory is None
    else:
        gate=w._install_audit
        if scope=="retired":gate.retire()
        spy=Mock();monkeypatch.setattr(A,"record_completed",spy)
        p=jobs(tmp_path,("copy",))[0]
        wire(monkeypatch,("copy",));s=gui.InstallSession([p.to_dict()],[],None,scope!="elevated")
        s._install_audit=gate;s.run();assert not spy.called
    w.close()


def test_g2_factory_is_lazy_and_called_only_by_explicit_preview(app,wiring,monkeypatch):
    invoked=[];f=wiring
    def factory(snapshot):
        assert current_thread() is not main_thread()
        invoked.append(snapshot)
        raise ValueError("fixture blocked before native reader")
    monkeypatch.setattr(removal_impact,"PreparedImpact",factory)
    w=gui.MainWindow([]);w.show();p=w.inventory_pane
    assert p._native_factory is factory and not invoked
    w.workspace_tabs.setCurrentWidget(p)
    p.refresh_button.click();wait_for(app,lambda:bool(p._leaves))
    p._activate(leaf(p,"Independent.aex"),0);assert not invoked
    choose(p)
    wait_for(app,lambda:bool(invoked) and idle(p))
    assert len(invoked)==1 and not p.last_preview
    w.close()

def test_retired_writer_fence_waits_only_for_inflight_write_then_denies(app,roots,monkeypatch):
    from threading import Thread
    _,_,pr=roots;p=jobs(pr,("copy",))[0];gate=gui._InstallAuditGate()
    entered=Event();release=Event();ended=Event();waiting=Event()
    calls=[]
    def call(*args,**kw):
        calls.append(kw);entered.set();assert release.wait(5)
        return A.AuditResult("recorded","observation_only")
    monkeypatch.setattr(A,"record_completed",call)
    def retire():
        waiting.set();gate.retire();ended.set()
    t=Thread(target=lambda:gate.report(p,core.RunResult(),(),UUID(int=1)))
    guard=Thread(target=retire);t.start();assert entered.wait(1);guard.start()
    try:
        assert waiting.wait(1) and not ended.wait(.025)
    finally:
        release.set();t.join(2);guard.join(2)
    assert ended.is_set() and len(calls)==1
    assert gate.report(p,core.RunResult(),(),UUID(int=2))=="skipped" and len(calls)==1


def test_history_refresh_only_after_explicit_read_visible_idle_and_not_retired(app,wiring):
    f=wiring;w=gui.MainWindow([]);w.show();h=w.history_pane;w.workspace_tabs.setCurrentWidget(h)
    w._on_history_committed();assert not f.reads
    h.reload.click();wait_for(app,lambda:not h.busy);assert len(f.reads)==1
    w._on_history_committed();wait_for(app,lambda:not h.busy);assert len(f.reads)==2
    w.workspace_tabs.setCurrentIndex(0);w._on_history_committed();assert len(f.reads)==2
    w.workspace_tabs.setCurrentWidget(h);w._retire_install_audit();w._on_history_committed()
    assert len(f.reads)==2 and not h.busy
    w.close()

@pytest.mark.parametrize("visibility",["shown","hidden","minimized"])
def test_scanned_workspace_reloads_current_revision_only_when_visible(app,wiring,roots,monkeypatch,visibility):
    from test_gui_read_ports import tick
    _,home,pr=roots
    reader=real_history();reads=[];release=Event();started=Event()
    class Sources:
        def readers(self,supplier):
            bound=reader.readers(supplier)
            def observed(control):
                reads.append(1)
                if len(reads)>1:
                    started.set()
                    if not release.wait(5):raise AssertionError("fixture barrier timed out")
                return bound.receipts.read(control)
            return views.HistorySources(views.ReadOnly(observed),bound.legacy,None,"user")
    monkeypatch.setattr(storage,"current_user_history",Sources)
    monkeypatch.setattr(core,"is_admin",lambda:False);monkeypatch.setattr(core,"ae_running",lambda:False)
    w=gui.MainWindow([]);w.show();h=w.history_pane;inventory=w.inventory_pane
    monkeypatch.setattr(w,"message_box",lambda *_:None)
    def drain(done):
        end=time.monotonic()+8
        while not done() and time.monotonic()<end:
            app.processEvents();time.sleep(.005)
        assert done()
    try:
        w.workspace_tabs.setCurrentWidget(inventory);inventory.refresh_button.click();tick(app,w)
        assert h._revision
        w.workspace_tabs.setCurrentWidget(h);h.reload.click();drain(lambda:not h.busy)
        assert len(reads)==1 and h.table.rowCount()==0
        if visibility=="hidden":w.hide()
        if visibility=="minimized":w.showMinimized();app.processEvents()
        launch=wire(monkeypatch,("copy",))
        p=jobs(pr,("copy",))[0];e=gui.Entry(1,p.archive,plan=p,status="ready");w.entries[e.id]=e
        w.start_install([e]);drain(lambda:w.session is None);release.set()
        drain(lambda:not h.busy and (h._retired_reader is None or not h._retired_reader.is_alive()))
        db=home/H.APP_DIR/H.NAMES["receipts"]
        assert not db.exists()
        assert launch.call_count==1 and e.status=="needs_review"
        assert h.table.rowCount()==0 and len(reads)==1 and not started.is_set()
        if visibility!="shown":
            w.showNormal();h.reload.click();drain(lambda:not h.busy)
            assert h.table.rowCount()==0 and len(reads)==2
    finally:
        release.set();w.close()
