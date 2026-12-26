"""H5 native user audit: synthetic submitted plans, no product/registry operations."""
from argparse import Namespace
from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
from uuid import uuid4

import pytest
from ae_plugin_installer import core,cli,install_audit as A,native_user_import as T,user_history_store as H
from test_native_user_import import roots,Ctl,inv

def job(pr):
    p=pr/"A.aex";exe=pr/"Example.msi";reg=pr/"Selected.reg"
    dest=core.Dest("ae","Plug-ins")
    plan=core.Plan(pr/"Example FX.zip",pr,None,[
        core.Step(1,"SECRET_INSTRUCTIONS",[core.Action("copy",p,dest)]),
        core.Step(2,"do not persist",[core.Action("run",exe)]),
        core.Step(3,"never persist REG",[core.Action("reg",reg)])],["SECRET_WARNING"])
    result=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",str(pr/"AE"/"Plug-ins"/p.name)),
                           core.StepResult(1,0,"run",core.Outcome.CANCELLED,"msi_cancelled",code=1602),
                           core.StepResult(2,0,"reg",core.Outcome.SKIPPED,"stopped_before_action")),True,False)
    return plan,result,[pr/"AE"]

def call(p,r,rs,rid=None):
    return A.record_completed(p,r,rs,None,request_id=rid or uuid4())

def inspect_db(home):
    p=home/H.APP_DIR/H.NAMES["receipts"]
    return closing(sqlite3.connect(p.as_uri()+"?mode=ro",uri=True))

def test_real_user_receipt_audit_is_observation_only_reopens_idempotently(roots):
    _,home,pr=roots;p,r,rs=job(pr);rid=uuid4()
    assert call(p,r,rs,rid).status=="recorded"
    raw=(home/H.APP_DIR/H.NAMES["receipts"]).read_bytes()
    assert b"SECRET_INSTRUCTIONS" not in raw and b"SECRET_WARNING" not in raw
    assert call(p,r,rs,rid).status=="duplicate"
    with inspect_db(home) as c:
        assert c.execute("SELECT COUNT(*) FROM runs").fetchone()==(1,)
        payload=json.loads(c.execute("SELECT payload FROM reports").fetchone()[0])
        steps=payload["install_audit"]["steps"]
        assert [x["ordinal"] for x in steps]==[0,1,2]
        assert [x["reported_status"] for x in steps]==["applied","cancelled","skipped"]
        assert steps[0]["evidence"]=="copy_api_returned" and steps[0]["target"]==r.steps[0].target
        assert steps[1]["evidence"]=="process_exit" and steps[1]["code"]==1602
        assert steps[2]["target"] is None and steps[2]["evidence"]=="not_executed"
        assert c.execute("SELECT status FROM report_steps ORDER BY ordinal").fetchall()==[
            ("needs_review",),("cancelled",),("skipped",)]
        for table in ("owners","resources","steps","backups","backup_bindings","write_slot"):
            assert c.execute("SELECT count(*) FROM "+table).fetchone()==(0,)
        assert c.execute("SELECT count(*) FROM events").fetchone()==(3,)
    rows=T.current_user_history().receipts(Ctl())
    assert len(rows)==3 and all(x.package==p.archive.name for x in rows)
    assert (home/H.APP_DIR/"receipts.sqlite-journal").stat().st_size==0
    assert not (home/H.APP_DIR/T.DB).exists()
    # Same id is stable only for this exact submission and outcome.
    other=replace(p,archive=pr/"Different.zip")
    assert call(other,r,rs,rid).status=="not_recorded"
    assert (home/H.APP_DIR/H.NAMES["receipts"]).read_bytes()==raw

def test_gates_sandbox_forged_target_unconfirmed_and_unsupported_runtime(roots,monkeypatch):
    _,home,pr=roots;p,r,rs=job(pr)
    monkeypatch.setattr(core,"is_admin",lambda:True)
    assert call(p,r,rs).status=="skipped"
    monkeypatch.setattr(core,"is_admin",lambda:False)
    assert A.record_completed(p,replace(r,sandbox=True),rs,pr/"sandbox",request_id=uuid4()).status=="skipped"
    bad=replace(r,steps=(replace(r.steps[0],target=str(pr/"different.aex")),*r.steps[1:]))
    assert call(p,bad,rs).status=="not_recorded"
    monkeypatch.setattr(A,"_supported",lambda:False)
    assert call(p,r,rs).reason=="unsupported_runtime"
    assert not (home/H.APP_DIR).exists()

def test_external_success_and_worker_failure_do_not_mark_installed(roots):
    _,home,pr=roots
    p=core.Plan(pr/"Trial.zip",pr,None,[core.Step(0,"never persist",[core.Action("run",pr/"setup.exe")])],[])
    external=core.RunResult((core.StepResult(0,0,"run",core.Outcome.NEEDS_REVIEW,"external_unverified",code=0),))
    fallback=core.RunResult((core.StepResult(-1,None,"worker",core.Outcome.NEEDS_REVIEW,"worker_exception"),),True)
    assert call(p,external,[]).status=="recorded" and call(p,fallback,[]).status=="recorded"
    with inspect_db(home) as c:
        payloads=[json.loads(row[0])["install_audit"]["steps"][0] for row in c.execute("SELECT payload FROM reports ORDER BY rowid")]
        assert [s["evidence"] for s in payloads]==["process_exit","unverified"]
        assert all(s["target"] is None for s in payloads)
        assert c.execute("SELECT final_status FROM runs").fetchall()==[("needs_review",),("needs_review",)]

def test_busy_or_failed_record_does_not_repeat_install(roots,monkeypatch):
    _,home,pr=roots;p,r,rs=job(pr)
    assert call(p,r,rs).status=="recorded"
    with inspect_db(home) as connection:
        connection.execute("BEGIN")
        assert connection.execute("SELECT count(*) FROM reports").fetchone()==(1,)
        # Fail before commit in fixed user txn; no partial report/run/ownership.
        def fail(*a):raise H.Unavailable("fixture_busy")
        monkeypatch.setattr(T,"_validate",fail)
        assert call(p,r,rs).status=="not_recorded"
    with inspect_db(home) as c:assert c.execute("SELECT count(*) FROM reports").fetchone()==(1,)

def test_cli_one_attempt_warns_on_audit_failure_without_changing_install_status(tmp_path,monkeypatch,capsys):
    p=core.Plan(tmp_path/"Example.zip",tmp_path,None,[core.Step(0,"",[core.Action("copy",tmp_path/"A.aex",
        core.Dest("abs",str(tmp_path/"target")))])],[])
    r=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",str(tmp_path/"target"/"A.aex")),))
    calls=[];audit=[]
    args=Namespace(sandbox=None,paths=[p.archive],ae=None,yes=True,dry_run=False,ofx=False,password=None,pause=False)
    monkeypatch.setattr(cli,"collect_archives",lambda *_:[p.archive])
    monkeypatch.setattr(cli,"print_plan",lambda *_:None)
    monkeypatch.setattr(cli,"choose_ae",lambda *_:[])
    monkeypatch.setattr(cli,"relaunch_as_admin",lambda *_:False)
    for name in ("extract","extract_nested","ae_running","is_admin","extractor_summary"):
        monkeypatch.setattr(core,name,lambda *a:False)
    monkeypatch.setattr(core,"analyze",lambda *a:p)
    monkeypatch.setattr(core,"execute_result",lambda *a:calls.append(1) or r)
    def failed(*a,**kw):
        audit.append((a,kw));return A.AuditResult("not_recorded","storage_unavailable")
    monkeypatch.setattr(A,"record_completed",failed)
    assert cli.run(args)==0 and len(calls)==len(audit)==1
    assert "Pi" in capsys.readouterr().out


def test_zxp_worker_chosen_bundle_not_saved_or_replayed_for_changed_result(roots):
    _,home,pr=roots;rid=uuid4()
    p=core.Plan(pr/"Panel.zip",pr,None,[core.Step(0,"",[
        core.Action("zxp",pr/"Panel.zxp",core.Dest("ae","CEP"))])],[])
    target=pr/"AE"/"CEP"
    one=core.RunResult((core.StepResult(0,0,"zxp",core.Outcome.APPLIED,"copied",str(target/"SecretBundleOne")),))
    two=replace(one,steps=(replace(one.steps[0],target=str(target/"SecretBundleTwo")),))
    assert call(p,one,[pr/"AE"],rid).status=="recorded"
    assert call(p,two,[pr/"AE"],rid).status=="not_recorded"
    with inspect_db(home) as c:
        data=json.loads(c.execute("SELECT payload FROM reports").fetchone()[0])["install_audit"]
        assert data["steps"][0]["target"]==str(target)
        assert data["steps"][0]["evidence"]=="unpack_api_returned"
        assert data["steps"][0]["status"]=="needs_review"
    raw=(home/H.APP_DIR/H.NAMES["receipts"]).read_bytes()
    assert b"SecretBundleOne" not in raw and b"SecretBundleTwo" not in raw


@pytest.mark.parametrize("suffix",["-journal","-wal","-shm"])
def test_receipts_sidecars_are_never_replayed_or_removed(roots,suffix):
    _,home,pr=roots;p,r,rs=job(pr)
    assert call(p,r,rs).status=="recorded"
    db=home/H.APP_DIR/H.NAMES["receipts"];before=db.read_bytes()
    sidecar=db.with_name(db.name+suffix);sidecar.write_bytes(b"fixture bytes")
    assert call(p,r,rs).status=="not_recorded"
    with pytest.raises(H.Unavailable):T.current_user_history().receipts(Ctl())
    assert sidecar.read_bytes()==b"fixture bytes" and db.read_bytes()==before


@pytest.mark.parametrize("code,outcome,reason",[(3010,core.Outcome.REBOOT_PENDING,"msi_reboot"),
                                               (5,core.Outcome.FAILED,"process_failed")])
def test_msi_pending_and_failure_remain_pending_or_failed(roots,code,outcome,reason):
    _,home,pr=roots
    p=core.Plan(pr/"Pack.zip",pr,None,[core.Step(1,"",[core.Action("run",pr/"Pack.msi")])],[])
    r=core.RunResult((core.StepResult(0,0,"run",outcome,reason,code=code),))
    assert call(p,r,[]).status=="recorded"
    with inspect_db(home) as c:
        assert c.execute("SELECT final_status FROM runs").fetchone()==(outcome.value,)
        assert c.execute("SELECT kind,reason,code FROM report_steps").fetchone()==("run",reason,code)
        assert c.execute("SELECT count(*) FROM owners").fetchone()==(0,)


def test_qt_adapter_keeps_exact_view_without_changing_ui_or_permitting_new_values(roots):
    from ae_plugin_installer import ui_history as ui
    for name in ("_EVENTS","_STATUSES","_INTENT","_LEGACY"):
        assert getattr(H,name)==getattr(ui,name).keys()
    for label in ("Example.zip","Sample FX",None,"bad/label",""):
        assert H._display_name(label)==ui._display_name(label)
    _,_,pr=roots;p,r,rs=job(pr)
    assert call(p,r,rs).status=="recorded"
    service=T.current_user_history()
    rows=service.readers(inv).receipts.read(Ctl())
    assert all(type(row) is ui.ReceiptView for row in rows)
    assert [ui._receipt(row).package for row in rows]==["Example FX.zip"]*3
