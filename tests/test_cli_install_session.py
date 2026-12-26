"""H9 pure delivery state machine. Bytes enter by hand; no network, admin, AE or real profile."""
import hashlib
import json
import shutil
from unittest.mock import Mock
from uuid import UUID

import pytest

from ae_plugin_installer import core, install_audit as A, install_origin as O
from test_install_origin import job, case, roots
from test_install_audit import inspect_db


def product():
    from ae_plugin_installer import cli_install_session as S
    return S


def create(c, count=1, **overrides):
    S=product()
    sink=Mock(wraps=A.record_completed)
    before=Mock(wraps=O.before_copy);after=Mock(wraps=O.after_copy)
    opts=dict(record=sink,before=before,after=after);opts.update(overrides)
    s=S.Session([c.plan]*count, (c.host,), extracted_roots=(c.src,)*count, ports=S.Ports(**opts))
    return s,sink,before,after


def frame(packet,t,i=None,result=None):
    f=dict(t=t,run=packet["run"],batch=packet["batch"])
    if i is not None:f.update(i=i,**packet["archives"][i])
    if result is not None:f["result"]=result.to_dict()
    return json.dumps(f,separators=(",",":")).encode("ascii")


def dispatch(s):
    peer=object();wire=s.dispatch(peer);assert type(wire) is bytes
    return peer,json.loads(wire)


def valid(s,peer,p,i,r):
    assert s.receive(peer,frame(p,"archive_start",i))
    assert s.receive(peer,frame(p,"archive_done",i,r))


def test_ack_bound_to_original_then_clean_eof_only_can_store(job):
    c=job;s,sink,before,after=create(c);peer,p=dispatch(s)
    assert before.call_count==1 and not after.called and not c.target.exists()
    op=p["archives"][0];assert UUID(hex=op["operation"])==before.call_args.kwargs["request_id"]
    # Later edits to the original mutable form cannot change the approved wire job.
    original=c.plan.steps[0].actions[0].dest.path;c.plan.steps[0].actions[0].dest.path="other"
    try:
        shutil.copy2(c.file,c.target);valid(s,peer,p,0,c.outcome)
        assert not sink.called and not after.called
        assert s.receive(peer,frame(p,"done")) and not sink.called
        out=s.end(peer,eof=True,exit_code=0)
        assert out.state=="completed" and out.install_statuses==("applied",) and out.history==("recorded",)
        assert out.reported==1 and not out.retry and sink.call_count==1 and after.call_count==1
        assert s.end(peer,eof=True,exit_code=0)==out and sink.call_count==1
        assert not s.receive(peer,frame(p,"done"))
        with inspect_db(c.home) as db:
            report=json.loads(db.execute("select payload from reports").fetchone()[0])["install_audit"]
            assert report["copy_observation"]["rows"][0]["status"]=="appeared_matching_payload"
            assert report["copy_observation"]["request_id"]==op["operation"]
            assert report["copy_observation"]["can_remove"] is report["copy_observation"]["verified_owner"] is False
            assert db.execute("select count(*) from owners").fetchone()==(0,)
    finally:c.plan.steps[0].actions[0].dest.path=original


@pytest.mark.parametrize("defect",["wrong_run","wrong_batch","other_operation","wrong_plan",
    "wrong_index","bool_index","wrong_peer","reordered","duplicate_start","duplicate_end",
    "extra_after_done","missing_eof","worker_lost","false_exit","unknown_result","wrong_target",
    "extra_path","duplicate_field","oversize","raw_object","malformed"])
def test_unconfirmed_frames_never_store_even_a_valid_prefix(job,defect):
    c=job;s,sink,_,after=create(c);q,p=dispatch(s)
    start=frame(p,"archive_start",0);finish=frame(p,"archive_done",0,c.outcome);done=frame(p,"done")
    if defect in ("duplicate_end","extra_after_done","missing_eof","worker_lost","false_exit"):
        valid(s,q,p,0,c.outcome)
        if defect=="duplicate_end":assert not s.receive(q,finish)
        elif defect=="worker_lost":s.abort("disconnected")
        else:
            assert s.receive(q,done)
            if defect=="extra_after_done":assert not s.receive(q,done)
            else:s.end(q,eof=defect!="missing_eof",exit_code=1 if defect=="false_exit" else 0)
    elif defect in ("unknown_result","wrong_target"):
        assert s.receive(q,start);j=json.loads(finish)
        if defect=="unknown_result":j["result"]["steps"][0]["reason"]="some free text"
        else:j["result"]["steps"][0]["target"]=str(c.target.with_name("Other.aex"))
        assert not s.receive(q,json.dumps(j).encode())
    elif defect=="duplicate_start":
        assert s.receive(q,start) and not s.receive(q,start)
    elif defect=="reordered":assert not s.receive(q,finish)
    else:
        d=json.loads(start)
        field={"wrong_run":"run","wrong_batch":"batch","other_operation":"operation","wrong_plan":"plan_digest"}.get(defect)
        if field:d[field]="f"*len(d[field])
        if defect=="extra_path":d["path"]="D:/not/a/fixture"
        if defect=="wrong_index":d["i"]=1
        if defect=="bool_index":d["i"]=False
        value=json.dumps(d).encode()
        if defect=="duplicate_field":value=value.replace(b'"i": 0',b'"i": 0, "i": 0')
        if defect=="oversize":value=b" "*(513*1024)+start
        if defect=="raw_object":value=d
        if defect=="malformed":value=b"{"
        assert not s.receive(object() if defect=="wrong_peer" else q,value)
    out=s.end(q,eof=True,exit_code=0)
    assert out.state in ("unknown","partial_unconfirmed") and not out.history and not out.retry
    assert not sink.called and not after.called and not list(c.home.iterdir())


@pytest.mark.parametrize("reason,state",[("uac_refused","uac_refused"),("cancelled","cancelled_before_dispatch"),
                                        ("launch_failed","not_dispatched")])
def test_prelaunch_result_is_not_a_completed_install(job,reason,state):
    s,sink,before,after=create(job)
    out=s.abort(reason);assert out.state==state and not out.reported and not out.retry
    assert s.dispatch(object()) is None and not any(m.called for m in (before,after,sink))


def test_interrupted_batch_distinct_from_no_execution_and_not_claimed(job):
    s,sink,before,after=create(job,2);q,p=dispatch(s)
    assert p["archives"][0]["operation"]!=p["archives"][1]["operation"]
    valid(s,q,p,0,job.outcome);assert s.receive(q,frame(p,"archive_start",1))
    out=s.abort("cancelled");assert out.state=="partial_unconfirmed" and out.reported==1
    assert not any(m.called for m in (before,after,sink)) and not out.retry


def test_sealed_batch_contains_failure_and_records_distinct_without_observation(job):
    c=job;s,sink,before,after=create(c,2);q,p=dispatch(s)
    fail=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.FAILED,"destination_error",str(c.target)),),True)
    valid(s,q,p,0,c.outcome);valid(s,q,p,1,fail)
    assert s.receive(q,frame(p,"done"))
    out=s.end(q,eof=True,exit_code=1)
    assert out.state=="completed" and out.history==("recorded","recorded") and out.install_statuses==("applied","failed")
    assert sink.call_count==2 and not before.called and not after.called
    with inspect_db(c.home) as db:
        reports=db.execute("select payload from reports").fetchall()
        assert len(reports)==2 and all("copy_observation" not in json.loads(p[0])["install_audit"] for p in reports)


def test_failed_storage_has_no_retry_and_keeps_real_state(job):
    record=Mock(side_effect=RuntimeError("private detail"));s,_,_,_=create(job,record=record)
    q,p=dispatch(s);valid(s,q,p,0,job.outcome);s.receive(q,frame(p,"done"))
    out=s.end(q,eof=True,exit_code=0)
    assert out.install_statuses==("applied",) and out.history==("unconfirmed",) and not out.retry
    assert s.end(q,eof=True,exit_code=0)==out and record.call_count==1 and not list(job.home.iterdir())


def test_no_default_native_paths_or_legacy_messages(job):
    c=job;S=product();s=S.Session([c.plan],(c.host,),extracted_roots=(c.src,));q,p=dispatch(s)
    assert not s.receive(q,b'{"t":"hello","admin":true}')
    assert s.end(q,eof=True,exit_code=0).state=="unknown" and not list(c.home.iterdir())


def test_wire_canonical_and_default_ports_have_no_native_effect(job):
    c=job;S=product();s=S.Session([c.plan],(c.host,),extracted_roots=(c.src,))
    q,p=dispatch(s);refs=p["archives"]
    def digest(value):
        return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")).hexdigest()
    assert refs[0]["plan_digest"]==digest([p["plans"][0],p["ae_roots"]])
    assert p["batch"]==digest([p["run"],refs])
    assert p["sandbox"] is None and s.dispatch(q) is None
    valid(s,q,p,0,c.outcome);assert s.receive(q,frame(p,"done"))
    assert s.end(q,eof=True,exit_code=0).history==("not_requested",)
    assert not list(c.home.iterdir()) and not c.target.exists()


@pytest.mark.parametrize("when",["before","after"])
def test_failed_capture_does_not_repeat_or_lose_the_completed_report(job,when):
    c=job;hook=Mock(side_effect=RuntimeError("private diagnostic detail"))
    s,sink,_,_=create(c,**{when:hook})
    q,p=dispatch(s);shutil.copy2(c.file,c.target);valid(s,q,p,0,c.outcome)
    assert s.receive(q,frame(p,"done"))
    out=s.end(q,eof=True,exit_code=0);assert hook.call_count==sink.call_count==1 and out.history==("recorded",)
    with inspect_db(c.home) as conn:
        assert "copy_observation" not in json.loads(conn.execute("select payload from reports").fetchone()[0])["install_audit"]


def test_before_first_authenticated_result_disconnect_does_not_mean_uac_refusal(job):
    c=job;s,sink,before,_=create(c);q,p=dispatch(s)
    assert s.receive(q,frame(p,"archive_start",0))
    out=s.abort("uac_refused");assert out.state=="unknown" and out.reported==0 and not sink.called
    assert out==s.abort("cancelled") and before.call_count==1 and not list(c.home.iterdir())

@pytest.mark.parametrize("reply,expect",[
    (None, "unconfirmed"),(object(),"unconfirmed"),
    (A.AuditResult("recorded","wrong_reason"), "unconfirmed"),
    (A.AuditResult("not_recorded","storage_unavailable"), "unconfirmed"),
    (A.AuditResult("not_recorded","unsupported_runtime"), "not_recorded"),
    (A.AuditResult("duplicate","observation_only"), "duplicate")])
def test_exact_history_acknowledgement(job,reply,expect):
    sink=Mock(return_value=reply);s,_,_,_=create(job,record=sink);q,p=dispatch(s)
    valid(s,q,p,0,job.outcome);assert s.receive(q,frame(p,"done"))
    end=s.end(q,eof=True,exit_code=0)
    assert end.history==(expect,) and end.install_statuses==("applied",) and not end.retry
    assert s.end(q,eof=True,exit_code=0) is end and sink.call_count==1


def test_preflight_long_escaped_targets_and_cumulative_no_observer(job):
    S=product();host=job.host;root=job.src
    # ASCII-escaped non-BMP character consumes 12 bytes before the filename.
    dest=core.Dest("ae",chr(0x1f642)*130)
    def plan(n):
        return core.Plan(root/"Demo.zip",root,None,[core.Step(0,"",[
            core.Action("copy",root/f"s{i}",dest) for i in range(n)])])
    # Small request, 256 expanded rows exceed neither row nor frame capacity.
    p=plan(128);hosts=[host/"a",host/"b"];s=S.Session([p],hosts)
    peer,pkt=dispatch(s);r=core.RunResult(tuple(core.StepResult(0,i,"copy",core.Outcome.APPLIED,"copied",
        str(h/dest.path/f"s{i}")) for i in range(128) for h in hosts))
    valid(s,peer,pkt,0,r);assert s.receive(peer,frame(pkt,"done"))
    assert s.end(peer,eof=True,exit_code=0).install_statuses==("applied",)
    cb=Mock()
    with pytest.raises(ValueError): S.Session([plan(168)], hosts,ports=S.Ports(before=cb))
    # Ten individually deliverable jobs exceed the cumulative normal stream limit.
    with pytest.raises(ValueError): S.Session([p]*10,hosts,ports=S.Ports(before=cb))
    cb.assert_not_called()


def test_maximal_zxp_name_accounted_without_archive_open(job):
    S=product();src=job.src;hosts=[job.host/str(i) for i in range(32)]
    dest=core.Dest("ae","CEP");a=core.Action("zxp",src/"missing.zxp",dest)
    def plan(n):return core.Plan(src/"A.zip",src,None,[core.Step(0,"",[a]*n)])
    with pytest.raises(ValueError): S.Session([plan(70)],hosts)
    s=S.Session([plan(1)],hosts);peer,p=dispatch(s)
    r=core.RunResult(tuple(core.StepResult(0,0,"zxp",core.Outcome.APPLIED,"copied",str(h/"CEP"/("A"*160))) for h in hosts))
    valid(s,peer,p,0,r);assert s.receive(peer,frame(p,"done"))
    assert s.end(peer,eof=True,exit_code=0).install_statuses==("applied",)
