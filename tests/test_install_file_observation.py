"""H6 read-only observation. Only disposable regular files, never AE or user storage."""
from pathlib import Path
import hashlib, os, shutil, uuid
from types import SimpleNamespace
import pytest
from ae_plugin_installer import core, install_file_observation as h
from ae_plugin_installer import native_ae_scope as scope


@pytest.fixture
def case(tmp_path, monkeypatch):
    known=SimpleNamespace(profile=tmp_path/"User",program=tmp_path/"Programs")
    src=known.profile/"AppData"/"Local"/"Temp"/"aeinst_a1234567"
    host=known.program/"Adobe"/"Adobe After Effects 2026"
    local=host/"Support Files"/"Plug-ins"
    common=known.program/"Adobe"/"Common"/"Plug-ins"/"7.0"/"MediaCore"
    for folder in (src,local,common): folder.mkdir(parents=True)
    file=src/"Example.aex";file.write_bytes(b"synthetic AEX, not binary code")
    reg=scope._Registration(host,local,common)
    monkeypatch.setattr(scope,"_known_context",lambda w:known)
    monkeypatch.setattr(scope,"_machine_records",lambda:(reg,))
    act=core.Action("copy",file,core.Dest("ae",r"Support Files\Plug-ins"))
    plan=core.Plan(tmp_path/"Example.zip",src,None,[core.Step(1,"",[act])])
    rid=uuid.uuid4()
    def before(): return h.capture_before(plan,(host,),None,request_id=rid,extracted_root=src)
    def finish(c,target=None,result=None):
        target=target or local/file.name
        if result is None: result=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",str(target)),))
        return h.compare_after(c,plan,result,(host,),None,request_id=rid)
    return SimpleNamespace(**locals())


def test_absent_matching_is_only_candidate_not_owner(case):
    c=case;old=c.before();target=c.local/c.file.name
    # Another writer, not Pi. Same bytes must NOT prove that Pi created this.
    target.write_bytes(c.file.read_bytes())
    report=c.finish(old)
    assert report.reason=="observed" and len(report.rows)==1
    row=report.rows[0]
    assert (row.step,row.action,row.area,row.relative)==(0,0,"ae_plugins","Example.aex")
    assert row.status=="appeared_matching_payload" and row.reason=="creator_not_observed"
    assert row.before is None and row.after.sha256==row.source.sha256==hashlib.sha256(target.read_bytes()).hexdigest()
    assert row.after.identity!=row.source.identity and row.after.identity.startswith("w1-")
    assert not row.verified_owner and not row.can_remove
    assert c.finish(old).reason=="already_consumed"


@pytest.mark.parametrize("old,expected",[(b"old","preexisting_changed"),(None,"preexisting_matching")])
def test_preexisting_is_not_a_new_install(case,old,expected):
    c=case; target=c.local/c.file.name
    target.write_bytes(c.file.read_bytes() if old is None else old)
    pending=c.before();shutil.copy2(c.file,target)
    row=c.finish(pending).rows[0]
    assert row.status==expected and row.before and row.after and not row.verified_owner


def test_bad_result_or_changed_plan_never_reads_post(case,monkeypatch):
    c=case;pending=c.before()
    def forbidden(*args): raise AssertionError("must not reopen target")
    monkeypatch.setattr(scope,"_known_context",forbidden)
    wrong=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",str(c.local/"other.aex")),))
    assert c.finish(pending,result=wrong).reason=="invalid_result"


def test_no_misleading_evidence_after_source_substitution(case):
    c=case; pending=c.before();target=c.local/c.file.name
    other=c.src/"new.aex";other.write_bytes(c.file.read_bytes())
    os.replace(other,c.file);shutil.copy2(c.file,target)
    row=c.finish(pending).rows[0]
    assert row.status=="unknown" and row.reason=="source_changed" and not row.verified_owner


def test_shared_and_noncopy_never_confer_ownership(case):
    c=case;c.act.dest=core.Dest("abs",str(c.common));p=c.before()
    target=c.common/c.file.name;shutil.copy2(c.file,target)
    row=c.finish(p,target).rows[0]
    assert row.area=="mediacore" and row.status=="shared" and not row.verified_owner
    for kind in ("run","reg","zxp"):
        c.act.kind=kind
        assert c.before().reason=="no_direct_aex"


def test_invalid_scope_before_native_io(case,monkeypatch):
    c=case
    def forbidden(*a): raise AssertionError("unexpected discovery")
    monkeypatch.setattr(scope,"_known_context",forbidden)
    assert h.capture_before(c.plan,(c.host,),"fixture",request_id=c.rid,extracted_root=c.src).reason=="sandbox"
    assert h.capture_before(c.plan,(c.host,),None,request_id=c.rid,extracted_root=None).reason=="no_parent_extraction"
    assert h.capture_before(c.plan,(c.host,),None,request_id=c.rid,extracted_root=c.src.parent).reason=="no_parent_extraction"


def test_no_hit_is_unknown_not_missing_and_no_plan_swap(case):
    c=case;target=c.local/c.file.name
    first=c.before()
    assert c.finish(first).rows[0].reason=="target_not_observed"
    second=c.before();c.plan.warnings.append("different plan")
    assert c.finish(second).reason=="submission_changed"
    c.plan.warnings.clear();third=c.before();target.write_bytes(b"something else")
    assert c.finish(third).rows[0].reason=="target_bytes_differ"


def test_ambiguous_leaf_hardlink_and_missing_parent_are_not_absence(case):
    c=case; target=c.local/c.file.name
    alias=c.local/"another.aex";alias.write_bytes(b"shared");os.link(alias,target)
    pending=c.before()
    assert c.finish(pending).rows[0].reason=="before_not_proven"
    target.unlink();alias.unlink()
    c.act.dest.path=str(Path("Support Files")/"Plug-ins"/"newfolder")
    pending=c.before();dst=c.local/"newfolder"/c.file.name;dst.parent.mkdir();shutil.copy2(c.file,dst)
    assert c.finish(pending,dst).rows[0].reason=="before_not_proven"


def test_parent_and_registration_drift_refused(case,monkeypatch):
    c=case;p=c.before();old=c.local.with_name("old plugins")
    c.local.rename(old);c.local.mkdir();shutil.copy2(c.file,c.local/c.file.name)
    assert c.finish(p).rows[0].reason=="namespace_changed"
    p=c.before()
    monkeypatch.setattr(scope,"_machine_records",lambda:())
    assert c.finish(p).reason=="unregistered_scope"


def test_cannot_join_other_request_or_write_authority(case):
    c=case;p=c.before()
    result=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",str(c.local/c.file.name)),))
    assert h.compare_after(p,c.plan,result,(c.host,),None,request_id=uuid.uuid4()).reason=="submission_changed"



def test_for_h5_report_only_exact_submission_and_no_paths_or_authority(case):
    import json
    c=case;old=c.before();target=c.local/c.file.name
    target.write_bytes(c.file.read_bytes())
    result=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",str(target)),))
    comparison=c.finish(old,result=result)
    digest=hashlib.sha256(json.dumps([c.plan.to_dict(),[str(c.host)],result.to_dict()],
                                     sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")).hexdigest()
    data=comparison.for_report(request_id=c.rid,submission_digest=digest)
    assert data["rows"][0]["before_diagnostic"]=="observed" and data["rows"][0]["before_state"]=="absent"
    assert not data["verified_owner"] and not data["can_remove"] and str(c.tmp_path) not in str(data)
    assert comparison.for_report(request_id=uuid.uuid4(),submission_digest=digest) is None
    assert comparison.for_report(request_id=c.rid,submission_digest="0"*64) is None


def test_repeated_target_and_skipped_or_external_paths(case,monkeypatch):
    c=case;c.plan.steps[0].actions.append(c.act)
    pending=c.before()
    target=c.local/c.file.name
    result=core.RunResult(tuple(core.StepResult(0,j,"copy",core.Outcome.APPLIED,"copied",str(target))
                                for j in (0,1)))
    rows=c.finish(pending,result=result).rows
    assert len(rows)==2 and all(r.before_diagnostic=="overlapping_direct_actions" and r.before_state=="unknown" for r in rows)
    c.plan.steps[0].actions.pop()
    c.act.dest=core.Dest("abs",str(c.tmp_path/"outside"))
    pending=c.before()
    row=c.finish(pending,c.tmp_path/"outside"/c.file.name).rows[0]
    assert row.before_diagnostic=="target_outside_registered_root" and row.before_state=="unknown"
    c.act.dest=core.Dest("abs",str(c.local))
    pending=c.before(); c.file.rename(c.file.with_suffix(".gone"))
    failed=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.FAILED,"destination_error",str(target)),))
    row=c.finish(pending,result=failed).rows[0]
    assert row.reason=="copy_not_reported" and row.after_diagnostic=="not_sampled"
