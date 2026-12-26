"""CLI provenance: disposable text files and private NTFS/SQLite, no real admin or Adobe."""
from argparse import Namespace
import json
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ae_plugin_installer import cli, core, install_audit as audit, install_origin as origin
from test_install_origin import job, case, roots
from test_install_audit import inspect_db


@pytest.fixture
def invocation(job, monkeypatch):
    c = job
    archives = [c.plan.archive]
    temp_roots = []
    calls = []
    ordinary = core.execute_result
    def execute(plan, ui, hosts, sandbox):
        assert len(plan.actions) == 1 and plan.actions[0].kind == "copy"
        assert list(hosts) == [c.host] and sandbox is None
        assert plan.root == temp_roots[-1] and plan.root.parent == c.src.parent
        calls.append(plan.archive)
        return ordinary(plan, ui, hosts, sandbox)

    def extract(archive, root, _):
        assert root.parent == c.src.parent and archive in archives
        temp_roots.append(root)
        (root / c.file.name).write_bytes(c.file.read_bytes())

    def analyze(archive, root):
        act = core.Action("copy", root / c.file.name, core.Dest("ae", r"Support Files\Plug-ins"))
        return core.Plan(archive, root, None, [core.Step(1, "", [act])])
    monkeypatch.setattr(cli, "tempfile", SimpleNamespace(TemporaryDirectory=lambda **kw:TemporaryDirectory(dir=c.src.parent, **kw)))
    for module, name, fun in (
        (cli, "collect_archives", lambda _:archives), (cli, "choose_ae", lambda _:[c.host]),
        (cli, "relaunch_as_admin", lambda _:False), (cli, "print_plan", lambda *_:None),
        (core, "ae_running", lambda:False), (core, "extractor_summary", lambda:"fixture"),
        (core, "extract", extract), (core, "extract_nested", lambda *_:None),
        (core, "analyze", analyze), (core, "execute_result", execute),
    ):
        monkeypatch.setattr(module, name, fun)
    args = Namespace(sandbox=None, paths=list(archives), ae=None, yes=True, dry_run=False,
                     ofx=False, password=None, pause=False)
    logfile = c.tmp_path / "install_log.txt"
    monkeypatch.setattr(core, "LOG_FILE", logfile)
    def reports():
        with inspect_db(c.home) as conn:
            assert conn.execute("select count(*) from owners").fetchone()[0] == 0
            assert conn.execute("select count(*) from resources").fetchone()[0] == 0
            rows = conn.execute("select r.final_status,p.payload from runs r join reports p on p.run_id=r.id").fetchall()
            return [(s,json.loads(p)["install_audit"]) for s,p in rows]
    return SimpleNamespace(**locals())


@pytest.mark.parametrize("old,status", [(None,"appeared_matching_payload"), (b"different","preexisting_changed")])
def test_cli_copy_brackets_actual_file_and_single_receipt(invocation, monkeypatch, old, status):
    v=invocation;c=v.c; sequence=[]
    if old is not None:c.target.write_bytes(old)
    before, after = origin.before_copy, origin.after_copy
    def watch_before(p, r, s, **kw):
        assert kw["extracted_root"] == v.temp_roots[-1] == p.root and p.actions[0].item.is_file()
        assert (c.target.read_bytes() if c.target.exists() else None) == old and not v.calls
        sequence.append(("before",kw["request_id"]))
        return before(p, r, s, **kw)
    def watch_after(t,p,result,r,s,**kw):
        assert c.target.read_bytes()==c.file.read_bytes() and p.root.exists() and v.calls==v.archives
        sequence.append(("after",kw["request_id"]))
        return after(t,p,result,r,s,**kw)
    monkeypatch.setattr(origin,"before_copy",watch_before);monkeypatch.setattr(origin,"after_copy",watch_after)
    assert cli.run(v.args)==0 and v.calls==v.archives
    (state,report),=v.reports()
    assert [s for s,_ in sequence]==["before","after"]
    assert sequence[0][1]==sequence[1][1]
    obs=report["copy_observation"]
    assert obs["request_id"]==sequence[0][1].hex and obs["submission_digest"]==report["submission_digest"]
    assert state=="needs_review" and obs["rows"][0]["status"]==status
    assert obs["verified_owner"] is obs["can_remove"] is False
    assert len(c.show(c.scan()).matches)==int(old is None)
    assert v.logfile.read_text(encoding="utf-8").count(c.plan.archive.name)==1
    assert not v.temp_roots[0].exists()


@pytest.mark.parametrize("phase", ["before","after"])
def test_failed_optional_observation_preserves_typed_history_and_one_copy(invocation,monkeypatch,phase):
    v=invocation;hook=Mock(side_effect=RuntimeError("private diagnostic detail"))
    monkeypatch.setattr(origin,phase+"_copy",hook)
    assert cli.run(v.args)==0 and v.calls==v.archives and hook.call_count==1
    (state,report),=v.reports()
    assert state=="needs_review" and report["steps"][0]["reported_status"]=="applied"
    assert "copy_observation" not in report and not v.c.show(v.c.scan()).matches


def test_two_archives_have_distinct_reports_and_no_origin_claim(invocation,monkeypatch):
    v=invocation;v.archives.append(v.c.tmp_path/"Other.zip")
    before=Mock(side_effect=AssertionError("batch must not check"))
    monkeypatch.setattr(origin,"before_copy",before)
    assert cli.run(v.args)==0 and v.calls==v.archives and not before.called
    reports=v.reports()
    assert sorted(r["package"] for _,r in reports)==sorted(a.name for a in v.archives)
    assert all("copy_observation" not in r and s=="needs_review" for s,r in reports)
    assert not v.c.show(v.c.scan()).matches


def test_failed_copy_records_failed_without_claim(invocation,monkeypatch):
    v=invocation
    def failure(p,ui,r,s):
        v.calls.append(p.archive)
        return core.RunResult((core.StepResult(0,0,"copy",core.Outcome.FAILED,"destination_error",str(v.c.target)),),True)
    monkeypatch.setattr(core,"execute_result",failure)
    assert cli.run(v.args)==1 and v.calls==v.archives
    (state,report),=v.reports()
    assert state=="failed" and report["steps"][0]["reported_status"]=="failed"
    assert "copy_observation" not in report and not v.c.target.exists()


def test_uac_transfer_never_reports_execution_or_writes_db(invocation,monkeypatch,capsys):
    v=invocation;launch=Mock(return_value=True)
    monkeypatch.setattr(cli,"relaunch_as_admin",launch)
    assert cli.run(v.args)==2 and not v.calls and launch.call_count==1
    assert "SQLite" in capsys.readouterr().out
    assert not list(v.c.home.iterdir()) and not v.c.target.exists()


def test_elevated_child_never_reads_or_writes_profile(invocation,monkeypatch,capsys):
    v=invocation;before=Mock(side_effect=RuntimeError("native read"));write=Mock(side_effect=RuntimeError("DB"))
    monkeypatch.setattr(core,"is_admin",lambda:True)
    monkeypatch.setattr(origin,"before_copy",before);monkeypatch.setattr(audit,"record_completed",write)
    assert cli.run(v.args)==0 and v.calls==v.archives
    assert not before.called and not write.called and not list(v.c.home.iterdir())
    assert "SQLite" in capsys.readouterr().out


def test_drifted_plan_not_audited_as_the_selected_original(invocation,monkeypatch,capsys):
    v=invocation
    def mutate(plan,ui,roots,sandbox):
        outcome=v.execute(plan,ui,roots,sandbox)
        plan.warnings.append("different approved plan")
        return outcome
    monkeypatch.setattr(core,"execute_result",mutate)
    assert cli.run(v.args)==0 and v.calls==v.archives
    assert not list(v.c.home.iterdir()) and not v.c.show(v.c.scan()).matches
    assert "SQLite" in capsys.readouterr().out



@pytest.mark.parametrize("reason", ["dry_run", "declined"])
def test_unexecuted_archive_never_reads_or_reports(invocation,monkeypatch,reason):
    v=invocation
    if reason=="dry_run":v.args.dry_run=True
    else:monkeypatch.setattr(cli.ConsoleUI,"ask",lambda *_:False)
    before=Mock(side_effect=RuntimeError("not a submitted installation"))
    monkeypatch.setattr(origin,"before_copy",before)
    assert cli.run(v.args)==(0 if reason=="dry_run" else 1)
    assert not v.calls and not before.called and not v.c.target.exists()
    assert not list(v.c.home.iterdir())
