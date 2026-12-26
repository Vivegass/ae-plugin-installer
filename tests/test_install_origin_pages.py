"""H7b: explicit, resumable, bounded verification; only synthetic SQLite/NTFS."""
from contextlib import closing
from dataclasses import replace
from uuid import UUID, uuid4
import json
import sqlite3
import pytest

from ae_plugin_installer import core, install_origin as O, native_ae_scope as N
from ae_plugin_installer import user_history_store as H
from test_install_origin import job, case, roots, Ctl


def leaves(j, count):
    for i in range(count):
        j.rid=uuid4()
        j.file=j.src/("Leaf-"+str(i)+".aex")
        j.file.write_bytes(b"synthetic leaf")
        j.act.item=j.file;j.target=j.local/j.file.name
        j.outcome=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",str(j.target)),))
        assert j.save(j.install()).status=="recorded"


def history_tail(j,n,conflict=False):
    """Populate only the approved synthetic schema; no live profile or old logs."""
    p=j.home/H.APP_DIR/H.NAMES["receipts"]
    with closing(sqlite3.connect(p)) as c:
        c.execute("PRAGMA journal_mode=TRUNCATE")
        report,run,raw=c.execute("SELECT id,run_id,payload FROM reports ORDER BY id LIMIT 1").fetchone()
        sid=c.execute("SELECT actor_sid FROM runs LIMIT 1").fetchone()[0]
        for i in range(n):
            suffix=UUID(int=(1<<128)-1-i).hex  # sorts late; last report may conflict
            inst="h5-instance-"+suffix;r="h5-run-"+suffix;name="h5-report-"+suffix
            doc=json.loads(raw);audit=doc["install_audit"]
            if conflict and i==0:audit["copy_observation"]["request_id"]=suffix
            else:audit.pop("copy_observation",None)
            c.execute("INSERT INTO instances VALUES(?,?)",(inst,"Fixture"))
            c.execute("INSERT INTO runs VALUES(?,?,?,?,?)",(r,inst,"install",sid,"needs_review"))
            c.execute("INSERT INTO reports VALUES(?,?,0,0,?)",(name,r,json.dumps(doc)))
            c.execute("INSERT INTO report_steps SELECT ?,ordinal,step,action,kind,status,reason,code FROM report_steps WHERE report_id=?",(name,report))
        c.commit()


def start(j):
    sn=j.scan();hid=N.registered_host_id(j.host);return sn,hid,O.begin_projection(sn,hid)


def test_large_sqlite_and_ntfs_projection_with_progress(job,monkeypatch):
    j=job;leaves(j,21);history_tail(j,260)
    for i in range(113):(j.local/("Unrecorded-"+str(i)+".aex")).write_bytes(b"not in history")
    sn,hid,cursor=start(j)
    # Exercise multiple byte budgets without writing dozens of MiB to Windows.
    monkeypatch.setattr(O,"_MAX_TOTAL",4*len(b"synthetic leaf"))
    visits=[];before=O._Windows.file_state
    def counted(w,handle):
        visits.append(O.read._ids(w,handle)[0].key)
        return before(w,handle)
    monkeypatch.setattr(O._Windows,"file_state",counted)
    states=[]
    for _ in range(128):
        p=O.advance_projection(cursor,sn,hid,Ctl());states.append(p)
        assert p.checked+p.unprocessed==p.total==134
        assert p.unknown+len(p.matches)==p.checked
        if p.complete:break
        assert p.reason=="partial"
    assert p.complete and p.checked==134 and p.unknown==113 and p.reports_checked==281
    assert len(p.matches)==21 and not any(m.can_remove or m.verified_owner for m in p.matches)
    assert any(0<p.checked<p.total for p in states)
    history=[p for p in states if p.phase=="history"]
    assert len(history)>=2 and all(not p.matches for p in history)
    assert len(visits)==len(set(visits))==21


def test_late_conflict_does_not_flash_match_or_hash_twice(job):
    j=job;leaves(j,2);history_tail(j,275,conflict=True)
    sn,hid,cursor=start(j)
    for _ in range(128):
        p=O.advance_projection(cursor,sn,hid,Ctl())
        assert len(p.matches)<=1
        if p.complete:break
    assert p.complete and p.checked==2 and len(p.matches)==1 and p.unknown==1


def test_budget_pause_preserves_only_checked_and_resume_same_snapshot(job):
    j=job;leaves(j,9);sn,hid,cursor=start(j)
    for _ in range(30):
        p=O.advance_projection(cursor,sn,hid,Ctl())
        if p.matches and p.unprocessed:break
    assert p.matches and p.unprocessed>0
    class Elapsed(Ctl):
        def remaining(self):return 0.
    paused=O.advance_projection(cursor,sn,hid,Elapsed())
    assert paused.reason=="budget" and not paused.complete and not paused.matches and paused.checked==p.checked and paused.withheld==len(p.matches)
    for _ in range(30):
        done=O.advance_projection(cursor,sn,hid,Ctl())
        if done.complete:break
    assert done.complete and len(done.matches)==9
    # Finished cursors have released their change fence. No stale ID can
    # be promoted by spending a budget and subsequently replaying them.
    O.advance_projection(cursor,sn,hid,Elapsed())
    replay=O.advance_projection(cursor,sn,hid,Ctl())
    assert replay.reason=="finished" and replay.progress_only and not replay.matches


def test_invalidate_on_selection_snapshot_sandbox_or_explicit_stop(job):
    j=job;leaves(j,7);sn,hid,_=start(j)
    for cause in ("stop","revision","host","sandbox"):
        cursor=O.begin_projection(sn,hid)
        for _ in range(30):
            p=O.advance_projection(cursor,sn,hid,Ctl())
            if p.matches:break
        assert p.matches
        ctl=Ctl();ctl.cancelled=(cause=="stop")
        out=O.advance_projection(cursor,replace(sn,revision="new") if cause=="revision" else sn,
             "other" if cause=="host" else hid,ctl,sandbox=(j.tmp_path if cause=="sandbox" else None))
        assert not out.matches and not out.complete and out.reason in ("stale","cancelled","sandbox")
        assert not O.advance_projection(cursor,sn,hid,Ctl()).matches


def test_receipt_store_changed_between_pages_discards_matches(job):
    j=job;leaves(j,9);sn,hid,cursor=start(j)
    for _ in range(30):
        p=O.advance_projection(cursor,sn,hid,Ctl())
        if p.matches:break
    assert p.matches and not p.complete
    j.rid=uuid4();assert j.save(None).status=="recorded"
    out=O.advance_projection(cursor,sn,hid,Ctl())
    assert out.reason=="stale" and not out.matches and not out.complete

def test_prior_match_edited_between_batches_is_invalidated(job):
    j=job;leaves(j,8);sn,hid,cursor=start(j)
    for _ in range(20):
        p=O.advance_projection(cursor,sn,hid,Ctl())
        if p.matches:break
    assert not p.complete and p.matches
    chosen=next(e for e in sn.entries if O.subject_id(e)==p.matches[0].subject)
    chosen.location.write_bytes(b"edited since the last page")
    out=O.advance_projection(cursor,sn,hid,Ctl())
    assert out.reason=="stale" and not out.matches and not out.complete
    assert cursor.watch is None


def test_abandon_release_and_sandbox_never_opens_store(job,monkeypatch):
    j=job;leaves(j,7);sn,hid,cursor=start(j)
    for _ in range(20):
        p=O.advance_projection(cursor,sn,hid,Ctl())
        if p.matches:break
    assert cursor.watch is not None
    O.close_projection(cursor)
    assert cursor.watch is None and not O.advance_projection(cursor,sn,hid,Ctl()).matches
    monkeypatch.setattr(O.native_user_history,"current_user_history",lambda:pytest.fail("sandbox store opened"))
    cs=O.begin_projection(sn,hid,sandbox=j.tmp_path)
    assert O.advance_projection(cs,sn,hid,Ctl()).reason=="sandbox"


def test_expired_page_does_not_show_stale_partial_after_edit(job):
    j=job;leaves(j,8);sn,hid,cursor=start(j)
    for _ in range(20):
        p=O.advance_projection(cursor,sn,hid,Ctl())
        if p.matches:break
    chosen=next(e for e in sn.entries if O.subject_id(e)==p.matches[0].subject)
    chosen.location.write_bytes(b"edited")
    class Spent(Ctl):
        def remaining(self):return 0.
    out=O.advance_projection(cursor,sn,hid,Spent())
    assert out.reason=="stale" and not out.matches


@pytest.mark.parametrize("changed",["receipts","registration"])
def test_budget_must_replace_unconfirmed_matches(job,monkeypatch,changed):
    j=job;leaves(j,8);sn,hid,cursor=start(j)
    try:
        for _ in range(10):
            previous=O.advance_projection(cursor,sn,hid,Ctl())
            if previous.matches:break
        assert len(previous.matches)==4 and previous.unprocessed==4
        class Spent(Ctl):
            spent=False
            def remaining(self):return 0. if self.spent else 3.
        ctl=Spent()
        if changed=="receipts":
            history_tail(j,1,conflict=True)
            ctl.spent=True  # early no-budget branch, before the next page opens
            paused=O.advance_projection(cursor,sn,hid,ctl)
        else:
            monkeypatch.setattr(N,"_machine_records",lambda:())
            # Expire during page admission, before it could validate the registry.
            # Exercise the exception-budget branch without real clocks or sleeps.
            with monkeypatch.context() as m:
                def expired(*_):
                    ctl.spent=True
                    raise H.Unavailable("cancelled")
                m.setattr(O,"_batch",expired)
                paused=O.advance_projection(cursor,sn,hid,ctl)
        assert not paused.matches
        assert paused.progress_only and not paused.complete and paused.reason=="budget"
        assert paused.checked==previous.checked and paused.total==previous.total
        assert (paused.unprocessed,paused.unknown,paused.withheld)==(4,0,4)
        after=O.advance_projection(cursor,sn,hid,Ctl())
        assert not after.matches and after.reason==("stale" if changed=="receipts" else "unavailable")
    finally:O.close_projection(cursor)
