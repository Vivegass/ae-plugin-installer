from contextlib import closing
from dataclasses import replace
from pathlib import Path
from uuid import uuid4
import json
import shutil
import sqlite3

import pytest
from ae_plugin_installer import core, install_audit as A, install_origin as O, inventory as I
from ae_plugin_installer import native_ae_scope as N, user_history_store as H
from test_install_file_observation import case
from test_native_user_import import Ctl,roots
from test_install_audit import inspect_db
from ae_plugin_installer.ui_preview import subject_id


@pytest.fixture
def job(case,roots,monkeypatch):
    c=case
    monkeypatch.setattr(core,"is_admin",lambda:False)
    c.home=roots[1]
    c.target=c.local/c.file.name
    c.outcome=core.RunResult((core.StepResult(0,0,"copy",core.Outcome.APPLIED,"copied",str(c.target)),))
    c.before=lambda:O.before_copy(c.plan,(c.host,),None,request_id=c.rid,extracted_root=c.src)
    c.after=lambda p:O.after_copy(p,c.plan,c.outcome,(c.host,),None,request_id=c.rid)
    def install():
        p=c.before();shutil.copy2(c.file,c.target)
        return c.after(p)
    c.install=install
    def save(observation):
        return A.record_completed(c.plan,c.outcome,(c.host,),None,request_id=c.rid,copy_observation=observation)
    c.save=save
    def scan():
        return replace(I.scan([I.ScanRoot("ae_plugins",c.local,c.host)]),ae_hosts=(c.host,))
    c.scan=scan
    c.show=lambda snapshot:O.project_current(snapshot,N.registered_host_id(c.host),Ctl())
    return c


def test_atomic_report_reopen_match_and_never_grant_owner(job):
    c=job;obs=c.install()
    assert c.save(obs).status=="recorded" and c.save(obs).status=="duplicate"
    with inspect_db(c.home) as conn:
        audit=json.loads(conn.execute("SELECT payload FROM reports").fetchone()[0])["install_audit"]
        assert audit["copy_observation"]["rows"][0]["status"]=="appeared_matching_payload"
        assert not audit["copy_observation"]["verified_owner"]
        assert not conn.execute("SELECT COUNT(*) FROM owners").fetchone()[0]
        assert not conn.execute("SELECT COUNT(*) FROM resources").fetchone()[0]
    snap=c.scan();p=c.show(snap)
    assert p.reason=="checked" and p.revision==snap.revision and len(p.matches)==1
    assert p.host_id==N.registered_host_id(c.host)
    row=p.matches[0];assert row.subject==subject_id(snap.entries[0])
    assert not row.verified_owner and not row.can_remove and row.request_id==c.rid
    assert row.source=="pi_report_observed" and snap.entries[0].owner is None


def test_no_automatic_or_name_only_match(job,monkeypatch):
    c=job;obs=c.install();assert c.save(obs).status=="recorded"
    # Same path and bytes but a separately created physical object.
    a=c.local/"another.aex";shutil.copy2(c.file,a);a.replace(c.target)
    assert c.show(c.scan()).matches==()
    other=c.target.with_name("another-name.aex");c.target.rename(other)
    monkeypatch.setattr(O,"_checked_files",lambda *_:pytest.fail("must not open file by old database path"))
    assert c.show(c.scan()).matches==()


def test_stale_bytes_inventory_identity_and_alias_are_unknown(job):
    c=job;obs=c.install();c.save(obs);snap=c.scan();ent=snap.entries[0]
    c.target.write_bytes(b"other");assert not c.show(snap).matches
    shutil.copy2(c.file,c.target)
    assert len(c.show(snap).matches)==1
    alias=replace(snap.resources[0],locations=(c.target,c.local/"also.aex"))
    assert not c.show(replace(snap,resources=(alias,))).matches
    different=replace(ent,physical_id="fs:1:2")
    otherres=replace(snap.resources[0],id=different.physical_id)
    assert not c.show(replace(snap,entries=(different,),resources=(otherres,))).matches
    assert not c.show(replace(snap,cancelled=True)).matches


def test_preexisting_and_legacy_report_do_not_enable_origin(job):
    c=job;c.target.write_bytes(c.file.read_bytes());obs=c.install();assert c.save(obs).status=="recorded"
    with inspect_db(c.home) as conn:
        a=json.loads(conn.execute("SELECT payload FROM reports").fetchone()[0])["install_audit"]
        assert a["copy_observation"]["rows"][0]["status"]=="preexisting_matching"
    assert not c.show(c.scan()).matches
    c.rid=uuid4();assert c.save(None).status=="recorded"
    assert not c.show(c.scan()).matches


def test_only_genuine_exact_parent_result_stored(job):
    c=job;obs=c.install()
    for supplied in (replace(obs),{"owned":True},object()):
        c.rid=uuid4()
        assert c.save(supplied).status=="recorded"
    # An authentic result for a different operation is equally insufficient.
    c.rid=uuid4();assert c.save(obs).status=="recorded"
    with inspect_db(c.home) as conn:
        assert all("copy_observation" not in json.loads(p)["install_audit"] for p, in conn.execute("SELECT payload FROM reports"))
    assert not c.show(c.scan()).matches


def test_typed_current_operation_and_sandbox_only(job):
    c=job;before=c.before()
    assert O.after_copy(object(),c.plan,c.outcome,(c.host,),None,request_id=c.rid) is None
    assert O.after_copy(before,c.plan,c.outcome,(c.host,),c.tmp_path,request_id=c.rid) is None
    assert O.before_copy(c.plan,(c.host,),c.tmp_path,request_id=c.rid,extracted_root=c.src) is None
    assert not (c.home/H.APP_DIR).exists()


def test_changed_historical_evidence_does_not_resolve(job):
    c=job;obs=c.install();assert c.save(obs).status=="recorded"
    with closing(sqlite3.connect(c.home/H.APP_DIR/H.NAMES["receipts"])) as conn:
        conn.execute("PRAGMA journal_mode=PERSIST")
        row=conn.execute("SELECT payload FROM reports").fetchone()
        doc=json.loads(row[0]);doc["install_audit"]["copy_observation"]["rows"][0]["after"]["size"]=True
        conn.execute("UPDATE reports SET payload=?",(json.dumps(doc),));conn.commit()
    assert not c.show(c.scan()).matches


def test_conflicting_submissions_do_not_pick_arbitrary_one(job):
    c=job;obs=c.install();c.save(obs)
    # A duplicate diagnostic in the same store must not be assigned to an arbitrary package.
    with inspect_db(c.home) as conn:
        doc=json.loads(conn.execute("SELECT payload FROM reports").fetchone()[0])
    old=c.rid;c.rid=uuid4();c.save(None)
    with closing(sqlite3.connect(c.home/H.APP_DIR/H.NAMES["receipts"])) as conn:
        conn.execute("PRAGMA journal_mode=PERSIST")
        doc["install_audit"]["copy_observation"]["request_id"]=c.rid.hex
        conn.execute("UPDATE reports SET payload=? WHERE id=?",(json.dumps(doc),"h5-report-"+c.rid.hex));conn.commit()
    assert old!=c.rid and not c.show(c.scan()).matches



def test_missing_scan_coverage_and_cancelled_refresh_never_hash(job,monkeypatch):
    c=job;obs=c.install();c.save(obs);snap=c.scan()
    def no(*args):raise AssertionError("unapproved native read")
    monkeypatch.setattr(O,"_checked_files",no)
    assert not c.show(replace(snap,root_reports=())).matches
    assert not c.show(replace(snap,root_reports=(replace(snap.root_reports[0],status="not_scanned"),))).matches
    assert not O.project_current(snap,"not-the-selected-host",Ctl()).matches
    ctl=Ctl();ctl.cancelled=True
    assert not O.project_current(snap,N.registered_host_id(c.host),ctl).matches


def test_manually_reconstructed_dataclass_rejected_even_for_same_request(job):
    c=job;obs=c.install()
    assert c.save(replace(obs)).status=="recorded"
    assert c.save(obs).status=="not_recorded"  # already committed without an observation; no in-place backfill
    with inspect_db(c.home) as conn:
        assert "copy_observation" not in json.loads(conn.execute("SELECT payload FROM reports").fetchone()[0])["install_audit"]
    assert not c.show(c.scan()).matches
