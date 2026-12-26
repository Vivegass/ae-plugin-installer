import importlib
import sqlite3

import pytest


SID = "S-1-5-21-1"
OTHER_SID = "S-1-5-21-2"


@pytest.fixture
def r():
    try:
        return importlib.import_module("ae_plugin_installer.receipts")
    except ModuleNotFoundError as exc:
        pytest.fail(f"PI-02 store is required: {exc}")


@pytest.fixture
def db(r, tmp_path):
    with r.ReceiptStore.open_fixture(tmp_path / "receipts.sqlite3", r.Scope("user", SID)) as store:
        yield store


def target(r):
    return r.FileTarget("ae-local", "Vendor/Sample.aex")


def proof(r, char="a", identity="volume:1"):
    return r.FileProof(char * 64, 42, identity)


def begin(db, rid="install", instance="plugin", intent="install"):
    db.begin_run(rid, instance, instance, intent, SID)


def backup(db, r, name, state, verified=True, *, run_id=None, step_id=None, operation=None, file_target=None):
    binding = None if run_id is None else r.BackupBinding(
        run_id, step_id, file_target or target(r), operation, state)
    db.register_backup(r.BackupRef(name, state.sha256, state.size, verified), binding=binding)


def create(db, r, rid="install", instance="plugin"):
    begin(db, rid, instance)
    after = proof(r)
    db.prepare_step(rid, rid + "-step", target(r), "create", None, proof(r, identity=None),
                    ownership="claim")
    db.finalize_step(rid + "-step", "apply", "applied", after, expected_revision=0)
    assert db.finish_run(rid) == "applied"
    return after


def test_scope_isolation_and_separate_files(r, tmp_path):
    user_file, machine_file = tmp_path / "user.sqlite3", tmp_path / "machine.sqlite3"
    with r.ReceiptStore.open_fixture(user_file, r.Scope("user", SID)) as user:
        begin(user)
        with pytest.raises(r.Conflict):
            user.begin_run("foreign-actor", "x", "x", "install", OTHER_SID)
    with pytest.raises(r.ForeignStore):
        r.ReceiptStore.open_fixture(user_file, r.Scope("user", OTHER_SID))
    with pytest.raises(r.ForeignStore):
        r.ReceiptStore.open_fixture(user_file, r.Scope("machine"))
    with r.ReceiptStore.open_fixture(machine_file, r.Scope("machine")) as machine:
        assert not machine.history()
        begin(machine)


def test_unknown_sqlite_schema_is_not_adopted(r, tmp_path):
    path = tmp_path / "foreign.sqlite3"
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE foreign_data(secret text)")
        c.execute("INSERT INTO foreign_data VALUES ('fixture')")
    before = path.read_bytes()
    with pytest.raises(r.ForeignStore):
        r.ReceiptStore.open_fixture(path, r.Scope("user", SID))
    assert path.read_bytes() == before


def test_supported_migration_is_atomic_and_preserves_rows(r, tmp_path, monkeypatch):
    path = tmp_path / "v1.sqlite3"
    migration = r._MIGRATIONS[2]
    monkeypatch.setitem(r._MIGRATIONS, 2, migration + ("BROKEN MIGRATION",))
    with sqlite3.connect(path) as c:
        for stmt in r._MIGRATIONS[1]:
            c.execute(stmt)
        c.execute(f"PRAGMA application_id={r._APPLICATION_ID}")
        c.execute("PRAGMA user_version=1")
        c.execute("INSERT INTO store_meta VALUES (1, 'user', ?)", (SID,))
        c.execute("INSERT INTO instances VALUES ('existing', 'Example')")
    with pytest.raises(r.ForeignStore):
        r.ReceiptStore.open_fixture(path, r.Scope("user", OTHER_SID))
    with pytest.raises(sqlite3.OperationalError):
        r.ReceiptStore.open_fixture(path, r.Scope("user", SID))
    with sqlite3.connect(path) as c:
        assert c.execute("PRAGMA user_version").fetchone() == (1,)
        assert c.execute("SELECT label FROM instances").fetchone() == ("Example",)
        assert not c.execute("SELECT 1 FROM sqlite_master WHERE name='reports'").fetchall()
    monkeypatch.setitem(r._MIGRATIONS, 2, migration)
    with r.ReceiptStore.open_fixture(path, r.Scope("user", SID)) as store:
        store.begin_run("r", "existing", "Example", "install", SID)
    with sqlite3.connect(path) as c:
        assert c.execute("PRAGMA user_version").fetchone() == (3,)
        assert c.execute("SELECT label FROM instances").fetchone() == ("Example",)
        c.execute("PRAGMA user_version=999")
    with pytest.raises(r.UnsupportedSchema):
        r.ReceiptStore.open_fixture(path, r.Scope("user", SID))


def test_process_slot_and_crash_reconciliation(r, tmp_path):
    path = tmp_path / "crash.sqlite3"
    scope = r.Scope("user", SID)
    with r.ReceiptStore.open_fixture(path, scope) as first:
        begin(first)
        first.prepare_step("install", "s", target(r), "create", None, proof(r, identity=None),
                           ownership="claim")
        # Represents process loss after durable prepare and before finalize.
    with r.ReceiptStore.open_fixture(path, scope) as recovery:
        assert [(s["id"], s["status"]) for s in recovery.pending()] == [("s", "prepared")]
        with r.ReceiptStore.open_fixture(path, scope) as competitor:
            with pytest.raises(r.Busy):
                begin(competitor, "another")
        assert recovery.resource(target(r)) is None
        with pytest.raises(r.Conflict):
            recovery.finish_run("install")
        recovery.finalize_step("s", "check", "needs_review", expected_revision=0)
        assert recovery.pending()[0]["status"] == "needs_review"
        assert recovery.resource(target(r)) is None
        recovery.finalize_step("s", "readback", "applied", proof(r), expected_revision=1)
        assert recovery.finish_run("install") == "applied"
        assert not recovery.pending()


def test_sqlite_writer_lock_has_bounded_busy_result(r, tmp_path):
    path = tmp_path / "busy.sqlite3"
    with r.ReceiptStore.open_fixture(path, r.Scope("user", SID), timeout=0.02) as store:
        with sqlite3.connect(path, isolation_level=None) as lock:
            lock.execute("BEGIN IMMEDIATE")
            try:
                with pytest.raises(r.Busy):
                    begin(store)
            finally:
                lock.execute("ROLLBACK")
        begin(store)
        assert store.finish_run("install") == "no_change"


def test_missing_unverified_wrong_and_orphan_backup(db, r):
    begin(db)
    before = proof(r)
    for name in ("missing", "unverified", "wrong"):
        if name == "unverified":
            backup(db, r, name, before, False, run_id="install", step_id="s", operation="replace")
        if name == "wrong":
            backup(db, r, name, proof(r, "c"), run_id="install", step_id="s", operation="replace")
        with pytest.raises(r.Conflict):
            db.prepare_step("install", "s", target(r), "replace", before, proof(r, "b", None),
                            backup_id=name, ownership="claim")
    assert not db.pending()
    backup(db, r, "good", before, run_id="install", step_id="s", operation="replace")
    assert set(db.orphan_backups()) == {"good", "unverified", "wrong"}
    db.prepare_step("install", "s", target(r), "replace", before, proof(r, "b", None),
                    backup_id="good", ownership="claim")
    assert set(db.orphan_backups()) == {"unverified", "wrong"}


def test_owner_and_event_rollback_together(db, r, tmp_path):
    begin(db)
    file = tmp_path / "receipts.sqlite3"
    db.prepare_step("install", "s", target(r), "create", None, proof(r, identity=None),
                    ownership="claim")
    with sqlite3.connect(file) as c:
        c.execute("""CREATE TRIGGER test_fail_event BEFORE INSERT ON events
                     WHEN NEW.event_type='finalize'
                     BEGIN SELECT RAISE(ABORT, 'fixture full disk'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        db.finalize_step("s", "try", "applied", proof(r), expected_revision=0)
    assert db.resource(target(r)) is None
    assert db.pending()[0]["status"] == "prepared"
    with sqlite3.connect(file) as c:
        c.execute("DROP TRIGGER test_fail_event")
    db.finalize_step("s", "try", "applied", proof(r), expected_revision=0)
    assert db.resource(target(r))["owners"] == ("plugin",)


def test_idempotent_replay_and_immutable_event_log(db, r, tmp_path):
    create(db, r)
    old = db.history()
    db.finalize_step("install-step", "apply", "applied", proof(r), expected_revision=0)
    assert db.finish_run("install") == "applied"
    assert db.history() == old
    with pytest.raises(r.Conflict):
        db.finalize_step("install-step", "apply", "applied", proof(r, identity="volume:2"), expected_revision=0)
    with sqlite3.connect(tmp_path / "receipts.sqlite3") as c:
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("UPDATE events SET event_type='tampered'")
        with pytest.raises(sqlite3.IntegrityError):
            c.execute("DELETE FROM events")


def test_opaque_run_result_and_no_change_never_claim(db, r):
    begin(db)
    report = {"sandbox": True, "stopped": False, "steps": [
        {"step": 0, "action": 0, "kind": "run", "status": "applied", "reason": "process_done",
         "target": r"C:\Untrusted\installer.exe", "code": 0},
        {"step": 0, "action": 0, "kind": "copy", "status": "applied", "reason": "copied",
         "target": r"C:\Untrusted\other.aex", "code": None},
    ]}
    db.record_report("install", "r0", report)
    db.record_report("install", "r0", report)
    rows = db.report_steps("r0")
    assert [x["ordinal"] for x in rows] == [0, 1]
    assert all("target" not in x for x in rows)
    assert db.resource(target(r)) is None
    before = proof(r)
    db.prepare_step("install", "observe", target(r), "observe", before, before)
    db.finalize_step("observe", "same", "no_change", before, expected_revision=0)
    assert db.resource(target(r)) is None


def test_update_retains_original_and_rollback_copies(db, r):
    baseline = proof(r, "a", "id-a")
    v1, v2 = proof(r, "b", "id-b"), proof(r, "c", "id-c")
    for run_id, before, after, copy_id in (("v1", baseline, v1, "original"),
                                          ("v2", v1, v2, "previous")):
        begin(db, run_id)
        backup(db, r, copy_id, before, run_id=run_id, step_id=run_id, operation="replace")
        db.prepare_step(run_id, run_id, target(r), "replace", before, after,
                        backup_id=copy_id, ownership="claim")
        db.finalize_step(run_id, "apply", "applied", after, expected_revision=0)
        db.finish_run(run_id)
    resource = db.resource(target(r))
    assert resource["baseline"] == baseline
    assert resource["baseline_backup_id"] == "original"
    assert resource["current"] == v2
    begin(db, "remove", intent="remove")
    backup(db, r, "quarantine", v2, run_id="remove", step_id="undo", operation="restore")
    with pytest.raises(r.Conflict):
        db.prepare_step("remove", "undo", target(r), "restore", v2, v1, backup_id="quarantine",
                        restore_id="previous", ownership="release")
    new_original = proof(r, "a", "id-d")
    db.prepare_step("remove", "undo", target(r), "restore", v2, proof(r, "a", None),
                    backup_id="quarantine", restore_id="original", ownership="release")
    db.finalize_step("undo", "apply", "applied", new_original, expected_revision=0)
    assert db.resource(target(r)) is None


def test_shared_owner_releases_only_its_reference(db, r):
    state = create(db, r)
    begin(db, "second", "dependent")
    db.prepare_step("second", "link", target(r), "link", state, state, ownership="claim")
    db.finalize_step("link", "applied", "applied", state, expected_revision=0)
    db.finish_run("second")
    assert db.resource(target(r))["owners"] == ("dependent", "plugin")
    begin(db, "removal", intent="remove")
    backup(db, r, "keep", state, run_id="removal", step_id="physical", operation="remove")
    with pytest.raises(r.Conflict):
        db.prepare_step("removal", "physical", target(r), "remove", state, None,
                        backup_id="keep", ownership="release")
    db.prepare_step("removal", "unlink", target(r), "unlink", state, state, ownership="release")
    db.finalize_step("unlink", "applied", "applied", state, expected_revision=0)
    assert db.resource(target(r))["owners"] == ("dependent",)


def test_reopening_rejects_malformed_owner_projection(r, db, tmp_path):
    create(db, r)
    begin(db, "other", "other")
    db.finish_run("other")
    path = tmp_path / "receipts.sqlite3"
    with sqlite3.connect(path) as c:
        c.execute("UPDATE owners SET instance_id='other'")
    with pytest.raises(r.Conflict):
        r.ReceiptStore.open_fixture(path, r.Scope("user", SID))


def test_claim_rejects_unproven_after_state(db, r):
    begin(db)
    db.prepare_step("install", "s", target(r), "create", None, proof(r, identity=None),
                    ownership="claim")
    for wrong in (proof(r, "b"), proof(r, identity=None), None):
        with pytest.raises(r.Conflict):
            db.finalize_step("s", "same", "applied", wrong, expected_revision=0)
    assert db.resource(target(r)) is None
    assert db.pending()[0]["status"] == "prepared"


def test_foreign_instance_cannot_claim_existing_file_without_dependency(db, r):
    current = create(db, r)
    begin(db, "different", "different")
    backup(db, r, "resource-copy", current, run_id="different", step_id="replace", operation="replace")
    with pytest.raises(r.Conflict):
        db.prepare_step("different", "replace", target(r), "replace", current, proof(r, "b", None),
                        backup_id="resource-copy", ownership="claim")


@pytest.mark.parametrize("rel", ("../x", "C:/x", "/x", "vendor//x", "vendor/x:stream", "vendor/*"))
def test_file_target_stays_lexically_scope_relative(r, rel):
    with pytest.raises(ValueError):
        r.FileTarget("root", rel)



def test_terminal_remove_requires_explicit_absence(r, db):
    state = create(db, r)
    begin(db, "removal", intent="remove")
    backup(db, r, "before-delete", state, run_id="removal", step_id="remove-step", operation="remove")
    db.prepare_step("removal", "remove-step", target(r), "remove", state, None,
                    backup_id="before-delete", ownership="release")
    with pytest.raises(r.Conflict, match="explicit"):
        db.finalize_step("remove-step", "readback", "applied", expected_revision=0)
    assert db.resource(target(r))["owners"] == ("plugin",)
    db.finalize_step("remove-step", "readback", "applied", None, expected_revision=0)
    assert db.resource(target(r)) is None


def test_replay_does_not_reissue_prepare_permission(r, db, tmp_path):
    assert db.begin_run("first", "plugin", "plugin", "install", SID) is True
    args = ("first", "s", target(r), "create", None, proof(r, identity=None))
    assert db.prepare_step(*args, ownership="claim") is True
    with r.ReceiptStore.open_fixture(tmp_path / "receipts.sqlite3", r.Scope("user", SID)) as sibling:
        assert sibling.begin_run("first", "plugin", "plugin", "install", SID) is False
        assert sibling.prepare_step(*args, ownership="claim") is False
        assert sibling.pending()[0]["id"] == "s"
    assert db.resource(target(r)) is None


def test_open_detects_malformed_current_proof(r, db, tmp_path):
    create(db, r)
    path = tmp_path / "receipts.sqlite3"
    with sqlite3.connect(path) as c:
        c.execute("UPDATE resources SET current='null'")
    with pytest.raises(r.Conflict):
        r.ReceiptStore.open_fixture(path, r.Scope("user", SID))



def _failed_report():
    return {"sandbox": False, "stopped": True, "steps": [
        {"step": 1, "action": 0, "kind": "run", "status": "failed", "reason": "external_failed",
         "target": None, "code": 5},
    ]}


def test_p1_run_summary_uses_external_report_without_granting_ownership(db, r):
    begin(db)
    after = proof(r)
    db.prepare_step("install", "leaf", target(r), "create", None, proof(r, identity=None),
                    ownership="claim")
    db.finalize_step("leaf", "apply", "applied", after, expected_revision=0)
    db.record_report("install", "external", _failed_report())
    assert db.finish_run("install") == "partial"
    assert db.resource(target(r))["owners"] == ("plugin",)
    assert db.report_steps("external")[0]["status"] == "failed"


def test_p1_completed_run_only_accepts_exact_report_replay(db, r):
    begin(db)
    report = _failed_report()
    db.record_report("install", "closed-report", report)
    db.finish_run("install")
    history = db.history()
    db.record_report("install", "closed-report", report)
    assert db.history() == history
    with pytest.raises(r.Conflict):
        db.record_report("install", "late-report", report)


def test_p1_orphan_backup_is_not_undo_evidence(db, r):
    begin(db, "undo", intent="restore")
    old = proof(r)
    backup(db, r, "orphan", old)
    with pytest.raises(r.Conflict):
        db.prepare_step("undo", "restore", target(r), "restore", None, old, restore_id="orphan")


def test_p1_undo_requires_original_path_and_instance(db, r):
    before = proof(r)
    begin(db, "remove", intent="remove")
    backup(db, r, "prior", before, run_id="remove", step_id="remove-file", operation="remove")
    db.prepare_step("remove", "remove-file", target(r), "remove", before, None, backup_id="prior")
    db.finalize_step("remove-file", "apply", "applied", None, expected_revision=0)
    db.finish_run("remove")
    begin(db, "other", "other-plugin", intent="restore")
    with pytest.raises(r.Conflict):
        db.prepare_step("other", "foreign-owner", target(r), "restore", None, before, restore_id="prior")
    db.finish_run("other")
    begin(db, "undo", intent="restore")
    other = r.FileTarget("ae-local", "Vendor/Other.aex")
    with pytest.raises(r.Conflict):
        db.prepare_step("undo", "foreign-path", other, "restore", None, before, restore_id="prior")
    restored = proof(r, identity="volume:restored")
    db.prepare_step("undo", "restore-original", target(r), "restore", None, restored, restore_id="prior")
    db.finalize_step("restore-original", "apply", "applied", restored, expected_revision=0)
    assert db.finish_run("undo") == "applied"
    assert db.resource(target(r)) is None


def test_p1_unicode_casefold_does_not_merge_distinct_windows_paths(db, r):
    first_id = r.FileTarget("ae-local", "Vendor/Ma\u00dfe.aex")
    second_id = r.FileTarget("ae-local", "Vendor/Masse.aex")
    begin(db, "first", "first")
    db.prepare_step("first", "create-first", first_id, "create", None, proof(r, identity=None),
                    ownership="claim")
    db.finalize_step("create-first", "first", "applied", proof(r), expected_revision=0)
    db.finish_run("first")
    begin(db, "second", "second")
    db.prepare_step("second", "create-second", second_id, "create", None, proof(r, "b", None),
                    ownership="claim")
    db.finalize_step("create-second", "second", "applied", proof(r, "b", "volume:2"), expected_revision=0)
    db.finish_run("second")
    assert first_id.key != second_id.key
    assert db.resource(first_id)["owners"] == ("first",)
    assert db.resource(second_id)["owners"] == ("second",)


def test_p1_case_alias_requires_explicit_target_resolution(db, r):
    current = create(db, r)
    begin(db, "observe", "observer")
    alias = r.FileTarget("ae-local", "vendor/SAMPLE.aex")
    with pytest.raises(r.Conflict, match="alias"):
        db.prepare_step("observe", "alias", alias, "observe", current, current)
    other_identity = proof(r, "b", "volume:other")
    with pytest.raises(r.Conflict, match="collision"):
        db.prepare_step("observe", "distinct", alias, "observe", other_identity, other_identity)
    assert db.resource(alias) is None
    assert db.resource(target(r))["owners"] == ("plugin",)


def test_p1_finalize_stale_revision_rejected_between_connections(r, tmp_path):
    path = tmp_path / "fence.sqlite3"
    scope = r.Scope("user", SID)
    with r.ReceiptStore.open_fixture(path, scope) as current, r.ReceiptStore.open_fixture(path, scope) as stale:
        begin(current)
        current.prepare_step("install", "file", target(r), "create", None, proof(r, identity=None),
                             ownership="claim")
        old = stale.pending()[0]["revision"]
        assert old == 0
        token = {"expected_revision": old}
        current.finalize_step("file", "interruption", "needs_review", proof(r, "b", "volume:outside"),
                              **token)
        with pytest.raises(r.Conflict, match="revision"):
            stale.finalize_step("file", "stale-writer", "applied", proof(r), **token)
        assert stale.resource(target(r)) is None
        fresh = stale.pending()[0]["revision"]
        assert fresh == old + 1
        # Replaying the exact already-committed operation is not a new transition.
        current.finalize_step("file", "interruption", "needs_review", proof(r, "b", "volume:outside"),
                              **token)
        assert current.pending()[0]["revision"] == fresh
        assert stale.resource(target(r)) is None
        stale.finalize_step("file", "fresh-readback", "applied", proof(r), expected_revision=fresh)
        assert stale.finish_run("install") == "applied"



def test_p1_untracked_restore_cannot_use_superseded_receipt(db, r):
    for i, content in enumerate(("a", "b"), 1):
        run = f"remove-{i}"
        begin(db, run, intent="remove")
        before = proof(r, content, f"volume:{i}")
        backup(db, r, run, before, run_id=run, step_id=run, operation="remove")
        db.prepare_step(run, run, target(r), "remove", before, None, backup_id=run)
        db.finalize_step(run, "apply", "applied", None, expected_revision=0)
        db.finish_run(run)
    begin(db, "undo", intent="restore")
    with pytest.raises(r.Conflict, match="newer target generation"):
        db.prepare_step("undo", "old", target(r), "restore", None, proof(r), restore_id="remove-1")
    db.prepare_step("undo", "new", target(r), "restore", None, proof(r, "b", None), restore_id="remove-2")
    db.finalize_step("new", "apply", "applied", proof(r, "b", "volume:new"), expected_revision=0)


def test_p1_backup_same_bytes_not_transferable_between_revisions_or_steps(db, r):
    begin(db, "remove", intent="remove")
    before = proof(r, "a", "volume:first")
    backup(db, r, "bound", before, run_id="remove", step_id="real-step", operation="remove")
    replacement = proof(r, "a", "volume:replacement")
    with pytest.raises(r.Conflict, match="bound"):
        db.prepare_step("remove", "real-step", target(r), "remove", replacement, None, backup_id="bound")
    with pytest.raises(r.Conflict, match="bound"):
        db.prepare_step("remove", "wrong-step", target(r), "remove", before, None, backup_id="bound")
    db.prepare_step("remove", "real-step", target(r), "remove", before, None, backup_id="bound")


def test_p1_legacy_lossy_keys_are_not_silently_rekeyed(r, tmp_path):
    path = tmp_path / "lossy.sqlite3"
    with sqlite3.connect(path) as c:
        for v in (1, 2):
            for statement in r._MIGRATIONS[v]:
                c.execute(statement)
        c.execute(f"PRAGMA application_id={r._APPLICATION_ID}")
        c.execute("PRAGMA user_version=2")
        c.execute("INSERT INTO store_meta VALUES (1,'user',?)", (SID,))
        c.execute("INSERT INTO instances VALUES ('old','Old')")
        c.execute("INSERT INTO runs VALUES ('r','old','install',?,'no_change')", (SID,))
        c.execute("""INSERT INTO steps VALUES
                    ('s','r','root:masse.aex','observe','none','no_change','{}',NULL,NULL,NULL)""")
    before = path.read_bytes()
    with pytest.raises(r.UnsupportedSchema, match="lossy"):
        r.ReceiptStore.open_fixture(path, r.Scope("user", SID))
    assert path.read_bytes() == before



def test_p1_last_shared_owner_restores_continuous_original_baseline(db, r):
    original = proof(r, "a", "volume:original")
    installed = proof(r, "b", "volume:replacement")
    unrelated = r.FileTarget("ae-local", "Vendor/Unrelated.aex")
    begin(db, "other-install", "other")
    db.prepare_step("other-install", "other-create", unrelated, "create", None, proof(r, "a", None),
                    ownership="claim")
    db.finalize_step("other-create", "apply", "applied", proof(r, "a", "volume:unrelated"),
                     expected_revision=0)
    db.finish_run("other-install")

    begin(db, "a-install", "A")
    backup(db, r, "original", original, run_id="a-install", step_id="a-replace", operation="replace")
    db.prepare_step("a-install", "a-replace", target(r), "replace", original, installed,
                    backup_id="original", ownership="claim")
    db.finalize_step("a-replace", "apply", "applied", installed, expected_revision=0)
    db.finish_run("a-install")
    begin(db, "b-share", "B")
    db.prepare_step("b-share", "b-link", target(r), "link", installed, installed, ownership="claim")
    db.finalize_step("b-link", "apply", "applied", installed, expected_revision=0)
    db.finish_run("b-share")
    begin(db, "a-remove", "A", intent="remove")
    db.prepare_step("a-remove", "a-unlink", target(r), "unlink", installed, installed, ownership="release")
    db.finalize_step("a-unlink", "apply", "applied", installed, expected_revision=0)
    db.finish_run("a-remove")
    assert db.resource(target(r))["owners"] == ("B",)
    assert db.resource(target(r))["baseline"] == original

    begin(db, "b-remove", "B", intent="remove")
    backup(db, r, "b-quarantine", installed, run_id="b-remove", step_id="b-restore", operation="restore")
    db.prepare_step("b-remove", "b-restore", target(r), "restore", installed, proof(r, "a", None),
                    backup_id="b-quarantine", restore_id="original", ownership="release")
    db.finalize_step("b-restore", "apply", "applied", proof(r, "a", "volume:restored"),
                     expected_revision=0)
    assert db.finish_run("b-remove") == "applied"
    assert db.resource(target(r)) is None
    assert db.resource(unrelated)["owners"] == ("other",)
    assert db.resource(unrelated)["current"] == proof(r, "a", "volume:unrelated")


@pytest.mark.parametrize("operation", ["create", "replace"])
def test_p1_physical_alias_crosses_root_ids_without_mutation(db, r, tmp_path, operation):
    import hashlib
    import os

    first, second = tmp_path / "first-root", tmp_path / "second-root"
    first.mkdir()
    second.mkdir()
    original, alias = first / "sample.aex", second / "alias.aex"
    payload = b"synthetic hardlink fixture\n"
    original.write_bytes(payload)
    os.link(original, alias)
    original_stat, alias_stat = original.stat(), alias.stat()
    assert original_stat.st_ino and (original_stat.st_dev, original_stat.st_ino) == (
        alias_stat.st_dev, alias_stat.st_ino)
    physical = r.FileProof(hashlib.sha256(payload).hexdigest(), len(payload),
                           f"{original_stat.st_dev}:{original_stat.st_ino}")
    primary = r.FileTarget("primary-root", "sample.aex")
    alias_target = r.FileTarget("other-root", "alias.aex")
    begin(db, "primary", "A")
    db.prepare_step("primary", "create-primary", primary, "create", None, physical,
                    ownership="claim")
    db.finalize_step("create-primary", "apply", "applied", physical, expected_revision=0)
    db.finish_run("primary")

    begin(db, "alias", "B")
    args = {"ownership": "claim"}
    before, after = None, physical
    if operation == "replace":
        backup(db, r, "alias-copy", physical, run_id="alias", step_id="alias-effect",
               operation="replace", file_target=alias_target)
        args["backup_id"] = "alias-copy"
        before, after = physical, proof(r, "b", None)
    with pytest.raises(r.Conflict, match="physical alias"):
        db.prepare_step("alias", "alias-effect", alias_target, operation, before, after, **args)
    assert not db.pending()
    assert db.resource(alias_target) is None
    assert db.resource(primary)["owners"] == ("A",)
    assert original.read_bytes() == alias.read_bytes() == payload
