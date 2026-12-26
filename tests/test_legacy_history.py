"""F13: only artificial fixtures. Never read installed Adobe/PI state."""
from dataclasses import replace
from pathlib import Path
import os
import sqlite3
import pytest
from ae_plugin_installer import inventory as inv
from ae_plugin_installer.receipts import Scope, ReceiptStore
from ae_plugin_installer.legacy_history import LegacyHistory, LegacyError, SourceSlot

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows legacy path and inventory semantics")

U = Scope("user", "S-1-5-21-22")
A, B = SourceSlot.SOURCE, SourceSlot.EXE
S = "2026-10-22 08:38:10  "
def line(target):
    return (S + "Synthetic.zip: bundle\\" + str(target).replace("\\", "/").split("/")[-1] + " -> " + str(target) + "\r\n").encode()

@pytest.fixture
def work(tmp_path):
    db = tmp_path / "legacy.sqlite"
    src = tmp_path / "install_log.txt"
    exe = tmp_path / "dist" / "install_log.txt"
    exe.parent.mkdir()
    root = tmp_path / "MockMediaCore"
    root.mkdir()
    return db, src, exe, inv.ScanRoot("mediacore", root)

def test_f13_historical_snapshot_15_paths_14_observed(work):
    db, src, exe, root = work
    paths = [root.path / ("Sample%02d.aex" % i) for i in range(14)] + [root.path / "Missing.blaceplugin"]
    for p in paths[:-1]:
        p.write_bytes(b"x")
    src.write_bytes(b"".join(line(p) for p in paths[:2]))
    exe.write_bytes(b"".join(line(p) for p in paths[2:] + [paths[2]]))
    snap = inv.scan([root])
    original = (src.read_bytes(), exe.read_bytes())
    with LegacyHistory.open_fixture(db, U) as store:
        for slot in [A, B, B, A]:
            store.import_from(src.parent, slot)
        rows = store.history(snap)
    assert len(rows) == 16 and len({r.target_token for r in rows}) == 15
    assert len({r.target_token for r in rows if r.status == "matched_by_path"}) == 14
    assert len([r for r in rows if r.status == "not_observed"]) == 1
    assert all(r.link is None or r.link.revision == snap.revision for r in rows)
    assert all(not hasattr(r, "owner") and not hasattr(r, "eligible") for r in rows)
    assert (src.read_bytes(), exe.read_bytes()) == original
    with ReceiptStore.open_fixture(db.parent / "receipts.sqlite", U) as receipts:
        assert not receipts.history() and not receipts.pending()
    with sqlite3.connect(db) as conn:
        assert not set(x[0] for x in conn.execute("select name from sqlite_master")) & {"owners","resources","steps","runs","events"}

def test_incremental_partial_repeats_rotation_and_mirror(work):
    db, src, exe, root = work
    first = line(root.path / "a.aex")
    tail = line(root.path / "b.aex")
    src.write_bytes(first + first + tail[:-3])
    snap = inv.scan([root])
    with LegacyHistory.open_fixture(db,U) as store:
        assert store.import_from(src.parent,A).added == 2
        with src.open("ab") as f: f.write(tail[-3:])
        assert store.import_from(src.parent,A).added == 1
        assert store.import_from(src.parent,A).added == 0
        exe.write_bytes(src.read_bytes())
        assert store.import_from(src.parent,B).added == 3
        rows = store.history(snap)
        assert len(rows) == 6 and len({(r.source,r.generation,r.line_no) for r in rows}) == 6
        assert all(r.possible_copy for r in rows)
        with exe.open("ab") as f: f.write(first)
        assert store.import_from(src.parent,B).added == 1
        assert not store.history(snap)[-1].possible_copy
        src.write_bytes(tail)
        assert store.import_from(src.parent,A).added == 1
        old = src.with_suffix(".old")
        src.rename(old)
        src.write_bytes(tail)
        assert store.import_from(src.parent,A).added == 1
        assert store.import_from(src.parent,A).added == 0
    with LegacyHistory.open_fixture(db,U) as store:
        assert store.import_from(src.parent,A).added == 0
        assert len({r.generation for r in store.history(snap) if r.source==A}) == 3

def test_sensitive_rows_unrecognized_paths_and_malformed(work):
    db, src, _, root = work
    marker = "secret_f13_canary"
    known = root.path / "safe.aex"
    known.write_bytes(b"x")
    src.write_bytes(
        (S + f"pkg.zip: reg import {marker} -> {known}\n").encode()
        + (S + f"pkg.zip: запуск {marker} -> {known}\n").encode()
        + (S + f"pkg.zip: arbitrary command -> {known}\n").encode()
        + f"{marker}\n".encode() + b"\xff\n"
        + line(str(known) + ":evil") + line(r"\\server\share\hidden.aex")
        + line(str(root.path) + r"\..\safe.aex") + line(r"C:\NUL.txt")
        + line(known).replace(b"Synthetic.zip", marker.encode()+b".zip").replace(b"bundle\\x",b"safe.aex"))
    with LegacyHistory.open_fixture(db,U) as store:
        store.import_from(src.parent,A)
        rows = store.history(inv.scan([root]))
        assert len(rows) == 10
        assert [r.status for r in rows].count("matched_by_path") == 1
        assert all(not r.target_token for r in rows[:-1])
        assert marker not in repr(rows)
    raw = db.read_bytes()
    for sensitive in (marker, "Synthetic", "arbitrary command", "safe.aex", str(root.path)):
        assert sensitive.encode() not in raw

def test_snapshot_scope_ambiguity_incomplete_and_uncovered(work):
    db, src, _, root = work
    found = root.path / "found.aex"
    found.write_bytes(b"x")
    src.write_bytes(line(found)+line(root.path/"absent.aex")+line(root.path/"private.dll"))
    snap = inv.scan([root])
    with LegacyHistory.open_fixture(db,U) as store:
        store.import_from(src.parent,A)
        assert [r.status for r in store.history(snap)] == ["matched_by_path","not_observed","not_covered"]
        assert store.history(replace(snap,cancelled=True))[1].status == "unknown_partial"
        assert store.history(replace(snap,entries=snap.entries+snap.entries))[0].status == "ambiguous"
        foreign = replace(root,sid="S-1-5-21-99")
        assert all(r.link is None for r in store.history(inv.scan([foreign])))

def test_scope_and_foreign_store_and_stream_boundaries(work):
    db, src, _, root = work
    src.write_bytes(line(root.path/"x.aex"))
    with LegacyHistory.open_fixture(db,U) as store:
        with pytest.raises((TypeError,ValueError,LegacyError)):
            store.import_from(src.parent, "../other")
        with src.open("r+b") as f, pytest.raises((TypeError,ValueError,LegacyError)):
            store.import_log(A,f)
    with pytest.raises(LegacyError):
        LegacyHistory.open_fixture(db,Scope("machine"))
    foreign = db.parent/"foreign.sqlite"
    with sqlite3.connect(foreign) as c:
        c.execute("create table aa(x)")
    with pytest.raises(LegacyError):
        LegacyHistory.open_fixture(foreign,U)




def test_same_size_edit_uses_new_generation_and_changes_match(work):
    db, src, _, root = work
    a,b = (root.path / n for n in ("A.aex","B.aex"))
    b.write_bytes(b"1")
    original = line(a)
    edited = line(b)
    assert len(original)==len(edited)
    src.write_bytes(original)
    with LegacyHistory.open_fixture(db,U) as store:
        assert store.import_from(src.parent,A).generation==1
        src.write_bytes(edited)
        assert store.import_from(src.parent,A).generation==2
        assert store.import_from(src.parent,A).added==0
        rows = store.history(inv.scan([root]))
        assert [r.status for r in rows]==["not_observed","matched_by_path"]
        assert not any(r.possible_copy for r in rows)

def test_input_bound_and_source_file_may_not_be_database(work, monkeypatch):
    from ae_plugin_installer import legacy_history
    db, src, _, root = work
    src.touch()
    with pytest.raises(LegacyError):
        LegacyHistory.open_fixture(src,U)
    assert src.read_bytes()==b""
    alias = db.parent/"alias.sqlite"
    os.link(src,alias)
    with pytest.raises(LegacyError):
        LegacyHistory.open_fixture(alias,U)
    assert src.read_bytes()==b""
    src.write_bytes(line(root.path/"A.aex"))
    with LegacyHistory.open_fixture(db,U) as store:
        monkeypatch.setattr(legacy_history,"_MAX_BYTES",4)
        with pytest.raises(LegacyError):
            store.import_from(src.parent,A)
        assert store.history(inv.scan([root]))==()

def test_failed_import_rolls_back_cursor_and_rows(work,monkeypatch):
    db,src,_,root = work
    src.write_bytes(line(root.path/"A.aex")+line(root.path/"B.aex"))
    with LegacyHistory.open_fixture(db,U) as store:
        record=store._record_target
        def fail(parts):
            if parts[-1]=="B.aex":
                raise RuntimeError("synthetic")
            return record(parts)
        with monkeypatch.context() as patch:
            patch.setattr(store,"_record_target",fail)
            with pytest.raises(RuntimeError):
                store.import_from(src.parent,A)
        assert not store.history(inv.scan([root]))
        assert store.import_from(src.parent,A).added==2
        assert store.import_from(src.parent,A).added==0


def test_public_api_never_imports_own_database_or_hardlink(work):
    from hashlib import sha256
    db,_,_,root = work
    with LegacyHistory.open_fixture(db,U) as store:
        alias = db.parent/"ordinary.log"
        os.link(db,alias)
        digest=sha256(db.read_bytes()).digest()
        for p in [db,alias]:
            with p.open("rb") as src, pytest.raises(LegacyError):
                store.import_log(A,src)
            assert sha256(db.read_bytes()).digest()==digest
        assert not store.history(inv.scan([root]))

def test_old_new_old_new_public_handles_do_not_resurrect_retired_source(work):
    db,src,exe,root = work
    src.write_bytes(line(root.path/"old.aex"))
    exe.write_bytes(line(root.path/"new.aex"))
    with src.open("rb") as a, exe.open("rb") as b, LegacyHistory.open_fixture(db,U) as store:
        assert store.import_log(A,a).generation==1
        assert store.import_log(A,b).generation==2
        stale=store.import_log(A,a)
        assert stale.added==0 and stale.diagnostic=="stale_source"
        assert store.import_log(A,b).added==0
        assert [r.generation for r in store.history(inv.scan([root]))]==[1,2]

def test_nonlocal_paths_are_rejected_before_filesystem_probes(work,monkeypatch):
    from ae_plugin_installer import legacy_history as legacy
    db,src,_,root=work
    src.write_bytes(line(root.path/"data.aex"))
    with src.open("rb") as f, LegacyHistory.open_fixture(db,U) as store:
        monkeypatch.setattr(inv,"_windows_local_drive",lambda _:False)
        monkeypatch.setattr(legacy,"_plain",lambda *_args,**_kwargs: pytest.fail("filesystem probe on untrusted drive"))
        for call in (lambda: LegacyHistory.open_fixture(db,U),lambda:store.import_from(src.parent,A),
                     lambda:store.import_log(A,f)):
            with pytest.raises(LegacyError):
                call()

def test_explicit_bytesio_is_synthetic_and_independent_of_disk_identity(work):
    from io import BytesIO
    db,src,_,root=work
    data=line(root.path/"same.aex")
    with LegacyHistory.open_fixture(db,U) as store:
        assert store.import_log(A,BytesIO(data)).added==1
        assert store.import_log(A,BytesIO(data)).added==0
        src.write_bytes(data)
        assert store.import_from(src.parent,A).added==1
        assert store.import_log(A,BytesIO(data)).diagnostic=="stale_source"


def test_retired_source_with_new_content_is_explicitly_ambiguous(work):
    db,src,exe,root=work
    src.write_bytes(line(root.path/"old.aex"))
    exe.write_bytes(line(root.path/"new.aex"))
    with LegacyHistory.open_fixture(db,U) as store:
        for path in (src,exe):
            with path.open("rb") as f:
                store.import_log(A,f)
        with src.open("ab") as f:
            f.write(line(root.path/"late.aex"))
        with src.open("rb") as f:
            stale=store.import_log(A,f)
        assert stale.added==0 and stale.diagnostic=="retired_source_changed"
        with exe.open("rb") as f:
            assert store.import_log(A,f).added==0
        assert len(store.history(inv.scan([root])))==2

def test_fd_only_stream_cannot_prove_locality(work):
    db,src,_,root=work
    src.write_bytes(line(root.path/"fake.aex"))
    with LegacyHistory.open_fixture(db,U) as store, src.open("rb") as original:
        with open(original.fileno(),"rb",closefd=False) as anonymous, pytest.raises(LegacyError):
            store.import_log(A,anonymous)
        assert not store.history(inv.scan([root]))
