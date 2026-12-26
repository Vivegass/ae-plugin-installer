"""Only fresh app-minted NTFS fixture trees. No Adobe/user payload or process touched."""
import os
from dataclasses import replace
import ctypes as C

import pytest

from ae_plugin_installer import cep_directory_fixture as c

pytestmark = pytest.mark.skipif(os.name != "nt",reason="native Windows fixture")


@pytest.fixture(autouse=True)
def explicit_cleanup(monkeypatch):
    cls = c.CepDirectoryFixture
    allocated = []
    def allocate():
        f = cls()
        allocated.append(f)
        return f
    monkeypatch.setattr(c, "CepDirectoryFixture", allocate)
    yield
    for f in allocated:
        f.close()
        if hasattr(f,"cleanup_fixture"): f.cleanup_fixture()


def run(f, op="quarantine", hosts="closed"):
    return f.apply(f.preview(op), approved=True, fixture_hosts=hosts)


def test_native_exact_directory_return_and_cleanup():
    with c.CepDirectoryFixture() as f:
        path = f.v._path
        before = f.preview("quarantine")
        assert (before.file_count,before.directory_count)==(2,2)
        assert f.apply(before,approved=True,fixture_hosts="closed")=="quarantined"
        assert set(f.artifacts)=={"backup.json","quarantine-prepared.json","quarantine-verified.json"}
        with f._panel("live",missing=True) as old: assert old is None
        after = f.preview("restore")
        assert (after.identity,after.digest)==(before.identity,before.digest)
        assert f.apply(after,approved=True,fixture_hosts="closed")=="restored"
        with f._panel("live") as p: assert f.w.identity(p)==before.identity
        with f._panel("vault",missing=True) as p: assert p is None
    assert path.exists()
    f.cleanup_fixture()
    assert not path.exists()


@pytest.mark.parametrize("hosts",["open","unknown",None])
def test_fail_closed_host_or_unknown(hosts):
    with c.CepDirectoryFixture() as f:
        ticket=f.preview("quarantine")
        with pytest.raises(c.TargetConflict): f.apply(ticket,approved=True,fixture_hosts=hosts)
        assert f.phase=="fresh" and not f.artifacts
        with pytest.raises(c.TargetConflict): f.apply(ticket,approved=True,fixture_hosts="closed")


def test_exact_one_use_consent_not_a_copy_or_plain_truthy():
    with c.CepDirectoryFixture() as f:
        t=f.preview("quarantine")
        with pytest.raises(c.TargetConflict): f.apply(replace(t),approved=True,fixture_hosts="closed")
        with pytest.raises(c.TargetConflict): f.apply(t,approved=1,fixture_hosts="closed")
        with pytest.raises(c.TargetConflict): f.apply(t,approved=True,fixture_hosts="closed")


def test_changed_bytes_after_preview():
    with c.CepDirectoryFixture() as f:
        t=f.preview("quarantine")
        with f._panel("live") as p, c._handle(f.w,p,"index.html",access=c._EDIT) as x:
            f.w.put(x,b"changed fixture")
        with pytest.raises(c.TargetConflict, match="selection changed"):
            f.apply(t,approved=True,fixture_hosts="closed")
        assert f.phase=="fresh" and not f.artifacts


def test_corrupt_backup_stops_restore():
    with c.CepDirectoryFixture() as f:
        run(f)
        with c._handle(f.w, f.v._dirs["copies"], "backup.json",access=c._EDIT) as b:
            f.w.put(b,b"bad")
        with pytest.raises(c.TargetConflict,match="artifact length"):
            run(f,"restore")
        assert f.location=="vault" and f.phase=="needs_review"


def test_occupied_restore_preserved():
    with c.CepDirectoryFixture() as f:
        run(f)
        with f._panel("live",create=True,move=True) as other:
            try:
                with pytest.raises(c.TargetConflict):
                    run(f,"restore")
                assert f.location=="vault" and f.w.identity(other)!=f.ids[""]
            finally:
                yes=C.c_ubyte(1); assert f.w.setinfo(other,4,C.byref(yes),1)


def test_native_no_replace_when_destination_created_after_preflight(monkeypatch):
    with c.CepDirectoryFixture() as f:
        real=c._rename
        def occupied(w,p,target,name):
            with c._handle(w,target,name,kind="dir",access=c._DIR|0x10000,create=True) as collider:
                try:
                    real(w,p,target,name)
                finally:
                    yes=C.c_ubyte(1); assert w.setinfo(collider,4,C.byref(yes),1)
        monkeypatch.setattr(c,"_rename",occupied)
        with pytest.raises(c.TargetConflict,match="NTFS refused"): run(f)
        assert f.location=="live" and f.phase=="needs_review"
        assert "quarantine-prepared.json" in f.artifacts and "quarantine-verified.json" not in f.artifacts


def test_held_child_refuses_parent_rename_no_path_fallback():
    with c.CepDirectoryFixture() as f:
        with f._panel("live",move=True) as p, c._handle(f.w,p,"CSXS",kind="dir",access=c._DIR,share=3) as d:
            with pytest.raises(c.TargetConflict,match="NTFS refused"):
                c._rename(f.w,p,f.v._dirs["vault"],f.slot)
        assert run(f)=="quarantined"


def test_postmove_audit_failure_needs_review(monkeypatch):
    with c.CepDirectoryFixture() as f:
        old=f._store
        def store(name,data):
            if name=="quarantine-verified.json": raise OSError("fixture disk unavailable")
            return old(name,data)
        monkeypatch.setattr(f,"_store",store)
        with pytest.raises(OSError): run(f)
        assert f.location=="vault" and f.phase=="needs_review"
        for op in ("restore","quarantine"):
            with pytest.raises(c.TargetConflict): f.preview(op)


@pytest.mark.parametrize("data",[
    b"<other/>", b'<!DOCTYPE x><ExtensionManifest/>', b"<ExtensionManifest/>",
    c._XML.replace(b"org.example.piFixture.panel",b"com.adobe.stock"),
])
def test_reject_other_bundle_shapes(data):
    with pytest.raises(c.TargetConflict): c._manifest_valid(data)

def test_unknown_name_rejected_before_open_or_read(monkeypatch):
    with c.CepDirectoryFixture() as f, f._panel("live") as p:
        with c._handle(f.w, p, "extra.html", create=True, access=c._EDIT) as extra:
            f.w.put(extra,b"not part of our panel")
            try:
                original = f.w.relative
                def spy(parent, name, **kwargs):
                    assert name != "extra.html", "unknown entry opened"
                    return original(parent,name,**kwargs)
                monkeypatch.setattr(f.w,"relative",spy)
                with pytest.raises(c.TargetConflict): f.preview("quarantine")
            finally:
                yes=C.c_ubyte(1); assert f.w.setinfo(extra,4,C.byref(yes),1)


@pytest.mark.parametrize("rel",["", "CSXS", "index.html"])
def test_owner_policy_required_before_preview(monkeypatch,rel):
    with c.CepDirectoryFixture() as f:
        ident=f.ids[rel]
        original=f.w.descriptor
        def wrong_acl(h):
            s, digest=original(h)
            if f.w.identity(h)==ident: s=s+"(A;;FR;;;SY)"
            return s, digest
        with monkeypatch.context() as m:
            m.setattr(f.w,"descriptor",wrong_acl)
            with pytest.raises(c.TargetConflict,match="owner policy"):
                f.preview("quarantine")


@pytest.mark.parametrize("name",["backup.json","quarantine-prepared.json","quarantine-verified.json"])
def test_wrong_artifact_acl_prevents_restore_preview(monkeypatch,name):
    with c.CepDirectoryFixture() as f:
        run(f)
        original=f.w.descriptor
        def wrong_acl(h):
            s,digest=original(h)
            return (s+"(A;;FR;;;SY)",digest) if f.w.identity(h)==f.artifacts[name] else (s,digest)
        with monkeypatch.context() as m:
            m.setattr(f.w,"descriptor", wrong_acl)
            with pytest.raises(c.TargetConflict,match="owner policy"):
                f.preview("restore")


def test_close_preserves_recovery_evidence_without_replay(monkeypatch):
    with c.CepDirectoryFixture() as f:
        run(f)
        old=f._store
        def fail(name,data):
            if name=="restore-verified.json": raise OSError("fixture disk unavailable")
            return old(name,data)
        monkeypatch.setattr(f,"_store",fail)
        with pytest.raises(OSError): run(f,"restore")
        path=f.v._path
        assert f.phase=="needs_review" and f.location=="live"
    assert path.exists() and (path/"copies"/"backup.json").is_file()
    before = f.review_after_close()
    assert before["phase"]=="needs_review" and before["observed"]=="live"
    assert before["records"]==("backup.json","quarantine-prepared.json","quarantine-verified.json",
                               "restore-prepared.json")
    with pytest.raises(c.TargetConflict): f.preview("restore")
    assert before==f.review_after_close()
    f.cleanup_fixture()
    assert not path.exists()


def test_replaced_identity_not_hashed_or_read(monkeypatch):
    with c.CepDirectoryFixture() as f, f._panel("live") as p:
        target=f.ids["index.html"]
        real=f.w.identity
        state=f.w.file_state
        def other(h): return "different identity" if real(h)==target else real(h)
        def spy(h):
            assert real(h)!=target, "unowned identity read"
            return state(h)
        with monkeypatch.context() as m:
            m.setattr(f.w,"identity",other)
            m.setattr(f.w,"file_state",spy)
            with pytest.raises(c.TargetConflict): f.preview("quarantine")

def test_native_changed_dacl_on_minted_fixture_rejected():
    # Real SDDL write on a brand-new disposable file only, then restore exact owner policy.
    from ctypes import wintypes as W
    with c.CepDirectoryFixture() as f, f._panel("live") as p:
        with c._handle(f.w,p,"index.html",access=c._READ|0x40000,share=7) as h:
            set_sd=C.WinDLL("advapi32",use_last_error=True).SetKernelObjectSecurity
            set_sd.argtypes=[W.HANDLE,W.DWORD,C.c_void_p]
            set_sd.restype=W.BOOL
            def change(policy):
                sd=C.c_void_p()
                f.w.ok(f.w.make_sd("O:"+f.v.sid+f.w._dacl(f.v.sid,policy=policy),
                                   1,C.byref(sd),None),"minted file DACL")
                try: f.w.ok(set_sd(h,0x80000004,sd),"apply minted file DACL")
                finally: f.w.free(sd)
            try:
                change("owner-system-read")
                with pytest.raises(c.TargetConflict,match="owner policy"):
                    f.preview("quarantine")
            finally: change("owner")
        assert run(f)=="quarantined"
