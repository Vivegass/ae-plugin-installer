"""Windows x64; all fixture media, mock registered exe and mock Known Folders in PI07."""
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import pytest

from ae_plugin_installer import native_ae_read as native
from ae_plugin_installer import ae_effect_reader as e1
from ae_plugin_installer.win_targets import FixtureVolume, TargetConflict


@pytest.fixture
def tree():
    if os.name!="nt":
        pytest.skip("NTFS Windows test")
    with FixtureVolume() as v:
        base=v._path
        host=base/"live"
        shared=base/"vault"
        profile=base/"copies"
        plug=host/"Support Files"/"Plug-ins"
        prefs=profile/"AppData"/"Roaming"/"Adobe"/"After Effects"/"26.3"/"Adobe After Effects 26.3 Prefs-effects.txt"
        files=[]
        directories=[]
        def put(p,data):
            missing=[]
            d=p.parent
            while not d.exists():
                missing.append(d);d=d.parent
            for d in reversed(missing):
                d.mkdir();directories.append(d)
            p.write_bytes(data);files.append(p)
            return p
        from test_ae_effect_state import _pe,_pipl
        exe=put(host/"Support Files"/"AfterFX.exe", native.FIXTURE_EXE)
        a=put(plug/"Folder"/"Эффект A.aex", _pe((16000,1033,_pipl("Demo",525824))))
        b=put(shared/"Other.aex",_pe((16000,1033,_pipl("Other",525824))))
        put(prefs,b'["Demo 525824"]\r\n"isEnabled" = 00\r\n["Other 525824"]\r\n"isEnabled" = 01\r\n')
        try: yield v,host,plug,shared,prefs,exe,a,b,put
        finally:
            for p in reversed(files):
                p.unlink(missing_ok=True)
            for d in reversed(directories):
                d.rmdir()


def test_e1_full_actual_handle_membership_reads_saved_not_running(tree):
    v,host,_,_,prefs,_,a,b,_=tree
    with native.open_fixture_port(v) as port:
        snapshot=port.inventory
        assert snapshot.complete and len(snapshot.entries)==2
        ctx=port.current_context(host)
        assert ctx.current_sid==v.sid and ctx.build=="26.3"
        grants=[]
        for path in (a,b):
            witness=port.stat_file(ctx,path)
            assert witness.physical_id==f"fs:{path.stat().st_dev:x}:{path.stat().st_ino:x}"
            canonical=port.canonical_proof(ctx,witness,maximum=64*1024)
            assert canonical.identity.startswith("w1-") and canonical.sha256==sha256(path.read_bytes()).hexdigest()
            grants.append(e1.AuthorizedAex(witness.physical_id,canonical.sha256))
        res=e1.refresh_effects(snapshot,host,tuple(grants),port=port)
        assert res.status is e1.RefreshStatus.OBSERVED, res.reason
        states={z.descriptor.match_name:z.saved.state.value for row in res.binaries for z in row.effects}
        assert states=={"Demo":"saved_disabled","Other":"saved_enabled"}
        assert port.read_file(ctx,replace(port.stat_file(ctx,prefs),generation="old"),1000) is None
    assert port.current_context(host) is None


def test_metadata_walk_fresh_bounded_no_blob_reads_and_unexplored_blocks_full(tree,monkeypatch):
    v,host,plug,shared,_,_,a,_,put=tree
    with native.open_fixture_port(v) as port:
        ctx=port.current_context(host)
        monkeypatch.setattr(native,"_slice",lambda *a: pytest.fail("metadata walk read file data"))
        one=port.observe_aex_membership(ctx,2)
        assert one.complete and len(one.files)==2
        assert not port.observe_aex_membership(ctx,1).complete
        put(shared/"Later.aex",b"new")
        later=port.observe_aex_membership(ctx,3)
        assert later.complete and len(later.files)==3
        assert port.stat_file(ctx,shared/"Later.aex") is None  # not in original revision
        put(plug/"Possible.prm",b"module")
        assert not port.observe_aex_membership(ctx,8).complete


def test_unknown_host_profile_alias_and_forged_read_refused_before_data(tree,monkeypatch):
    v,host,_,_,_,exe,a,b,put=tree
    with pytest.raises(TargetConflict):
        with native.open_fixture_port(v,build="25.0"):
            pass
    with native.open_fixture_port(v) as port:
        ctx=port.current_context(host)
        wa=port.stat_file(ctx,a)
        bad=replace(ctx,current_sid="S-1-0-0")
        assert port.current_context(host.parent) is None
        monkeypatch.setattr(native,"_slice",lambda *a: pytest.fail("unauthorized bytes"))
        for path in (host,exe,a.with_suffix(".aex:extra"),a.parent/"missing.aex",a.parent.parent/".." / a.name):
            assert port.stat_file(ctx,path) is None
        assert port.stat_file(bad,a) is None
        assert port.read_file(bad,wa,20000) is None
        assert port.read_file(ctx,replace(wa,path=b),20000) is None
        assert port.read_file(ctx,wa,1) is None


def test_candidate_replacement_and_live_hardlink_fail_closed(tree):
    v,host,_,shared,_,_,a,b,put=tree
    with native.open_fixture_port(v) as port:
        ctx=port.current_context(host); old=port.stat_file(ctx,a)
        keep=put(a.parent/"neighbor.tmp", b"unrelated")
        a.replace(keep)
        a.write_bytes(keep.read_bytes())
        assert port.stat_file(ctx,a) is None
        assert port.read_file(ctx,old,20000) is None
        hard=shared/"alias.aex"
        try:
            os.link(b,hard)
            assert not port.observe_aex_membership(ctx,64).complete
            assert port.stat_file(ctx,b) is None
        finally:
            hard.unlink(missing_ok=True)


def test_fixture_issuer_never_accepts_arbitrary_root_or_misregistered_exe(tree):
    v,host,_,_,_,exe,*_=tree
    with pytest.raises(TargetConflict):
        with native.open_fixture_port(host):
            pass
    exe.write_bytes(b"not registered fixture host")
    with pytest.raises(TargetConflict):
        with native.open_fixture_port(v):
            pass


def test_e2_ranges_bound_to_issued_rows_and_prefs_changes_invalidate(tree,monkeypatch):
    from ae_plugin_installer import ae_effect_display as d
    v,host,plug,shared,prefs,_,a,b,put=tree
    put(shared/"Unsupported.prm",b"unknown module")
    with native.open_fixture_port(v) as p:
        assert not p.inventory.complete  # selected display still possible; not accepted as E1 coverage
        sa,sb=p.subject_for(a),p.subject_for(b)
        req=p.display_request((sa,),visible=(sa,))
        with p.begin(replace(req,selection_revision="foreign")) as session:
            assert session is None
        with p.begin(req) as session:
            with session.open_candidate(sb) as denied: assert denied is None
            with session.open_candidate(sa) as lease:
                assert lease.stamp.physical_id.startswith("w1-") and lease.read_at(0,2)==b"MZ"
                for off,n in ((-1,2),(0,65537),(True,1),(lease.stamp.size,1)):
                    with pytest.raises(ValueError): lease.read_at(off,n)
            assert not lease.unchanged()
            with session.open_prefs() as pref:
                ps=pref.stamp
            assert session.is_current(session.scope,ps)
            prefs.write_bytes(prefs.read_bytes().replace(b"= 00",b"= 01"))
            assert not session.is_current(session.scope,ps)
        batches=[]
        result=d.inspect_selected(req,p,emit=batches.append)
        assert result.status is d.RunStatus.COMPLETE and result.processed==1
        row=batches[-1].rows[-1]
        assert row.subject_id==sa and row.keys[0].saved_flag is d.SavedFlag.ON
        assert row.runtime is d.RuntimeStatus.NOT_OBSERVED
        new=p.display_request((sb,))
        with p.begin(req) as none: assert none is None
        assert new.selection_revision!=req.selection_revision


def test_read_semantics_real_extra_stream_rejected(tree):
    v,host,_,_,_,_,a,b,_=tree
    with native.open_fixture_port(v) as p:
        ctx=p.current_context(host)
        # One synthetic ADS under a minted fixture, no real profile or plugin.
        with open(str(a)+":sentinel","wb") as stream: stream.write(b"secondary")
        assert p.stat_file(ctx,a) is None
        assert not p.observe_aex_membership(ctx,64).complete
        assert p.stat_file(ctx,b) is not None


def test_walk_invalidates_early_sibling_changed_while_second_root_scanned(tree,monkeypatch):
    v,host,plug,shared,prefs,_,a,b,put=tree
    with native.open_fixture_port(v) as p:
        ctx=p.current_context(host)
        original=native._names
        changed=[]
        late=p._roots["mediacore"][1]
        def names(w,h):
            if h is late and not changed:
                changed.append(put(a.parent/"Late in first root.aex",b"new member"))
            yield from original(w,h)
        monkeypatch.setattr(native,"_names",names)
        observed=p.observe_aex_membership(ctx,64)
        assert changed and not observed.complete
        fresh=p.observe_aex_membership(ctx,64)
        assert fresh.complete and len(fresh.files)==3


def test_lease_postcondition_failure_is_typed_stale_and_releases_handle(tree,monkeypatch):
    from contextlib import contextmanager
    from ae_plugin_installer import ae_effect_display as d
    v,host,plug,shared,prefs,_,a,b,put=tree
    with native.open_fixture_port(v) as p:
        source=p.subject_for(a);req=p.display_request((source,))
        original=p._open; faults=[]
        @contextmanager
        def delayed(area,parts,*,data=False):
            with original(area,parts,data=data) as held:
                yield held
            if data and area=="ae_plugins":
                faults.append(1)
                raise TargetConflict("synthetic postcondition fault")
        monkeypatch.setattr(p,"_open",delayed)
        batches=[]
        run=d.inspect_selected(req,p,emit=batches.append)
        assert faults and run.status is d.RunStatus.STALE and run.discard_epoch and not batches
        # The failed read did not leave the AEX handle locked.
        a.write_bytes(a.read_bytes())


@pytest.mark.parametrize("phase", ["prefs", "candidate", "scope"])
@pytest.mark.parametrize("fault", [native.NativeUnavailable, native.TargetConflict])
def test_e2_native_read_faults_remain_typed_at_public_boundary(tree, monkeypatch, phase, fault):
    from ae_plugin_installer import ae_effect_display as d
    v, _, _, _, prefs, _, a, _, _ = tree
    with native.open_fixture_port(v) as p:
        subject = p.subject_for(a)
        request = p.display_request((subject,))
        events, batches = [], []
        with monkeypatch.context() as patch:
            if phase == "scope":
                original = p._host_state
                def host_state():
                    events.append("host")
                    if len(events) == 2:  # scope formation, after initial capability check
                        raise fault("native diagnostic not for UI")
                    return original()
                patch.setattr(p, "_host_state", host_state)
            else:
                original = native._slice
                size = prefs.stat().st_size if phase == "prefs" else 64
                def read(w, h, offset, length):
                    if offset == 0 and length == size:
                        events.append("range")
                        raise fault("native diagnostic not for UI")
                    return original(w, h, offset, length)
                patch.setattr(native, "_slice", read)
            result = d.inspect_selected(request, p, emit=batches.append)
        expected = d.RunStatus.STALE if phase == "candidate" else d.RunStatus.UNAVAILABLE
        assert events and result.status is expected and result.discard_epoch and not batches
        assert "diagnostic" not in result.reason
        # A fresh operation works after transport recovery. No stale failure/saved flag survives.
        ok = d.inspect_selected(request, p, emit=batches.append)
        assert ok.status is d.RunStatus.COMPLETE and batches[0].rows[0].keys[0].saved_flag is d.SavedFlag.OFF
        if phase != "scope":
            released = a if phase == "candidate" else prefs
            released.write_bytes(released.read_bytes())  # would fail on a surviving read lease


@pytest.mark.parametrize("origin", ["emit", "cancel", "consumer"])
def test_e2_provider_never_converts_callback_native_shaped_faults(tree, origin):
    from ae_plugin_installer import ae_effect_display as d
    v, _, _, _, prefs, _, a, _, _ = tree
    with native.open_fixture_port(v) as p:
        subject = p.subject_for(a)
        request = p.display_request((subject,))
        sentinel = native.NativeUnavailable("caller error, not a native I/O failure")
        def broken(*args):
            raise sentinel
        with pytest.raises(native.NativeUnavailable) as captured:
            if origin == "consumer":
                with p.begin(request) as session:
                    with session.open_candidate(subject) as lease:
                        assert lease.read_at(0, 2) == b"MZ"
                        broken()
            else:
                d.inspect_selected(request, p, emit=broken if origin == "emit" else lambda _: None,
                                   cancel=broken if origin == "cancel" else None)
        assert captured.value is sentinel
        a.write_bytes(a.read_bytes())
