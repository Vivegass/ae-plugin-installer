"""W0a only: fixtures minted under a disposable NTFS root; never open a live path."""
import hashlib
import os
from dataclasses import fields, replace
from unittest.mock import patch

import pytest

from ae_plugin_installer import native_observation as obs
from ae_plugin_installer.ae_effect_state import ScanStatus
from ae_plugin_installer.receipts import Scope
from ae_plugin_installer.win_targets import FixtureFile, FixtureVolume, TargetConflict


def test_raw_identity_retains_all_bytes_and_volume_without_parsing_other_formats():
    bits = bytes(range(16))
    ident = obs.PhysicalId(1, bits)
    assert ident.key == "w1-0000000000000001-000102030405060708090a0b0c0d0e0f"
    assert ident != obs.PhysicalId(2, bits)
    assert ident != obs.PhysicalId(1, bits[:-1] + b"\xff")
    for volume, fid in ((0,bits),(True,bits),(2**64,bits),(1,bytes(16)),(1,bits[:-1]),
                        (1,bits.hex()),(1,bytearray(bits)),("fs:1:123",bits),
                        (1,"win:1:"+bits.hex())):
        with pytest.raises(ValueError):
            obs.PhysicalId(volume, fid)


@pytest.fixture
def lab():
    if os.name != "nt":
        pytest.skip("actual 64-bit Windows NTFS fixture")
    with FixtureVolume() as volume:
        yield volume


def select(view, row):
    return view.project(row, scope=row.scope, host=row.host, revision=row.revision)


def test_same_open_object_two_handles_equal_but_never_merge_same_content(lab):
    a=lab.seed(b"matched bytes"); b=lab.seed(b"matched bytes")
    with obs.observe_fixture(lab,(a,b)) as first, obs.observe_fixture(lab,(a,)) as second:
        x,y=first.rows
        z,=second.rows
        assert x.physical == z.physical and x.physical != y.physical
        assert x.digest == y.digest == hashlib.sha256(b"matched bytes").hexdigest()
        assert x.parents == (x.root,) and x.root != x.physical
        assert x.physical.volume == x.root.volume
        assert (x.size,x.scope,x.schema) == (13,Scope("user",lab.sid),1)
        assert x.subject != y.subject and x.generation != z.generation
        out=select(first,x)
        assert (out.proof.sha256,out.proof.size,out.proof.identity)==(x.digest,x.size,x.physical.key)
        assert (out.mark.id,out.mark.physical,out.mark.generation)==(x.subject,x.physical.key,x.generation)
        # No owner, remainder claim, saved AE state, grant or route in a projection.
        assert {f.name for f in fields(out)} == {"proof","mark"}
        with pytest.raises(TargetConflict):
            select(first,z)
        with pytest.raises(TargetConflict):
            lab.write_fixture(a,b"locked while observed")
    with pytest.raises(TargetConflict):
        select(first,x)
    lab.write_fixture(a,b"a fresh observation may follow")


def test_projection_rejects_foreign_context_and_relabelled_subject(lab):
    a=lab.seed(b"file")
    with obs.observe_fixture(lab,(a,)) as v:
        r,=v.rows
        for sc, host, rev in ((Scope("machine"),r.host,r.revision),
                              (Scope("user","S-1-0-0"),r.host,r.revision),
                              (r.scope,"other-host",r.revision),
                              (r.scope,r.host,"prior-revision")):
            with pytest.raises(TargetConflict):
                v.project(r,scope=sc,host=host,revision=rev)
        for kwargs in ({"subject":"foreign"}, {"root":r.physical}, {"parents":()},
                       {"relative":"other.aex"},{"generation":"g-other"},{"digest":"0"*64},
                       {"security_digest":"0"*64},{"physical":r.root}):
            with pytest.raises(TargetConflict):
                select(v,replace(r,**kwargs))
        for unproved in ("fs:1:2",lab.observe(a).identity,select(v,r).mark):
            with pytest.raises(TargetConflict):
                v.project(unproved,scope=r.scope,host=r.host,revision=r.revision)


def test_only_minted_members_no_path_or_duplicate_and_partial_open_releases(lab):
    a=lab.seed(b"owned")
    for members in ((),(a,a),(a,FixtureFile()),(a,"C:/not-a-fixture"),[a],(a,)*65):
        with pytest.raises((TargetConflict,ValueError)):
            with obs.observe_fixture(lab,members):
                pytest.fail("unverified member admitted")
        lab.write_fixture(a,b"still available")
    with FixtureVolume() as other, pytest.raises(TargetConflict):
        with obs.observe_fixture(other,(a,)):
            pytest.fail("cross-volume member admitted")


def test_static_pipl_reads_the_same_handle_bytes_and_returns_no_pref_state(lab):
    # Reuse the repository's synthetic, resource-only PE builder. Never load a plugin.
    from test_ae_effect_state import _pe,_pipl
    blob=_pe((16000,1033,_pipl()))
    a=lab.seed(blob)
    with obs.observe_fixture(lab,(a,)) as view:
        r,=view.rows
        view_projection=select(view,r)
        result=view.inspect_static(r,scope=r.scope,host=r.host,revision=r.revision)
        assert result.status == ScanStatus.VERIFIED and len(result.effects)==1
        e,=result.effects
        assert (e.file_identity,e.binary_sha256)==(view_projection.proof.identity,
                                                   hashlib.sha256(blob).hexdigest())
        assert not hasattr(result,"runtime_state") and not hasattr(result,"saved_state")


def test_recheck_refuses_changed_recoverable_metadata_and_does_not_open_another_path(lab):
    a=lab.seed(b"sample")
    with obs.observe_fixture(lab,(a,)) as v:
        r,=v.rows
        actual=lab._w.file_state
        def altered(h):
            state,data=actual(h)
            return replace(state,security="0"*64),data
        with patch.object(lab._w,"file_state",altered), pytest.raises(TargetConflict):
            select(v,r)
        assert select(v,r).proof.sha256==r.digest


def test_w2a_proof_never_requests_bytes_large_inspection_unknown(lab,monkeypatch):
    # A logically large disposable file, not a 64 MiB bytes allocation in Python.
    limit=obs.ae_effect_state.Limits().pe_bytes
    cap=lab.seed(b"tiny fixture")
    with lab._open("live",lab._name(cap),edit=True) as h:
        if lab._w.available(h)<limit+128*1024*1024:
            pytest.skip("insufficient free fixture space")
        lab._w.ok(lab._w.seek(h,limit+1,None,0),"extend fixture")
        lab._w.ok(lab._w.eof(h),"set fixture length")
    def no_bytes(*args):
        pytest.fail("ordinary observation or oversized inspection requested all bytes")
    monkeypatch.setattr(lab._w,"read_verified_bytes",no_bytes)
    with obs.observe_fixture(lab,(cap,)) as v:
        r,=v.rows
        assert select(v,r).proof.size==limit+1
        static=v.inspect_static(r,scope=r.scope,host=r.host,revision=r.revision)
        assert static.status is ScanStatus.UNKNOWN and static.reason=="static_pe_limit"
        assert not static.effects and select(v,r).proof.identity==r.physical.key


def test_w2a_projection_after_restore_and_exact_bounded_read(lab,monkeypatch):
    from ae_plugin_installer.quarantine import FixtureEngine
    from test_ae_effect_state import _pe,_pipl
    data=_pe((16000,1033,_pipl()))
    cap=lab.seed(data)
    with obs.observe_fixture(lab,(cap,)) as v:
        before,=v.rows
        first=select(v,before).proof
    e=FixtureEngine(lab)
    removal=e.plan_remove(cap)
    assert e.apply(removal,actor_sid=lab.sid)=="applied"
    restoration=e.plan_restore(removal)
    assert e.apply(restoration,actor_sid=lab.sid)=="applied"
    calls=[]
    real=lab._w.read_verified_bytes
    def bounded(h,expected,maximum):
        assert maximum == obs.ae_effect_state.Limits().pe_bytes
        same,_=lab._w.file_state(h)
        assert same == expected
        calls.append(h)
        return real(h,expected,maximum)
    monkeypatch.setattr(lab._w,"read_verified_bytes",bounded)
    with obs.observe_fixture(lab,(cap,)) as v:
        r,=v.rows
        assert select(v,r).proof == first and r.generation != before.generation
        assert not calls
        static=v.inspect_static(r,scope=r.scope,host=r.host,revision=r.revision)
        assert static.status is ScanStatus.VERIFIED and len(calls)==1
