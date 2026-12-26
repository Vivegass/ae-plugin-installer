"""E3 uses a new synthetic NTFS host; never probes real registrations, profiles or processes."""
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
import os

import pytest

from ae_plugin_installer import ae_effect_display as d, ae_effect_native_write as w3
from ae_plugin_installer import inventory as inv, native_ae_scope as w0, ui_preview
from test_ae_effect_state import _pe, _pipl
from test_native_ae_scope import tree

pytestmark=pytest.mark.skipif(os.name!="nt",reason="native W0c NTFS fixture")
V=525824
PAIRS={"Borders.aex":"BCC_BORDERS","Blur Dissolve.aex":"BCC_BLURDISSOLVE","Camera Shake.aex":"BCC_CAMERASHAKE"}
def profile(name,value=b"00"):
    return b'\xef\xbb\xbf; preserved\r\n["Other 42"]\n"isEnabled" = 00\n["'+name.encode()+b" 525824"+b'"]\r\n\t"isEnabled" = '+value+b'\r\n"isMultithreadEnabled" = 01\n'


@contextmanager
def specimen(tree,monkeypatch,leaf="Borders.aex",match=None,pe=None,prefs=None):
    v,host,plug,shared,_,_,pf,_,*_=tree
    name=match or PAIRS.get(leaf,"UNPROVEN")
    panel=shared/"BorisFX"/"Continuum"/leaf
    panel.parent.mkdir(parents=True)
    data=profile(name) if prefs is None else prefs
    pf.write_bytes(data); panel.write_bytes(_pe((16000,1033,_pipl(name,V))) if pe is None else pe)
    try:
        index=inv.scan(inv.collect_roots((host,),mediacore=shared))
        row=next(e for e in index.entries if e.location==panel)
        sid=ui_preview.subject_id(row)
        req=d.DisplayRequest(w0.registered_host_id(host),index.revision,"one", (sid,),(sid,))
        monkeypatch.setattr(w3,"_toolhelp_snapshot",lambda:w3.ProcessTable(((98,"test.exe"),),True))
        yield index,req,data,pf
    finally:
        panel.unlink(missing_ok=True); panel.parent.rmdir();panel.parent.parent.rmdir()


@pytest.mark.parametrize("filename",list(PAIRS))
def test_three_observed_bcc_only_with_native_scope(tree,monkeypatch,filename):
    from ae_plugin_installer import saved_effect_key_preview as e
    with specimen(tree,monkeypatch,filename) as (index,req,data,pref):
        out=e.preview_registered_key(index,req,enabled=True)
        assert out.status=="projected_one_byte" and not out.can_execute
        assert out.key==PAIRS[filename]+" 525824" and out.observed_enabled is False and out.desired_enabled
        assert out.before_digest==sha256(data).hexdigest()
        expected=data.replace(b'\t"isEnabled" = 00',b'\t"isEnabled" = 01')
        assert out.after_digest==sha256(expected).hexdigest() and out.changed_bytes==1
        assert out.build=="26.3.2.17" and out.runtime=="not_observed" and out.shared_impact
        assert out.key in out.confirmation_text and "Все" in out.confirmation_text
        assert "profile_qa_and_native_writer_required" in out.blockers
        assert pref.read_bytes()==data


def test_over_512_rows_prm_are_not_an_e1_map(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_preview as e
    with specimen(tree,monkeypatch) as (index,req,data,pref):
        baseline=next(x for x in index.entries if x.relative.name=="Other.aex")
        extra=tuple(replace(baseline,kind="other",relative=baseline.relative.with_name(f"x{n}.prm"))
                    for n in range(520))
        index=replace(index,entries=index.entries+extra)
        out=e.preview_registered_key(index,req,enabled=False)
        assert out.status=="no_change" and out.changed_bytes==0
        assert out.shared_impact and not out.can_execute and out.before_digest==out.after_digest


@pytest.mark.parametrize("bad",[
    profile("OTHER"), profile("BCC_BORDERS")+profile("BCC_BORDERS")[3:],
    profile("bcc_borders"), profile("BCC_BORDERS",b"10"),
    profile("BCC_BORDERS").replace(b'"isEnabled" = 00\r\n',b'"isEnabled" = 00\r\n"isEnabled" = 01\r\n'),
])
def test_no_missing_duplicate_or_ambiguous_saved_key(tree,monkeypatch,bad):
    from ae_plugin_installer import saved_effect_key_preview as e
    with specimen(tree,monkeypatch,prefs=bad) as (idx,q,_,pf):
        r=e.preview_registered_key(idx,q,enabled=True)
        assert r.status=="unavailable" and not r.before_digest and not r.can_execute and pf.read_bytes()==bad


@pytest.mark.parametrize("spec",[
    {"leaf":"Camera Shake Dissolve.aex","match":"BCC_CAMERASHAKEDISSOLVE"},
    {"pe":_pe((16000,1033,_pipl("BCC_BORDERS",2)))},
    {"pe":_pe((16000,1033,_pipl("BCC_CAMERASHAKE",V)))},
    {"pe":_pe((16000,1033,_pipl("BCC_BORDERS",V)),(16001,1033,_pipl("BCC_BORDERS",V)))},
    {"pe":_pe((16000,1049,_pipl("BCC_BORDERS",V)))},
])
def test_known_product_filename_insufficient(tree,monkeypatch,spec):
    from ae_plugin_installer import saved_effect_key_preview as e
    with specimen(tree,monkeypatch,**spec) as (idx,q,data,pf):
        out=e.preview_registered_key(idx,q,enabled=False)
        assert out.status=="unavailable" and not out.can_execute


@pytest.mark.parametrize("table,expected",[
    (w3.ProcessTable(((2,"AfterFX.exe"),),True),"known_ae_process_seen"),
    (w3.ProcessTable((),False),"process_snapshot_unknown"),
])
def test_w3_snapshot_is_blocker_not_permission(tree,monkeypatch,table,expected):
    from ae_plugin_installer import saved_effect_key_preview as e
    with specimen(tree,monkeypatch) as (idx,q,data,pf):
        monkeypatch.setattr(w3,"_toolhelp_snapshot",lambda:table)
        o=e.preview_registered_key(idx,q,enabled=True)
        assert expected in o.blockers and o.status=="projected_one_byte" and not o.can_execute


def test_stale_registration_during_reads_has_no_projection(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_preview as e
    with specimen(tree,monkeypatch) as (idx,q,data,pf):
        original=w0.r._slice
        def drift(*a):
            r=original(*a)
            monkeypatch.setattr(w0,"_machine_records",lambda: ())
            return r
        monkeypatch.setattr(w0.r,"_slice",drift)
        out=e.preview_registered_key(idx,q,enabled=True)
        assert out.status=="unavailable" and not out.before_digest and pf.read_bytes()==data


def test_unsupported_selection_does_not_read(tree,monkeypatch):
    from ae_plugin_installer import saved_effect_key_preview as e
    with specimen(tree,monkeypatch) as (idx,q,data,pf):
        monkeypatch.setattr(w0.r,"_slice",lambda *a:pytest.fail("unselected source read"))
        for bad in (replace(q,subject_ids=()),replace(q,subject_ids=q.subject_ids+("second",)),
                    replace(q,inventory_revision="other")):
            assert e.preview_registered_key(idx,bad,enabled=True).status=="unavailable"
        assert e.preview_registered_key(idx,q,enabled=1).status=="unavailable"
