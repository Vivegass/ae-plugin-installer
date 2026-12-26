"""Explicit removal impact only. All Adobe-shaped objects are allocator-owned fixtures."""
from dataclasses import replace
from pathlib import Path
import os

import pytest

from ae_plugin_installer import inventory as inv, ui_preview as ui
from ae_plugin_installer import removal_impact as impact
from ae_plugin_installer import native_ae_scope as scope
from test_native_ae_scope import tree

pytestmark=pytest.mark.skipif(os.name!='nt',reason='native fixture requires Windows')


def request(snap,rows,*,kind='artifact',view=1):
    return ui.Request(snap.revision,ui.snapshot_key(snap),view,kind,tuple(ui.subject_id(e) for e in rows))


def test_select_metadata_only_reports_exact_sizes_and_distinct_host_impact(tree,monkeypatch):
    _,host,plug,shared,_,_,_,_,a,b,snap,_=tree
    real=scope._machine_records;events=[]
    def registration():
        events.append('registration')
        return real()
    underlying=scope.r._child
    from contextlib import contextmanager
    @contextmanager
    def track(w,parent,name,**kw):
        assert not name.endswith('Prefs-effects.txt')
        if name.endswith('.aex'): assert not kw.get('data') and not kw.get('listing')
        with underlying(w,parent,name,**kw) as h:yield h
    monkeypatch.setattr(scope,'_machine_records',registration);monkeypatch.setattr(scope.r,'_child',track)
    monkeypatch.setattr(scope.r,'_slice',lambda *args:pytest.fail('must not read AEX/prefs bytes'))
    reader=impact.PreparedImpact(snap)
    assert not events
    rows=[next(e for e in snap.entries if e.location==p) for p in (a,b)]
    req=request(snap,rows);result=reader(req)
    assert events and type(result) is ui.Report and result.matches(req,reader.context) and not result.can_execute
    left,right=result.items
    assert left.included and right.included
    assert str(a.stat().st_size) in left.text and str(b.stat().st_size) in right.text
    assert 'After Effects' in left.text and 'MediaCore' in right.text and 'Premiere Pro' in right.text
    for item in result.items:assert 'не создана' in item.text and 'не подтвержден' in item.text


def test_product_and_cep_explain_limits_without_os_registration(tree,monkeypatch):
    _,_,_,_,_,_,_,_,_,_,snap,_=tree
    base=snap.entries[0];cep=replace(base,kind='cep',relative=Path('TestPanel'))
    snap=replace(snap,entries=(base,cep))
    reader=impact.PreparedImpact(snap)
    monkeypatch.setattr(scope,'_machine_records',lambda:pytest.fail('unneeded registry'))
    for req,expected in [(request(snap,[base],kind='product'),'продукт'),(request(snap,[cep]),'CEP')]:
        result=reader(req)
        assert result.matches(req,reader.context) and not result.items[0].included
        assert expected in result.items[0].text and not result.can_execute


def test_foreign_revision_subject_and_native_registration_rejected(tree,monkeypatch):
    _,_,_,_,_,_,_,_,_,_,snap,_=tree
    row=snap.entries[0];reader=impact.PreparedImpact(snap);req=request(snap,[row])
    monkeypatch.setattr(scope,'_machine_records',lambda:())
    assert reader(replace(req,revision='stale')).blocker
    assert reader(replace(req,selected=('entry-'+'0'*64,))).blocker
    result=reader(req)
    assert result.matches(req,reader.context) and not result.items[0].included
    assert 'регистрац' in result.items[0].text.lower()


def test_replacement_same_bytes_and_incomplete_unrelated_root(tree):
    _,_,_,_,_,_,_,_,a,b,snap,_=tree
    partial=replace(snap,issues=(inv.Issue('unrelated',a.parents[1]),))
    rowa=next(e for e in snap.entries if e.location==a)
    rowb=next(e for e in snap.entries if e.location==b)
    reader=impact.PreparedImpact(partial);req=request(partial,[rowa,rowb])
    tmp=a.with_suffix('.hold')
    a.replace(tmp)
    try:
        a.write_bytes(tmp.read_bytes())
        result=reader(req)
        assert not result.items[0].included and result.items[1].included
        assert 'непол' in result.items[1].text.lower()
    finally:tmp.unlink()


def test_unselected_conflicting_id_and_unknown_root_do_not_prove_file(tree):
    _,host,plug,shared,_,_,_,_,a,_,snap,_=tree
    entry=next(e for e in snap.entries if e.location==a)
    alias=replace(entry,physical_id='fs:1:2')
    fresh=replace(snap,entries=(*snap.entries,alias))
    assert not impact.PreparedImpact(fresh)(request(fresh,[entry])).items[0].included
    forged=replace(entry,root=inv.ScanRoot('ae_plugins',shared,host))
    fake=replace(snap,entries=(forged,),root_reports=(inv.RootReport(forged.root,'scanned'),),
                 resources=(inv.PhysicalResource(forged.physical_id,'file_id',(forged.location,)),))
    result=impact.PreparedImpact(fake)(request(fake,[forged]))
    assert not result.items[0].included and 'кор' in result.items[0].text.lower()


def test_cancel_before_native_access_and_between_directory_components(tree,monkeypatch):
    _,_,plug,_,_,_,_,_,a,_,snap,_=tree
    row=next(e for e in snap.entries if e.location==a)
    reader=impact.PreparedImpact(snap)
    req=request(snap,[row])
    with monkeypatch.context() as m:
        m.setattr(scope,'_machine_records',lambda: pytest.fail('cancelled before lookup'))
        assert reader(req,cancelled=lambda:True).blocker
    # Cancel precisely after opening the first real component; the next one
    # must not be touched. The result is a blocker, never partial information.
    real=scope._Pins.dir
    touched=[]
    def track(self,path):
        assert not touched
        h=real(self,path);touched.append(path);return h
    monkeypatch.setattr(scope._Pins,'dir',track)
    report=reader(req,cancelled=lambda:bool(touched))
    assert touched and report.blocker and not report.items and report.context is None


def test_registration_drift_discards_all_results(tree,monkeypatch):
    _,_,_,_,_,_,_,_,_,_,snap,_=tree
    baseline=scope._machine_records()
    readings=iter([baseline,()])
    monkeypatch.setattr(scope,'_machine_records',lambda:next(readings))
    reader=impact.PreparedImpact(snap)
    report=reader(request(snap,snap.entries))
    assert report.blocker and not report.items and report.context is None


def test_request_and_component_bounds_do_not_query_native_registry(tree,monkeypatch):
    _,_,_,_,_,_,_,_,_,_,snap,_=tree
    monkeypatch.setattr(scope,'_machine_records',lambda:pytest.fail('unknown/too many members'))
    base=snap.entries[0]
    rows=tuple(replace(base,relative=Path(str(i)+'.aex'),physical_id='fs:1:'+str(i+1)) for i in range(65))
    grouped=replace(snap,entries=rows,resources=tuple(inv.PhysicalResource(e.physical_id,'file_id',(e.location,)) for e in rows))
    report=impact.PreparedImpact(grouped)(request(grouped,rows))
    assert report.blocker and not report.items
    far=replace(base,relative=Path(*(['dir']*16+['leaf.aex'])))
    deep=replace(snap,entries=(far,),resources=(inv.PhysicalResource(far.physical_id,'file_id',(far.location,)),))
    reader=impact.PreparedImpact(deep);req=request(deep,[far]);result=reader(req)
    assert result.matches(req,reader.context) and not result.items[0].included


def test_alias_claim_and_partial_root_are_not_verified_metadata(tree,monkeypatch):
    _,_,_,_,_,_,_,_,_,_,snap,_=tree
    a=snap.entries[0]
    claim=replace(a,group=('new label, same physical file',))
    for example in (replace(snap,entries=(*snap.entries,claim)),
                    replace(snap,root_reports=tuple(replace(r,status='partial') if r.root==a.root else r
                                                    for r in snap.root_reports))):
        with monkeypatch.context() as m:
            m.setattr(scope,'_machine_records',lambda:pytest.fail('ambiguous/not fully scanned local root'))
            reader=impact.PreparedImpact(example);req=request(example,[a]);result=reader(req)
            assert result.matches(req,reader.context) and len(result.items)==1 and not result.items[0].included


def test_cancel_before_publication_discards_pinned_row(tree,monkeypatch):
    _,_,_,_,_,_,_,_,_,_,snap,_=tree
    done=[]
    original=impact._Click.current
    def mark(self):
        result=original(self);done.append(True);return result
    monkeypatch.setattr(impact._Click,'current',mark)
    reader=impact.PreparedImpact(snap)
    result=reader(request(snap,snap.entries),cancelled=lambda:bool(done))
    assert done and result.blocker and not result.items



def test_case_only_registration_drift_discards_previous_confirmed_result(tree,monkeypatch):
    _,_,plug,_,_,_,_,_,a,_,snap,_=tree
    row=next(e for e in snap.entries if e.location==a)
    original,=scope._machine_records()
    changed=replace(original,local=plug.with_name('PLUG-INS'))
    assert original==changed and str(original.local)!=str(changed.local)
    responses=iter([(original,),(changed,)])
    monkeypatch.setattr(scope,'_machine_records',lambda:next(responses))
    reader=impact.PreparedImpact(snap)
    result=reader(request(snap,[row]))
    assert result.blocker and not result.items and result.context is None


def test_simultaneous_case_variant_registration_never_confirms_local_root(tree,monkeypatch):
    _,_,plug,_,_,_,_,_,a,_,snap,_=tree
    row=next(e for e in snap.entries if e.location==a)
    canonical,=scope._machine_records()
    conflicting=replace(canonical,local=plug.with_name('PLUG-INS'))
    reader=impact.PreparedImpact(snap);req=request(snap,[row])
    for records in ((canonical,conflicting),(conflicting,canonical)):
        monkeypatch.setattr(scope,'_machine_records',lambda recs=records:recs)
        result=reader(req)
        assert result.matches(req,reader.context)
        assert not any(item.included for item in result.items)

