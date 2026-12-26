"""PI-06 pure preview fixtures. This suite never scans plugin roots or calls a worker."""
from dataclasses import replace as R
from pathlib import Path

import pytest

from ae_plugin_installer import uninstall as u
from ae_plugin_installer.inventory import (
    InventorySnapshot, InventoryEntry, ScanRoot, RootReport, PhysicalResource,
    LogicalEffect, Manifest,
)
from ae_plugin_installer.receipts import BackupRef, FileProof, FileTarget, Scope

SID = 'S-1-5-21-42'
OTHER = 'S-1-5-21-43'
MACHINE = Scope('machine')
DIGEST = 'a' * 64
VERSION = u.Revisions('scan-1', 'receipt-3', 'filter-4', 'facts-9')
EFFECT = LogicalEffect('universe.shine', 'unknown', 'AE26', SID, ('fixture',))


def sample(target, kind, fid, scope=MACHINE):
    parents = ('vol:root',) + tuple(f'vol:parent-{n}' for n in range(len(target.relative.split('/'))-1))
    proof = FileProof(DIGEST, 23, fid) if kind == 'file' else None
    return u.Witness(target, scope, parents, 'gen1', kind, fid, proof, 1, True, True, True, False)


def asset(target, fid, kind='file', scope=MACHINE):
    state = sample(target, kind, fid, scope)
    copy = u.CopyProof(target, scope, state.generation, state.proof,
                       BackupRef('copy-'+fid.replace(':','-'), DIGEST, 23, True), True,'remove','removal-step') if kind=='file' else None
    return u.Asset(state, state, copy)


def world(tmp_path):
    root = ScanRoot('mediacore', tmp_path/'MediaCore')
    bind = u.RootBinding('mc', root, MACHINE, 'vol:root')
    t = FileTarget('mc','Maxon/Universe/shine.aex')
    a = asset(t,'fs:1:01')
    p = u.Product('uni','Maxon Universe',MACHINE,'vendor-context-1')
    map_at_catalog_time = u.EffectBinding(t,MACHINE,a.before.generation,a.before.proof,VERSION.inventory,(EFFECT,))
    c = u.Candidate('shine','mc',a,'aex','third_party','independent',('AE','Premiere'),'uni',
                    effect_binding=map_at_catalog_time)
    entry = InventoryEntry(root, Path(t.relative),'aex',a.before.identity,'file_id',('Red Giant','Universe'),
                           'fixture',effects=(EFFECT,),effects_complete=True,product_id='uni')
    inv = InventorySnapshot(VERSION.inventory,(),(RootReport(root,'scanned'),),(entry,),
                            (PhysicalResource(a.before.identity,'file_id',(entry.location,)),),(),False)
    return inv, u.Facts(VERSION,(bind,),(c,),(p,),SID,frozenset(('shine','uni')))


def view(inv, facts, *intents, visible=None, rev=VERSION, sid=SID):
    def from_view(kind, subject):
        c=next((row for row in facts.candidates if row.id==subject),None)
        copy=(c.restoration.copy if c and kind=='restore' and c.restoration else
              c.managed.baseline_copy if c and kind=='managed' and c.managed else None)
        history=u.HistoryChoice(copy.bound_step,copy.generation,copy.ref.id,copy.source) if copy else None
        return u.Intent(kind,subject,history)
    choices = tuple(from_view(k,i) for k,i in (intents or (('artifact','shine'),)))
    return u.preview(inv, facts, u.Selection(rev, choices, frozenset(c.subject for c in choices)
                                            if visible is None else frozenset(visible)),actor_sid=sid)


def changed(facts, **kwargs):
    return R(facts,candidates=(R(facts.candidates[0],**kwargs),))


def test_universe_one_aex_and_product_are_separate_routes(tmp_path):
    inv, f=world(tmp_path)
    plan=view(inv,f)
    assert not plan.blockers and not plan.can_execute
    row,=plan.rows
    assert row.route=='quarantine_file' and row.subject=='shine'
    assert row.targets==(FileTarget('mc','Maxon/Universe/shine.aex'),)
    assert row.hosts==('AE','Premiere') and row.effects==(EFFECT.match_name,)
    assert {'missing_effect','vendor_repair','product_remains'} <= set(row.warnings)
    assert view(inv,f,('product','uni')).rows[0].route=='windows_apps'
    assert view(inv,f,('artifact','shine'),('product','uni')).blockers
    assert not view(inv,f,('artifact','shine'),('product','uni')).rows


@pytest.mark.parametrize('field,value,why',[
    ('classification','adobe','protected_or_unclassified'),
    ('classification','unknown','protected_or_unclassified'),
    ('dependency','shared','dependency_not_independent'),
    ('dependency','unknown','dependency_not_independent'),
    ('hosts',(),'host_coverage_unknown'),
])
def test_component_fail_closed(tmp_path,field,value,why):
    inv,f=world(tmp_path)
    result=view(inv,changed(f,**{field:value}))
    assert result.excluded[0].reason==why and not result.rows


@pytest.mark.parametrize('mutator',[
    lambda s:R(s,identity='different'),
    lambda s:R(s,generation='new'),
    lambda s:R(s,parents=('vol:root','other','parent')),
    lambda s:R(s,reparse_free=False),
    lambda s:R(s,local_ntfs=False),
    lambda s:R(s,acl_verified=False),
    lambda s:R(s,delete_pending=True),
    lambda s:R(s,links=2),
    lambda s:R(s,scope=Scope('user',OTHER)),
    lambda s:R(s,proof=FileProof('b'*64,23,s.identity)),
])
def test_observation_changed_or_unsafe(tmp_path,mutator):
    inv,f=world(tmp_path); a=f.candidates[0].artifact
    assert not view(inv,changed(f,artifact=R(a,current=mutator(a.current)))).rows
    # Even identical fixtures for both sides cannot certify an unsafe object.
    s=R(a.current,links=2)
    assert not view(inv,changed(f,artifact=R(a,before=s,current=s))).rows


def test_backup_requires_exact_preimage_and_protected_recovery(tmp_path):
    inv,f=world(tmp_path); a=f.candidates[0].artifact; b=a.backup
    for copy in (None,R(b,recoverable=False),R(b,generation='previous'),
                 R(b,target=FileTarget('mc','Other/shine.aex')),
                 R(b,source=FileProof(DIGEST,23,'other')),
                 R(b,ref=BackupRef('id2','b'*64,23,True))):
        assert not view(inv,changed(f,artifact=R(a,backup=copy))).rows


def test_revisions_and_visibility(tmp_path):
    inv,f=world(tmp_path)
    for rev in (R(VERSION,selection='new'),R(VERSION,receipts='old'),R(VERSION,evidence='stale')):
        assert view(inv,f,rev=rev).blockers
    assert view(R(inv,revision='new'),f).blockers
    assert view(R(inv,cancelled=True),f).blockers
    assert view(inv,f,visible={'unrelated'}).blockers
    assert len(view(inv,f,('artifact','shine'),('artifact','shine')).rows)==1
    with pytest.raises(ValueError):
        u.Intent('artifact', 'C:/arbitrary/target.aex')


def test_ambiguous_identity_scope_or_mapping(tmp_path):
    inv,f=world(tmp_path); ent=inv.entries[0]
    for broken in (R(inv,entries=(R(ent,identity_kind='path_only'),)),
                   R(inv,entries=(R(ent,effects_complete=False),)),
                   R(inv,entries=(ent,R(ent,relative=Path('elsewhere.aex')))),
                   R(inv,resources=(R(inv.resources[0],locations=(ent.location,ent.location.parent/'other.aex')),))):
        assert not view(broken,f).rows
    assert not view(inv,R(f,roots=(R(f.roots[0],physical_root='unrelated'),))).rows
    assert not view(inv,changed(f,category='aex',root_id='other')).rows
    assert not view(inv,f,sid='bad').rows


def test_managed_receipt_and_undo_have_separate_preconditions(tmp_path):
    inv,f=world(tmp_path); a=f.candidates[0].artifact
    ledger=u.Managed('pi-install',a.before.target,MACHINE,8,a.before.proof,None,None,('pi-install',),True)
    cf=changed(f,managed=ledger)
    assert view(inv,cf,('managed','shine')).rows[0].route=='reverse_created'
    assert not view(inv,cf).rows
    assert not view(inv,changed(cf,managed=R(ledger,owners=('pi-install','other'))),('managed','shine')).rows
    orig=FileProof('b'*64,9,'historical')
    base=u.CopyProof(a.before.target,MACHINE,'baseline1',orig,BackupRef('old','b'*64,9,True),True,'replace','first-install-step')
    replacement=R(ledger,baseline=orig,baseline_copy=base,operation='replace',baseline_copy_id='old',baseline_generation='baseline1',baseline_step='first-install-step')
    assert view(inv,changed(f,managed=replacement),('managed','shine')).rows[0].route=='restore_baseline'
    assert not view(inv,changed(f,managed=R(replacement,baseline_generation='wrong')),('managed','shine')).rows
    assert not view(inv,changed(f,managed=R(replacement,baseline_copy=None)),('managed','shine')).rows
    assert not view(inv,changed(f,managed=R(replacement,baseline=a.before.proof)),('managed','shine')).rows


def test_restore_on_vacant_destination_only(tmp_path):
    inv,f=world(tmp_path); old=f.candidates[0].artifact
    vacant=sample(old.before.target,'vacant',None)
    origin=u.RestoreRecord(old.before.target,MACHINE,old.before.generation,old.before.proof,old.backup,'removal-step',vacant.parents,vacant.generation)
    missing=R(inv,entries=(),resources=())
    cf=changed(f,artifact=u.Asset(vacant,vacant,None),restoration=origin)
    assert view(missing,cf,('restore','shine')).rows[0].route=='restore_vacant'
    assert not view(inv,cf,('restore','shine')).rows
    assert not view(missing,changed(cf,artifact=old),('restore','shine')).rows
    assert not view(missing,changed(cf,restoration=R(origin,generation='old')),('restore','shine')).rows


def test_cep_exact_member_set_and_cross_scope(tmp_path):
    scope=Scope('user',SID); root=ScanRoot('cep_user',tmp_path/'CEP',sid=SID)
    parent=asset(FileTarget('cep','org.panel'),'fs:2:01','directory',scope)
    leaf=asset(FileTarget('cep','org.panel/CSXS/manifest.xml'),'fs:2:02',scope=scope)
    pkg=u.Candidate('panel','cep',parent,'cep','third_party','independent',('AEFT',),
                    members=(),members_complete=True)
    m=Manifest('org.panel','1','7',('AEFT',))
    ent=InventoryEntry(root,Path('org.panel'),'cep','fs:2:01','file_id',(),None,manifest=m)
    inv=InventorySnapshot(VERSION.inventory,(),(RootReport(root,'scanned'),),(ent,),
                          (PhysicalResource('fs:2:01','file_id',(ent.location,)),),(),False)
    f=u.Facts(VERSION,(u.RootBinding('cep',root,scope,'vol:root'),),(pkg,),(),SID,frozenset(('panel',)))
    # Directory's verified identity must be the prefix of every member's parent chain.
    leaf_state=R(leaf.current,parents=('vol:root','fs:2:01','vol:CSXS'))
    leaf=R(leaf,before=leaf_state,current=leaf_state)
    member=u.PackageMember(leaf,'org.panel','private_to_bundle','verified_distribution')
    f=changed(f,members=(member,))
    v=lambda facts:view(inv,facts,('artifact','panel'))
    assert v(f).rows[0].targets==(leaf_state.target,)
    assert not v(changed(f,members_complete=False)).rows
    assert not v(changed(f,members=(member,member))).rows
    assert not v(changed(f,members=())).rows
    foreign=asset(FileTarget('cep','other/CSXS/manifest.xml'),'fs:9:1',scope=scope)
    assert not v(changed(f,members=(R(member,asset=foreign),))).rows
    for bad in (R(member,ownership='shared'),R(member,source='txt'),R(member,bundle_id='other')):
        assert not v(changed(f,members=(bad,))).rows
    assert not view(inv,f,('artifact','panel'),sid=OTHER).rows
    assert not view(R(inv,entries=(R(ent,manifest=None),)),f,('artifact','panel')).rows

def test_view_context_is_independent_of_caller_claims(tmp_path):
    inv,f=world(tmp_path)
    assert view(inv,R(f,visible_subjects=frozenset({'uni'}))).blockers
    assert view(inv,f,sid=OTHER).blockers
    plan=view(inv,f)
    assert plan.actor_sid==SID and plan.intents==(u.Intent('artifact','shine'),)
    forged=R(f.candidates[0], id='alias', classification='adobe')
    assert not view(inv,R(f,candidates=f.candidates+(forged,))).rows


def test_managed_script_requires_matching_applied_receipt(tmp_path):
    inv,f=world(tmp_path)
    root=ScanRoot('scripts',tmp_path/'Scripts')
    t=FileTarget('sc','demo.jsx')
    a=asset(t,'fs:1:555')
    rec=u.Managed('pi',t,MACHINE,1,a.before.proof,None,None,('pi',),True)
    pkg=u.Candidate('script','sc',a,'jsx','third_party','independent',('AE',),managed=rec)
    e=InventoryEntry(root,Path('demo.jsx'),'jsx','fs:1:555','file_id',(),None)
    snap=R(inv,entries=(e,),resources=(PhysicalResource(e.physical_id,'file_id',(e.location,)),),
           root_reports=(RootReport(root,'scanned'),))
    facts=R(f,roots=(u.RootBinding('sc',root,MACHINE,'vol:root'),),candidates=(pkg,),
            visible_subjects=frozenset(('script',)))
    assert view(snap,facts,('managed','script')).rows[0].route=='reverse_created'
    assert not view(snap,facts,('artifact','script')).rows
    assert not view(snap,changed(facts,managed=None),('managed','script')).rows


def test_shared_router_requires_single_target_and_rejects_reserved_name(tmp_path):
    inv,f=world(tmp_path)
    r=view(inv,f,('artifact','shine'),('managed','shine'))
    assert r.blockers and not r.rows
    a=f.candidates[0].artifact
    bad=FileTarget('mc','CON.aex')
    s=R(a.current,target=bad,parents=('vol:root',))
    assert not view(inv,changed(f,artifact=u.Asset(s,s,R(a.backup,target=bad)))).rows

@pytest.fixture(autouse=True)
def fixture_drive(monkeypatch):
    # Constructing ScanRoot normally inspects the DOS drive mapping. These are synthetic roots.
    from ae_plugin_installer import inventory
    monkeypatch.setattr(inventory,'_windows_local_drive',lambda drive: True)


def test_real_pi02_projection_feeds_managed_fixture_without_live_handles(tmp_path):
    from ae_plugin_installer.receipts import ReceiptStore
    inv,f=world(tmp_path); a=f.candidates[0].artifact; st=a.before
    with ReceiptStore.open_fixture(tmp_path/'fixture.db',MACHINE) as db:
        db.begin_run('install1','pi1','fixture','install',SID)
        db.prepare_step('install1','s1',st.target,'create',None,R(st.proof,identity=None),ownership='claim')
        db.finalize_step('s1','ok','applied',st.proof,expected_revision=0)
        assert db.finish_run('install1')=='applied'
        resource=db.resource(st.target)
        rec=u.Managed('pi1',st.target,MACHINE,1,resource['current'],resource['baseline'],None,
                      tuple(resource['owners']),True)
        before=db.history()
        assert view(inv,changed(f,managed=rec),('managed','shine')).rows[0].route=='reverse_created'
        assert db.history()==before


@pytest.mark.parametrize('pair', [('shine','uni-alt'),('uni','uni-alt')])
def test_product_alias_routes_use_confirmed_context_not_display_id(tmp_path,pair):
    inv,f=world(tmp_path)
    alias=R(f.products[0],id='uni-alt',label='Other label')
    f=R(f,products=f.products+(alias,),visible_subjects=f.visible_subjects|{'uni-alt'})
    if pair[0]=='shine':
        plan=view(inv,f,('artifact',pair[0]),('product',pair[1]))
        assert plan.blockers == ('choose_component_or_product',) and not plan.rows
    else:
        plan=view(inv,f,('product',pair[0]),('product',pair[1]))
        assert not plan.blockers and len(plan.rows)==1


def test_equal_labels_do_not_merge_distinct_registration_context_or_scope(tmp_path):
    inv,f=world(tmp_path)
    p=f.products[0]
    for alias in (R(p,id='alt',registration_context='separate'), R(p,id='alt',scope=Scope('user',SID))):
        current=R(f,products=(p,alias),visible_subjects=f.visible_subjects|{'alt'})
        assert len(view(inv,current,('product','uni'),('product','alt')).rows)==2
        assert len(view(inv,current,('artifact','shine'),('product','alt')).rows)==2


@pytest.mark.parametrize('change',['digest','size','generation'])
def test_inplace_replacement_cannot_reuse_old_effect_catalog(tmp_path,change):
    inv,f=world(tmp_path); a=f.candidates[0].artifact; old=a.before
    # Before and current agree with each other; even backup was re-observed.
    # Only the independent snapshot of the effect-catalog binding is old.
    digest='b'*64 if change=='digest' else old.proof.sha256
    size=25 if change=='size' else old.proof.size
    st=R(old,proof=FileProof(digest,size,old.identity),generation='new-gen' if change=='generation' else old.generation)
    bak=R(a.backup,source=st.proof,ref=R(a.backup.ref,sha256=digest,size=size),generation=st.generation)
    stale=changed(f,artifact=u.Asset(st,st,bak))
    plan=view(inv,stale)
    assert not plan.rows and plan.excluded[0].reason=='effect_binding_stale'


@pytest.mark.parametrize('source',['entries','resources','both'])
def test_conflicting_file_ids_at_same_locator_deny_even_one_selected(tmp_path,source):
    inv,f=world(tmp_path); e=inv.entries[0]; second='fs:1:02'
    more_entries=(R(e,physical_id=second),) if source in ('entries','both') else ()
    more_resources=(PhysicalResource(second,'file_id',(e.location,)),) if source in ('resources','both') else ()
    conflicting=R(inv,entries=inv.entries+more_entries,resources=inv.resources+more_resources)
    result=view(conflicting,f)
    assert not result.rows and (result.excluded[0].reason=='conflicting_locator_identity' or result.blockers)

def test_unbound_changed_or_foreign_effect_map_is_not_a_complete_list(tmp_path):
    inv,f=world(tmp_path); b=f.candidates[0].effect_binding
    for bad in (None,R(b,inventory_revision='old'),R(b,scope=Scope('user',OTHER)),
                R(b,effects=(R(EFFECT,match_name='universe.other'),)),
                R(b,target=FileTarget('mc','elsewhere.aex'))):
        assert view(inv,changed(f,effect_binding=bad)).excluded[0].reason=='effect_binding_stale'


def test_inventory_and_candidate_may_use_different_product_aliases(tmp_path):
    inv,f=world(tmp_path)
    alias=R(f.products[0],id='uni-alt')
    f=R(f,products=f.products+(alias,),visible_subjects=f.visible_subjects|{'uni-alt'})
    inv=R(inv,entries=(R(inv.entries[0],product_id='uni-alt'),))
    assert view(inv,f).rows[0].route=='quarantine_file'
    assert view(inv,f,('artifact','shine'),('product','uni-alt')).blockers

def test_different_quarantine_and_baseline_histories_cannot_have_identical_preview(tmp_path):
    inv,f=world(tmp_path); a=f.candidates[0].artifact; st=a.before
    vacant=sample(st.target,'vacant',None)
    missing=R(inv,entries=(),resources=())
    def restored(step,gen,ref):
        cp=R(a.backup,generation=gen,bound_step=step,ref=R(a.backup.ref,id=ref))
        rec=u.RestoreRecord(st.target,MACHINE,gen,st.proof,cp,step,vacant.parents,vacant.generation)
        fx=changed(f,artifact=u.Asset(vacant,vacant,None),restoration=rec)
        return view(missing,fx,('restore','shine'))
    first=restored('step-one','gen-1','copy-a'); second=restored('step-two','gen-2','copy-b')
    assert first.rows and second.rows and first != second
    assert first.intents!=second.intents and first.rows[0].history!=second.rows[0].history

    def replaced(step,gen,ref):
        orig=FileProof('b'*64,11,'previous-file')
        cp=u.CopyProof(st.target,MACHINE,gen,orig,BackupRef(ref,'b'*64,11,True),True,'replace',step)
        m=u.Managed('managed',st.target,MACHINE,0,st.proof,orig,cp,('managed',),True,
                    'replace',ref,gen,step)
        return view(inv,changed(f,managed=m),('managed','shine'))
    first=replaced('step-one','gen-1','copy-a'); second=replaced('step-two','gen-2','copy-b')
    assert first.rows and second.rows and first != second

def test_stale_or_missing_history_choice_rejected_on_same_target(tmp_path):
    inv,f=world(tmp_path); a=f.candidates[0].artifact; st=a.before
    vacant=sample(st.target,'vacant',None)
    origin=u.RestoreRecord(st.target,MACHINE,st.generation,st.proof,a.backup,
                           a.backup.bound_step,vacant.parents,vacant.generation)
    fx=changed(f,artifact=u.Asset(vacant,vacant,None),restoration=origin)
    snap=R(inv,entries=(),resources=())
    valid=u.HistoryChoice(origin.removal_step,origin.generation,origin.copy.ref.id,origin.removed)
    for bad in (None,R(valid,step='different'),R(valid,generation='next'),
                R(valid,copy_id='another'),R(valid,source=R(valid.source,identity='other'))):
        selected=u.Selection(VERSION,(u.Intent('restore','shine',bad),),frozenset({'shine'}))
        plan=u.preview(snap,fx,selected,actor_sid=SID)
        assert not plan.rows and plan.excluded
