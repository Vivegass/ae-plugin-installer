"""PI-08 foundation: fake registered instances only. No Windows calls."""
from dataclasses import replace
import pytest

from ae_plugin_installer.uninstall import Intent, Revisions, Selection
from ae_plugin_installer.vendor import (
    MsiInstance, ProductRecord, ArpRow, Mark, Leaf, Snapshot, Choice,
    Route, Status, Binding, prepare, authorize, reconcile, preview_remainders,
)

SID = 'S-1-5-21-10-20-30-1001'
OTHER = 'S-1-5-21-10-20-30-1002'
CODE = '{12345678-CAFE-4111-8555-123456789012}'
KEY = MsiInstance(CODE, 'machine', None)
REV = Revisions('inv1','receipts1','sel1','evidence1')
AEX = Mark('aex-1','file-1','content-1')
PACK = ProductRecord('pi-rg',KEY,'Red Giant','2025','installed',
                     frozenset({'Universe','MagicBullet'}),frozenset({'AE','Premiere'}),True)
PART = Leaf(AEX,'aex','payload','receipt',frozenset({KEY}),PACK.version)
S = Snapshot(1,'epoch1',REV,SID,True,(PACK,),(),(PART,),frozenset({PACK.id}))
SEL = Selection(REV,(Intent('product',PACK.id),),frozenset({PACK.id}))
WHOLE = Choice(PACK.members,PACK.hosts)
def plan(s=S, sel=SEL, choice=WHOLE):
    return prepare(sel,choice,s,actor_sid=SID)
def auth(s=S,sel=SEL,choice=WHOLE):
    return authorize(plan(s,sel,choice),sel,choice,s,actor_sid=SID,confirmed=True)
def later(**kw):
    d=dict(seq=2,revisions=replace(REV,inventory='inv2',evidence='ev2'),products=())
    return replace(S,**(d|kw))
def arp(view, key=KEY):
    return ArpRow('HKLM',None,view,'RegistryLeaf1',key)

def test_canonical_identity_and_duplicate_views():
    assert MsiInstance(CODE.lower(),'machine',None)==KEY
    for args in [(CODE,'machine',SID),(CODE,'unmanaged',None),('random','machine',None),
                 (CODE,'managed','S-1-1-z'),(CODE,'system',None)]:
        with pytest.raises(ValueError): MsiInstance(*args)
    snap=replace(S,products=(PACK,PACK),arp=(arp('32'),arp('64')))
    assert plan(snap).route==Route.MSI
    assert auth(snap).identity==KEY
    assert auth(snap).actor_sid==SID

@pytest.mark.parametrize('bad',[Choice(frozenset({'Universe'}),PACK.hosts),
                               Choice(PACK.members,frozenset({'AE'}))])
def test_universe_is_not_red_giant(bad):
    p=plan(choice=bad)
    assert p.route==Route.SETTINGS and p.identity is None
    assert auth(choice=bad) is None
    assert auth(choice=WHOLE) is not None
    assert plan(replace(S,products=(replace(PACK,complete=False),))).route!=Route.MSI

def test_two_separate_choices_and_stale():
    p=plan()
    assert p.route==Route.MSI
    assert authorize(p,SEL,WHOLE,S,actor_sid=SID,confirmed=False) is None
    for changed in [replace(S,seq=2),replace(S,actor_sid=OTHER),replace(S,epoch='epoch2'),
                    replace(S,products=(replace(PACK,version='2026'),)),
                    replace(S,visible=frozenset()),replace(S,complete=False)]:
        assert authorize(p,SEL,WHOLE,changed,actor_sid=SID,confirmed=True) is None
    for sel in [replace(SEL,intents=(Intent('artifact','aex-1'),)),
                replace(SEL,intents=(Intent('product',PACK.id),)*2),
                replace(SEL,visible=frozenset()),
                replace(SEL,revisions=replace(REV,selection='other'))]:
        assert plan(sel=sel).route==Route.BLOCKED

@pytest.mark.parametrize('label',['Deep Glow','Sapphire','FilmConvert'])
def test_names_arp_and_foreign_context_do_not_authenticate(label):
    one=replace(PACK,name=label)
    foreign=MsiInstance(CODE,'unmanaged',OTHER)
    two=replace(one,id='other',identity=foreign)
    assert plan(replace(S,products=(one,two))).route==Route.SETTINGS
    assert plan(replace(S,products=(one,replace(one,version='2026')))).route==Route.SETTINGS
    assert plan(replace(S,products=(replace(one,identity=None),),arp=(arp('64'),))).route==Route.SETTINGS
    assert plan(replace(S,products=(replace(one,state='advertised'),))).route==Route.SETTINGS
    assert plan(replace(S,products=(replace(one,identity=foreign),))).route==Route.SETTINGS

def test_typed_file_bridge_is_exclusive_current_same_product():
    bind=Binding(AEX,KEY,PACK.version)
    choice=replace(WHOLE,from_file=bind)
    assert plan(choice=choice).route==Route.MSI
    bad_leaf=[replace(PART,role='shared'),replace(PART,source='filename'),
              replace(PART,owners=frozenset()),replace(PART,mark=replace(AEX,physical='another')),
              replace(PART,owners=frozenset({KEY,MsiInstance(CODE,'unmanaged',OTHER)}))]
    for item in bad_leaf:
        assert plan(replace(S,leaves=(item,)),choice=choice).route!=Route.MSI
    assert plan(choice=replace(WHOLE,from_file=replace(bind,version='old'))).route!=Route.MSI

def test_arp_conflicting_binding_and_no_executable_field():
    other=MsiInstance('{AA345678-CAFE-4111-8555-123456789012}','machine',None)
    assert plan(replace(S,arp=(arp('64'),arp('64',other)))).route!=Route.MSI
    with pytest.raises(TypeError): ArpRow('HKLM',None,'64','reg',KEY,uninstall_string='external')
    assert plan(replace(S,products=(replace(PACK,manager='maxon',identity=None),))).route==Route.MANAGER

@pytest.mark.parametrize(('rc','expected'),[(1602,Status.CANCELLED),(1603,Status.ERROR),
                         (1618,Status.ERROR),(3010,Status.REBOOT_PENDING),
                         (1641,Status.REBOOT_PENDING),(1605,Status.NOT_VERIFIED),
                         (None,Status.NOT_VERIFIED),(0,Status.REMOVED)])
def test_exit_is_not_deletion(rc,expected):
    a=auth(); assert reconcile(a,rc,later())==expected
    if expected!=Status.REMOVED: assert preview_remainders(a,rc,later())==()
    assert reconcile(a,0,later(products=(PACK,)))==Status.NOT_VERIFIED

def test_freshness_coverage_and_no_conflicting_registration():
    a=auth()
    for after in [None,later(seq=1),later(epoch='another'),later(complete=False),
                  later(actor_sid=OTHER),later(revisions=REV),
                  later(products=(replace(PACK,state='unknown'),)),later(arp=(arp('64'),)),
                  later(products=(replace(PACK,identity=None),))]:
        assert reconcile(a,0,after)==Status.NOT_VERIFIED
        assert preview_remainders(a,0,after)==()

def test_partial_whole_and_repair_never_adopt_new_generation():
    other=MsiInstance('{AA345678-CAFE-4111-8555-123456789012}','machine',None)
    new=replace(PART,mark=replace(AEX,physical='repair',generation='new'))
    other_leaf=replace(PART,mark=Mark('sibling','sibling-id','content'),owners=frozenset({other}))
    post=later(leaves=(PART,other_leaf))
    a=auth()
    assert reconcile(a,0,post)==Status.REMOVED
    assert preview_remainders(a,0,post)==(AEX,)
    assert preview_remainders(a,0,later(leaves=(new,)))==()
    assert preview_remainders(a,0,later(leaves=()))==()
    assert preview_remainders(auth(replace(S,leaves=())),0,post)==()
    for changed in [replace(PART,role='license'),replace(PART,role='backend'),
                    replace(PART,role='shared'),replace(PART,source='history'),
                    replace(PART,kind='reg'),replace(PART,owners=frozenset({other})),
                    replace(PART,owners=frozenset({KEY,other}))]:
        assert preview_remainders(a,0,later(leaves=(changed,)))==()
    assert preview_remainders(a,0,later(leaves=(PART,replace(PART,mark=replace(AEX,id='alias')))))==()

def test_version_and_kind_are_bound_to_actual_leaf_witness():
    b=replace(WHOLE,from_file=Binding(AEX,KEY,PACK.version))
    wrong=replace(PART,version='2024')
    assert plan(replace(S,leaves=(wrong,)),choice=b).route!=Route.MSI
    assert preview_remainders(auth(),0,later(leaves=(wrong,)))==()
    assert preview_remainders(auth(),0,later(leaves=(replace(PART,kind='cep_leaf'),)))==()

def test_conflicting_unattributed_snapshot_is_not_a_valid_ticket():
    a=auth()
    mismatched=replace(a,before=replace(S,products=()))
    assert reconcile(mismatched,0,later())==Status.NOT_VERIFIED
    assert preview_remainders(mismatched,0,later())==()

def test_reboot_requires_fresh_verified_post_boot_and_no_replay():
    a=auth(replace(S,boot='boot1'))
    assert reconcile(a,3010,later(boot='boot1'))==Status.REBOOT_PENDING
    assert reconcile(a,3010,later(boot='boot2',products=(PACK,)))==Status.REBOOT_PENDING
    assert reconcile(a,3010,later(boot='boot2'))==Status.REMOVED
    assert reconcile(a,0,later(complete=False))==Status.NOT_VERIFIED


def test_unspecified_native_view_cannot_verify_absence():
    before=replace(S,arp=(arp('64'),))
    a=auth(before)
    assert a is not None
    after=later(arp=(arp('native',None),))
    assert reconcile(a,0,after)==Status.NOT_VERIFIED
    assert preview_remainders(a,0,after)==()

def test_unspecified_native_view_blocks_conflicting_registered_product():
    other=MsiInstance('{AA345678-CAFE-4111-8555-123456789012}','machine',None)
    before=replace(S,arp=(arp('64'),arp('native',other)))
    assert plan(before).route==Route.SETTINGS
    assert auth(before) is None

