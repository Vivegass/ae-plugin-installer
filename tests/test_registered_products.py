"""Synthetic ARP/MSI fixtures only: no user registry/AE/component/cache reads."""
from dataclasses import replace
from pathlib import Path
import ctypes as C
import pytest
from ae_plugin_installer import registered_products as p

CODE='{12345678-CAFE-4111-8555-123456789012}'
COMP='{ABCD5678-CAFE-4111-8555-123456789012}'
OTHER='{DDDD5678-CAFE-4111-8555-123456789012}'
SID='S-1-5-21-10-20-30-1001'
ROW=p.Registration('HKLM',None,'64',CODE,'Maxon Computer GmbH','Red Giant','2025.0',r'C:\Vendor',True)
KEY=p.v.MsiInstance(CODE,'machine',None)
FILE=Path(r'C:\Root\Universe Lens.aex')
SUBJECT='entry-'+'a'*64


class Reader:
    def __init__(self):
        self.catalog=[ROW];self.keys=(KEY,);self.clients=(KEY,);self.ids=(COMP,)
        self.properties=dict(State='5',InstalledProductName=ROW.name,Publisher=ROW.publisher,
                             VersionString=ROW.version,InstallLocation=ROW.install_location)
        self.who=(SID,'fixture-session');self.paths={COMP:str(FILE)}
        self.current=lambda:True;self.opened=[];self.extra=frozenset()

    def actor(self):return self.who
    def rows(self,hive,view,sid):
        self.opened.append((hive,view))
        return [r for r in self.catalog if (r.hive,r.view)==(hive,view)]
    def instances(self,code):assert code==CODE;return self.keys
    def locations(self,code):return self.extra|{(r.hive,r.view) for r in self.catalog if r.subkey.upper()==code}
    def prop(self,key,name):return self.properties[name]
    def pin(self,held,inventory,subject):
        assert subject==SUBJECT and inventory=='fixture';return FILE,self.current
    def component_guids(self,held,key,name):assert key==KEY and name==FILE.name;return self.ids
    def local_key_path(self,key,cid):return self.paths.get(cid)
    def client_instances(self,cid):return self.clients


def check(f=None,leaf=False):
    f=f or Reader(); cat=p.discover(_reader=f)
    assert cat.complete
    return p.preview(cat,cat.rows[0].id,_reader=f,**({'inventory':'fixture','subject':SUBJECT} if leaf else {}))


def test_discovery_and_whole_product_remain_distinct_from_file():
    f=Reader();cat=p.discover(_reader=f)
    assert cat.complete and cat.rows==(ROW,)
    assert set(f.opened)=={('HKLM','32'),('HKLM','64'),('HKCU','32'),('HKCU','64')}
    result=check(f,True)
    assert (result.registration.name,result.identity,result.file_binding)==('Red Giant',KEY,'unknown')
    assert result.route=='official_manager' and result.reason=='selected_file_not_linked_to_registration'
    assert not result.can_execute and not result.members and not result.hosts
    assert check().file_binding=='unknown'
    for bad in ('Universe',CODE,SUBJECT,ROW.install_location):
        assert p.preview(cat,bad,_reader=f).registration is None


@pytest.mark.parametrize('bad',['advertised','publisher','version','name','location','duplicate_context','additional_view','duplicate_msi','stale_catalog','other_actor'])
def test_exact_registration_and_current_actor_required(bad):
    f=Reader();cat=p.discover(_reader=f)
    field={'advertised':'State','publisher':'Publisher','version':'VersionString',
           'name':'InstalledProductName','location':'InstallLocation'}.get(bad)
    if field: f.properties[field]='changed'
    elif bad=='duplicate_context': f.keys+=(p.v.MsiInstance(CODE,'managed',SID),)
    elif bad=='additional_view':f.extra=frozenset({('HKCU','32')})
    elif bad=='duplicate_msi':f.keys=(KEY,KEY)
    elif bad=='stale_catalog': f.catalog=[replace(ROW,version='2')]
    else:f.who=(SID,'new-logon')
    r=p.preview(cat,ROW.id,_reader=f)
    assert r.route=='blocked' and r.identity is None and not r.can_execute


@pytest.mark.parametrize('bad',['other_path','no_keypath','different_case','other_client','shared','duplicates','changed'])
def test_no_binding_from_label_parent_install_location_or_shared_component(bad):
    f=Reader()
    if bad=='other_path':f.paths={COMP:ROW.install_location+'\\'+FILE.name}
    if bad=='no_keypath':f.ids=()
    if bad=='different_case':f.paths={COMP:str(FILE).upper()}
    if bad=='other_client':f.clients=(p.v.MsiInstance(OTHER,'machine',None),)
    if bad=='shared':f.clients=f.clients+(p.v.MsiInstance(OTHER,'managed',SID),)
    if bad=='duplicates':f.ids=(COMP,OTHER);f.paths[OTHER]=str(FILE)
    if bad=='changed':f.current=lambda:False
    r=check(f,True)
    assert r.reason=='selected_file_not_linked_to_registration' and r.file_binding=='unknown' and not r.can_execute


def test_user_managed_context_and_mirror_views():
    f=Reader();r=replace(ROW,hive='HKCU',sid=SID)
    f.catalog=[r,replace(r,view='32')];f.keys=(p.v.MsiInstance(CODE,'managed',SID),)
    assert check(f).identity==f.keys[0]
    f.catalog[1]=replace(f.catalog[1],version='another')
    assert check(f).reason=='conflicting_registration'


def test_foreign_publisher_exe_and_invalid_catalog():
    f=Reader();f.catalog=[replace(ROW,msi=False,subkey='RedGiantUninstaller')]
    product=check(f)
    assert product.reason=='not_verified_msi' and product.identity is None and not product.can_execute
    for pub,name in [('Maxon Computer GmbH','Cinema 4D'),('random','Red Giant'),('BorisFX LLC','Red Giant')]:
        assert p._group(pub,name) is None
    assert p._group('Boris FX, Inc.','Sapphire 2025 for Adobe')=='boris'
    f.catalog=[ROW]*(p._MAX_PRODUCTS+1)
    assert not p.discover(_reader=f).complete


def test_native_adapter_rejects_unscoped_msi_queries_before_any_native_call():
    n=object.__new__(p._Native)
    with pytest.raises(p.Refused):n.prop(KEY,'LocalPackage')
    with pytest.raises(p.Refused):n.instances(None)
    with pytest.raises(p.Refused):n.instances('user text')


def test_late_change_to_component_clients_is_not_published():
    f=Reader();responses=iter([(KEY,),()])
    f.client_instances=lambda _:next(responses)
    assert check(f,True).file_binding=='unknown'


def test_native_registry_values_use_fixed_buffers_and_reject_wrong_types():
    n=object.__new__(p._Native)
    def setquery(rc,kind=1,raw=b''):
        def q(h,name,_nil,k,b,sz):
            assert h==17 and name=='Publisher' and sz._obj.value==16
            if rc==0:
                k._obj.value=kind;sz._obj.value=len(raw);C.memmove(b,raw,len(raw))
            return rc
        n.query=q
        return n._value(17,'Publisher',16)
    assert setquery(234)==(-1,None) and setquery(2) is None
    assert setquery(0,1,'OK\0'.encode('utf-16le'))==(1,'OK')
    assert setquery(0,1,'x\0y\0'.encode('utf-16le'))==(-1,None)
    assert setquery(0,4,b'\1\0\0\0')==(4,1)
    assert setquery(0,2,'X\0'.encode('utf-16le'))==(2,None)
    with pytest.raises(p.Refused):setquery(5)


def test_native_context_enumeration_is_current_only_and_bounded():
    n=object.__new__(p._Native)
    def one(code,user,ctx,idx,buf,out,sid,size):
        assert (code,user,ctx)==(COMP,None,7)
        if idx:return 259
        out._obj.value=2;sid.value=SID;buf.value=CODE
        return 0
    assert n._identities(one,COMP)==(p.v.MsiInstance(CODE,'unmanaged',SID),)
    with pytest.raises(p.Refused):n._identities(lambda *a:234,COMP)


def test_late_second_matching_file_is_never_claimed_to_belong_to_product():
    # Earlier provider would look at OTHER only once. It then claimed FILE had
    # a unique match even after OTHER's registered path changed to FILE.
    f=Reader()
    f.ids=(COMP,OTHER)
    f.paths[OTHER]=str(FILE.parent/'InitiallyDifferent.aex')
    def clients(_):
        f.paths[OTHER]=str(FILE)
        return (KEY,)
    f.client_instances=clients
    result=check(f,True)
    assert result.file_binding=='unknown' and not result.can_execute
    assert result.reason=='selected_file_not_linked_to_registration'


def test_file_context_opens_no_artifact_cache_component_or_unrelated_product():
    import inspect
    f=Reader()
    def forbidden(*args,**kw):
        pytest.fail('file or system-wide component lookup not allowed')
    f.pin=f.component_guids=f.local_key_path=f.client_instances=forbidden
    previous=f.prop
    def prop(k,name):
        assert name in {'State','InstalledProductName','Publisher','VersionString','InstallLocation'}
        return previous(k,name)
    f.prop=prop
    r=check(f,True)
    assert r.file_binding=='unknown' and r.reason=='selected_file_not_linked_to_registration'
    src=inspect.getsource(p._Native)
    for api in ('LocalPackage','MsiOpenDatabase','MsiEnumComponents','MsiEnumClients','MsiGetComponentPath','MsiProvide'):
        assert api not in src
