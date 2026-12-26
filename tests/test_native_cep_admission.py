"""Synthetic NTFS only. All shell token / known folder resolutions are replaced;
native handle opening, DACL checks, ADS checks, and durable note IO are real."""
from contextlib import contextmanager, ExitStack
from dataclasses import replace
import os
from pathlib import Path
import pytest
from ae_plugin_installer import native_cep_admission as M
from ae_plugin_installer import native_user_history as N, user_history_store as H, win_targets as nt

pytestmark=pytest.mark.skipif(os.name!="nt",reason="native NTFS")
XML=b'''<ExtensionManifest Version="7.0" ExtensionBundleId="com.example.panel" ExtensionBundleVersion="1.0">
<ExtensionList><Extension Id="com.example.view" Version="1.0"/></ExtensionList>
<ExecutionEnvironment><HostList><Host Name="AEFT" Version="[1.0,99.9]"/></HostList></ExecutionEnvironment>
</ExtensionManifest>'''

class Ctl:
    cancelled=False
    def remaining(self):return 12.
    def check(self):pass

def make_dir(w,top,name):
    with ExitStack() as st:
        parent=N._open_path(w,top,st,Ctl())
        h=w.relative(parent,name,kind="dir",create=True,access=nt._DIR,share=3)
        w.close(h)
    return top/name

@pytest.fixture
def tree(tmp_path,monkeypatch):
    w=nt._Windows();sid=w.principal()
    profile=make_dir(w,tmp_path,"Profile")
    appdata=make_dir(w,profile,"AppData");local=make_dir(w,appdata,"Local")
    roam=make_dir(w,appdata,"Roaming");adobe=make_dir(w,roam,"Adobe")
    ext=make_dir(w,make_dir(w,adobe,"CEP"),"extensions")
    panel=make_dir(w,ext,"A panel")
    cs=make_dir(w,panel,"CSXS")
    (cs/"manifest.xml").write_bytes(XML)
    (panel/"index.html").write_bytes(b"fixture payload")
    @contextmanager
    def authority(_w):
        yield N._Scope(sid,"fixture",local)
    monkeypatch.setattr(N,"_authority",authority)
    monkeypatch.setattr(M,"_roaming",lambda w,s:(profile,roam))
    monkeypatch.setattr(M.AE,"observe_ae_processes",
                        lambda:M.AE.ProcessObservation(M.AE.ProcessState.NOT_SEEN))
    return M.current_user_cep(),panel,local

def inspect(tree):
    svc,p,local=tree
    cat=svc.discover(Ctl())
    assert len(cat.panels)==1 and cat.unsupported==0
    return svc.assess(cat.panels[0].key,Ctl())

def note(tree):
    svc,p,local=tree;a=inspect(tree)
    r=svc.record(a.panel.key,a.tree,Ctl(),approved=True)
    return a,r

def test_admission_not_prepared_or_authority_and_no_writes_on_read(tree):
    svc,p,local=tree;a=inspect(tree)
    assert a.panel.folder==p.name and a.panel.bundle=="com.example.panel"
    assert a.panel.hosts==("AEFT",) and (a.files,a.directories)==(2,2)
    assert a.bytes==len(XML)+len(b"fixture payload")
    assert a.blocker=="no_durable_quarantine_transaction" and not a.can_quarantine and not a.can_restore
    assert list(local.iterdir())==[]
    with pytest.raises(H.Unavailable):svc.quarantine(a,approved=True)
    with pytest.raises(H.Unavailable):svc.restore("a"*64,approved=True)
    assert (p/"index.html").read_bytes()==b"fixture payload"

def test_idempotent_durable_notes_and_restart_observation(tree):
    svc,p,local=tree;a,r=note(tree)
    assert r.state=="admission_recorded" and not r.can_execute
    assert svc.record(a.panel.key,a.tree,Ctl(),approved=True)==r
    v=local/H.APP_DIR/M._STORE
    assert {f.name for f in v.iterdir()}=={M._LOCK,r.key+".json"}
    assert M.current_user_cep().check_note(r.key,Ctl()).state=="observed_again"
    assert (p/"index.html").read_bytes()==b"fixture payload"

def test_changed_bytes_after_restart_are_preserved(tree):
    a,r=note(tree);p=tree[1];(p/"index.html").write_bytes(b"changed by user")
    assert M.current_user_cep().check_note(r.key,Ctl()).state=="needs_review"
    assert (p/"index.html").read_bytes()==b"changed by user"
    with pytest.raises(H.Unavailable):
        tree[0].record(a.panel.key,a.tree,Ctl(),approved=True)

def test_replaced_directory_same_name_same_content_not_same_panel(tree):
    svc,p,local=tree;a,r=note(tree);p.rename(p.with_name("Original"))
    w=nt._Windows();make_dir(w,p.parent,p.name)
    cs=make_dir(w,p,"CSXS");(cs/"manifest.xml").write_bytes(XML);(p/"index.html").write_bytes(b"fixture payload")
    with pytest.raises(H.Unavailable):svc.assess(a.panel.key,Ctl())
    assert svc.check_note(r.key,Ctl()).state=="needs_review"

def test_single_file_alias_is_blocked_before_record(tree):
    svc,p,local=tree;a=inspect(tree)
    os.link(p/"index.html",p.parent.parent/"not-in-panel.html")
    with pytest.raises((nt.TargetConflict,H.Unavailable)):
        svc.record(a.panel.key,a.tree,Ctl(),approved=True)
    assert not list(local.iterdir())

def test_unsupported_hosts_and_observed_process_block_note(tree,monkeypatch):
    svc,p,local=tree
    for status in (M.AE.ProcessState.UNKNOWN,M.AE.ProcessState.SEEN):
        monkeypatch.setattr(M.AE,"observe_ae_processes",lambda:M.AE.ProcessObservation(status))
        a=inspect(tree)
        with pytest.raises(H.Unavailable,match="host_not_clear"):
            svc.record(a.panel.key,a.tree,Ctl(),approved=True)
    f=p/"CSXS"/"manifest.xml";f.write_bytes(XML.replace(b'</HostList>',b'<Host Name="PPRO"/></HostList>'))
    a=inspect(tree);assert a.host_check=="unsupported_hosts"
    with pytest.raises(H.Unavailable):svc.record(a.panel.key,a.tree,Ctl(),approved=True)
    assert not list(local.iterdir())

@pytest.mark.parametrize("x",[
    b'<!DOCTYPE ExtensionManifest [<!ENTITY h "AEFT">]>'+XML.replace(b'Name="AEFT"',b'Name="&h;"'),
    XML.replace(b'</HostList>',b'<Host Name="AEFT"/></HostList>'),
    XML.replace(b'<ExtensionManifest ',b'<ExtensionManifest xmlns="surprise" '),
    XML.replace(b'</ExtensionManifest>',b'<ExecutionEnvironment><HostList><Host Name="PPRO"/></HostList></ExecutionEnvironment></ExtensionManifest>'),
    XML.replace(b'com.example.panel',b'../../another'),
    b'x'*65537],ids=['dtd','duplicate-host','namespace','second-environment','path-id','oversize'])
def test_untrusted_manifests_are_not_admitted(tree,x):
    svc,p,local=tree;(p/"CSXS"/"manifest.xml").write_bytes(x)
    cat=svc.discover(Ctl());assert not cat.panels and cat.unsupported==1
    assert not list(local.iterdir())

def test_stale_digest_cancel_and_not_confirmed_have_no_side_effects(tree):
    svc,p,local=tree;a=inspect(tree)
    with pytest.raises(H.Unavailable):svc.record(a.panel.key,a.tree,Ctl(),approved=1)
    with pytest.raises(H.Unavailable):svc.record(a.panel.key,"0"*64,Ctl(),approved=True)
    class Stop(Ctl):cancelled=True
    with pytest.raises(H.Unavailable):svc.record(a.panel.key,a.tree,Stop(),approved=True)
    assert not list(local.iterdir())

def test_torn_or_modified_note_is_not_authority_and_never_rewritten(tree):
    svc,p,local=tree;a,r=note(tree)
    f=local/H.APP_DIR/M._STORE/(r.key+".json");f.write_bytes(b'{"changed":')
    assert svc.check_note(r.key,Ctl()).state=="needs_review"
    with pytest.raises(H.Unavailable):svc.record(a.panel.key,a.tree,Ctl(),approved=True)
    assert f.read_bytes()==b'{"changed":'
    assert (p/"index.html").exists()

def test_missing_record_and_unsupported_layout_no_write(tree,monkeypatch):
    svc,p,local=tree
    assert svc.check_note("c"*64,Ctl()).state=="missing" and not list(local.iterdir())
    monkeypatch.setattr(M,"_roaming",lambda w,s:(local.parent.parent,local.parent/"Different"))
    with pytest.raises(H.Unavailable,match="unexpected_home_layout"):svc.discover(Ctl())

def test_paths_or_other_callers_cannot_be_authority(monkeypatch):
    monkeypatch.setattr(M,"_roots",lambda *a:pytest.fail("not reached"))
    svc=M.current_user_cep()
    for arg in ("../not-a-panel",object(),["a"*64],"A"*64,"a"*63):
        with pytest.raises(H.Unavailable):svc.assess(arg,Ctl())
        with pytest.raises(H.Unavailable):svc.check_note(arg,Ctl())
    with pytest.raises(H.Unavailable):svc.record("a"*64,"b"*64,Ctl(),approved=False)

def test_partial_note_capacity_rejects_unknown_file_preserving_it(tree):
    svc,p,local=tree;a,r=note(tree);v=local/H.APP_DIR/M._STORE
    (v/"unrecognized.txt").write_bytes(b"do not touch")
    (p/"index.html").write_bytes(b"changed")
    a=inspect(tree)
    with pytest.raises(H.Unavailable,match="note_capacity_or_unknown_entry"):
        svc.record(a.panel.key,a.tree,Ctl(),approved=True)
    assert (v/"unrecognized.txt").read_bytes()==b"do not touch"
