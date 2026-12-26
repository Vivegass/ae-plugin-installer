from pathlib import Path
from contextlib import contextmanager, ExitStack
from uuid import uuid4
import os, subprocess, sys
import pytest
from test_native_cep_admission import tree,Ctl,make_dir
from test_native_cep_quarantine import package
from ae_plugin_installer import native_cep_quarantine as Q, native_cep_admission as A,native_user_history as N,user_history_store as H,win_targets as nt

CHILD=r"""
from pathlib import Path
from contextlib import contextmanager
import os,sys
stage=Path.cwd()
assert stage.name.startswith("pi-cep-w2e-") and len(sys.argv)==3
p=Path(sys.argv[1]);mode=sys.argv[2];n=sys.stdin.buffer.readline(64).decode().strip()
assert len(n)==32 and p.name=="Profile" and p.parent.parent.parent==stage and p.parent.parent.name.startswith("qa-native")
assert (p.parent/"qa.fixture").read_text("ascii")==n
sys.path.insert(0,str(stage))
from ae_plugin_installer import native_cep_quarantine as Q, native_cep_admission as A,native_user_history as N,win_targets as nt
class C:
    cancelled=False
    def remaining(self):return 12.
    def check(self):pass
sid=nt._Windows().principal()
@contextmanager
def authority(w):
    yield N._Scope(sid,"fixture",p/"AppData"/"Local")
N._authority=authority;A._roaming=lambda w,s:(p,p/"AppData"/"Roaming")
A.AE._toolhelp_snapshot=lambda:A.AE.ProcessTable(((77,"fixture.exe"),),True)
s=Q.current_user_cep_quarantine()
if mode in ("plan-crash", "after-verified"):
    k,=A.current_user_cep().discover(C()).panels
    t=s.preview_quarantine(k.key,C())
    if mode=="plan-crash":
        orig=Q.D._rename
        def die(w,h,parent,name):
            orig(w,h,parent,name)
            os._exit(73)
        Q.D._rename=die
    r=s.apply(t,C(),approved_whole_current_folder=True)
    assert r.status=="quarantined"
elif mode=="inspect":
    r,=s.list_operations(C())
    assert r.status=="prepared_needs_review"
    try:s.preview_restore(r.operation,C())
    except H.Unavailable: pass
    else: raise AssertionError("restore accepted incomplete journal")
elif mode=="restore":
    r,=s.list_operations(C());assert r.status=="quarantined_recorded"
    t=s.preview_restore(r.operation,C())
    assert s.apply(t,C(),approved_whole_current_folder=True).status=="restored"
else:raise AssertionError("invalid mode")
""".replace("native_user_history as N,win_targets as nt","native_user_history as N,win_targets as nt,user_history_store as H")

def run_child(p,mode,expected,nonce):
    root=Path(__file__).parent.parent
    cp=subprocess.run([sys.executable,"-I","-B","-c",CHILD,str(p),mode],cwd=root,
                      input=nonce+"\n",text=True,capture_output=True,timeout=25)
    assert cp.returncode==expected,(cp.returncode,cp.stdout,cp.stderr)

def test_process_death_after_rename_no_replay_new_process(package):
    p,h,key=package;prof=h.parent.parent
    n=uuid4().hex;(prof.parent/"qa.fixture").write_text(n,"ascii")
    ident=p.stat().st_ino;run_child(prof,"plan-crash",73,n)
    assert not p.exists()
    slot,=(h/H.APP_DIR/Q._STORE).glob("op-*")
    assert (slot/"panel").stat().st_ino==ident and (slot/"panel"/"index.html").read_bytes()==b"fixture payload"
    run_child(prof,"inspect",0,n)
    assert not p.exists() and not (slot/"quarantined.ok").exists()
    assert not (slot/"restored.ok").exists()

def test_real_process_restart_restore_with_new_consent(package):
    p,h,key=package;prof=h.parent.parent
    n=uuid4().hex;(prof.parent/"qa.fixture").write_text(n,"ascii")
    ident=p.stat().st_ino
    run_child(prof,"after-verified",0,n);assert not p.exists()
    run_child(prof,"restore",0,n)
    assert p.stat().st_ino==ident and (p/"index.html").read_bytes()==b"fixture payload"

def test_physically_replaced_vault_tree_no_new_unknown_member(package):
    p,h,key=package;r=Q.current_user_cep_quarantine()
    t=r.preview_quarantine(key,Ctl());op=r.apply(t,Ctl(),approved_whole_current_folder=True).operation
    slot=h/H.APP_DIR/Q._STORE/op
    saved=p.parent.parent/"old-isolated";d=slot/"panel";d.rename(saved)
    make_dir(nt._Windows(),slot,"panel");cs=make_dir(nt._Windows(),d,"CSXS")
    (cs/"manifest.xml").write_bytes((saved/"CSXS"/"manifest.xml").read_bytes())
    (d/"index.html").write_bytes((saved/"index.html").read_bytes())
    assert r.list_operations(Ctl())[0].status=="quarantined_recorded"
    with pytest.raises(H.Unavailable):r.preview_restore(op,Ctl())
    assert not p.exists() and saved.stat().st_ino!=d.stat().st_ino
