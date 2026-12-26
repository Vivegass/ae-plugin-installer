"""Private fixture volume; no native host, elevated process or user's files."""
from pathlib import Path
import zipfile
import pytest
from ae_plugin_installer import core, receipts

@pytest.fixture
def m():
    from ae_plugin_installer import mutations
    return mutations

@pytest.fixture
def w(m):
    with m.FixtureWorkspace() as arena:
        yield arena

def put(w, name, data):
    p=w.sources/name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(data); return p

def run(w, rid, a, *, instance="one", roots=(), hook=None):
    actions = a if isinstance(a,list) else [a]
    plan=core.Plan(w.sources/'input.zip',w.sources,None,[core.Step(i+1,"",[op]) for i,op in enumerate(actions)])
    class UI:
        def ask(self,*a,**k): return False
    with w.session(rid,instance,hook=hook) as s:
        return core.execute_result(plan,UI(),roots,receipt_fixture=s)

def copy(src, dest): return core.Action("copy",src,core.Dest("abs",str(dest)))
def tgt(root,path): return receipts.FileTarget(root,path)

def test_new_same_replacement_and_original_survive_reopen(w):
    root=w.root("ae"); f=put(w,"Tool.aex",b"new"); t=tgt("ae","Tool.aex")
    assert run(w,"first",copy(f,root)).status=="applied"
    assert w.read(t)==b"new" and w.resource(t)["baseline"] is None
    assert run(w,"again",copy(f,root)).status=="no_change"
    old=put(w,"Panel.jsx",b"old"); to=tgt("ae","Panel.jsx"); w.seed(to,b"old")
    assert run(w,"identical",copy(old,root)).status=="no_change" and w.resource(to) is None
    old.write_bytes(b"v2")
    assert run(w,"replace",copy(old,root)).status=="applied"
    baseline=w.resource(to)["baseline_backup_id"]; assert w.backup(baseline)==b"old"
    old.write_bytes(b"v3")
    assert run(w,"upgrade",copy(old,root)).status=="applied"
    old.unlink()
    assert w.read(to)==b"v3" and w.resource(to)["baseline_backup_id"]==baseline
    assert w.backup(baseline)==b"old"

def test_tree_merge_and_zxp_record_only_actual_leafs(w):
    root=w.root("cep")
    put(w,"pack/fx/main.aex",b"a"); put(w,"pack/assets/t.png",b"b")
    neighbor=tgt("cep","pack/user.txt"); w.seed(neighbor,b"user")
    source=w.sources/"p.zxp"
    with zipfile.ZipFile(source,"w") as z:
        z.writestr("CSXS/manifest.xml",'<ExtensionManifest Version="7" ExtensionBundleId="org.example.p" ExtensionBundleVersion="1"><ExtensionList><Extension Id="org.example.panel"/></ExtensionList></ExtensionManifest>')
        z.writestr("html/index.html",b"OK")
    report=run(w,"tree",[copy(w.sources/"pack",root),core.Action("zxp",source,core.Dest("abs",str(root)))])
    assert report.status=="applied" and len(report.steps)==4
    source.unlink()
    assert w.read(neighbor)==b"user" and w.resource(neighbor) is None
    for rel in ("pack/fx/main.aex","pack/assets/t.png","org.example.p/CSXS/manifest.xml","org.example.p/html/index.html"):
        assert w.resource(tgt("cep",rel))["owners"]==("one",)

def test_archive_case_collision_refuses_whole_plan(w):
    root=w.root("cep"); f=put(w,"first.aex",b"one"); source=w.sources/"p.zxp"
    with zipfile.ZipFile(source,"w") as z:
        z.writestr("CSXS/manifest.xml",'<ExtensionManifest Version="7" ExtensionBundleId="org.example.p" ExtensionBundleVersion="1"><ExtensionList><Extension Id="org.example.panel"/></ExtensionList></ExtensionManifest>')
        z.writestr("Data/one",b"a"); z.writestr("data/two",b"b")
    assert run(w,"bad",[copy(f,root),core.Action("zxp",source,core.Dest("abs",str(root)))]).status=="failed"
    assert w.read(tgt("cep","first.aex")) is None and not w.pending()

def test_multiple_roots_second_fails_without_losing_first(w):
    a,b=w.root("ae1"),w.root("ae2"); src=put(w,"fx.aex",b"A")
    def fail(phase,target):
        if phase=="before_stage" and target.root_id=="ae2": raise OSError("fixture out of space")
    r=run(w,"multi",core.Action("copy",src,core.Dest("ae","Plugins")),roots=[a,b],hook=fail)
    assert r.status=="partial" and w.read(tgt("ae1","Plugins/fx.aex"))==b"A"
    assert w.read(tgt("ae2","Plugins/fx.aex")) is None

@pytest.mark.parametrize("phase",["before_backup_verify","after_backup_register"])
def test_incomplete_or_orphan_backup_cannot_publish(w,phase):
    dest=w.root("ae"); src=put(w,"fx.aex",b"next"); target=tgt("ae","fx.aex"); w.seed(target,b"old")
    def fail(name,t):
        if name==phase: raise OSError("fixture failure")
    r=run(w,"badbackup",copy(src,dest),hook=fail)
    assert r.status=="failed" and w.read(target)==b"old" and w.resource(target) is None
    assert not w.pending() and bool(w.orphan_backups())==(phase=="after_backup_register")

@pytest.mark.parametrize("phase,expected", [("after_prepare","failed"),("after_publish","applied")])
def test_crash_reconcile_does_not_need_sources_or_reapply(w,m,phase,expected):
    dest=w.root("ae"); src=put(w,"fx.aex",b"next"); target=tgt("ae","fx.aex")
    def kill(name,t):
        if name==phase: raise m.FixtureCrash
    with pytest.raises(m.FixtureCrash): run(w,"crashed",copy(src,dest),hook=kill)
    src.unlink()
    [pending]=w.pending(); assert pending["status"]=="prepared"
    with w.session("crashed","one") as session:
        assert session.reconcile()[0].status==expected
    assert not w.pending()
    assert w.read(target)==(b"next" if phase=="after_publish" else None)
    assert bool(w.resource(target))==(expected=="applied")

def test_crash_then_equal_bytes_foreign_identity_never_claimed(w,m):
    dest=w.root("ae"); src=put(w,"fx.aex",b"next"); target=tgt("ae","fx.aex")
    def kill(name,t):
        if name=="after_publish": raise m.FixtureCrash
    with pytest.raises(m.FixtureCrash): run(w,"lost",copy(src,dest),hook=kill)
    w.seed(target,b"next")
    with w.session("lost","one") as session:
        assert session.reconcile()[0].status=="needs_review"
    assert w.pending()[0]["revision"]==1 and w.resource(target) is None

def test_changed_parent_before_publish_is_not_retargeted(w):
    dest=w.root("ae"); src=put(w,"fx.aex",b"next"); target=tgt("ae","Plugins/fx.aex")
    w.seed(target,b"old")
    def switch(name,t):
        if name=="before_publish": w.rotate_parent(t)
    r=run(w,"race",copy(src,dest/"Plugins"),hook=switch)
    assert r.status=="needs_review" and w.read(target)==b"old" and w.resource(target) is None
    assert w.pending()[0]["status"]=="needs_review"

def test_conflict_and_duplicate_roots_never_claim_other_owner(w):
    dest=w.root("ae"); src=put(w,"fx.aex",b"one"); t=tgt("ae","fx.aex")
    assert run(w,"first",copy(src,dest)).succeeded
    src.write_bytes(b"two")
    assert run(w,"foreign",copy(src,dest),instance="two").status=="failed"
    assert w.resource(t)["owners"]==("one",) and w.read(t)==b"one"
    assert run(w,"overlap",core.Action("copy",src,core.Dest("ae","Plugins")),roots=[dest,dest]).status=="failed"
    assert w.read(tgt("ae","Plugins/fx.aex")) is None

def test_fixture_gate_blocks_foreign_source_and_destination(w, tmp_path, monkeypatch):
    dest=w.root("ae"); src=put(w,"ok.aex",b"A")
    foreign=tmp_path/"outside"; external_input=tmp_path/"input.aex"; external_input.write_bytes(b"other")
    assert run(w,"wrongDest",copy(src,foreign)).status=="failed" and not foreign.exists()
    assert run(w,"wrongSrc",copy(external_input,dest)).status=="failed"
    monkeypatch.setattr(core.subprocess,"run",lambda *a,**k:pytest.fail("actual process"))
    assert run(w,"opaque",core.Action("run",src)).status=="skipped"
    plan=core.Plan(src,w.sources,None,[core.Step(1,"",[copy(src,foreign)])])
    with pytest.raises((TypeError,ValueError)):
        core.execute_result(plan,None,[],receipt_fixture={"root":str(w.sources)})
    assert not foreign.exists()

def test_crash_before_prepare_frees_scope_without_claiming_or_restarting(w,m):
    dest=w.root("ae"); src=put(w,"fx.aex",b"next"); target=tgt("ae","fx.aex"); w.seed(target,b"old")
    def kill(name,t):
        if name=="after_backup_register": raise m.FixtureCrash
    with pytest.raises(m.FixtureCrash): run(w,"orphaned",copy(src,dest),hook=kill)
    assert not w.pending() and len(w.orphan_backups())==1
    with w.session("orphaned","one") as session: assert not session.reconcile()
    assert w.read(target)==b"old" and w.resource(target) is None
    assert run(w,"next-run",copy(src,dest)).succeeded

def test_multiple_root_aliases_and_physical_alias_conflicts(w):
    a,b=w.root("a"),w.root("b"); src=put(w,"fx.aex",b"new")
    r=run(w,"nested",core.Action("copy",src,core.Dest("ae","Plugins")),roots=[a,a/"nested"])
    assert r.status=="failed" and w.read(tgt("a","Plugins/fx.aex")) is None
    first,second=tgt("a","fx.aex"),tgt("b","fx.aex"); w.seed(first,b"other")
    # Two fixture namespace entries refer to one immutable physical fixture object.
    with w._volume() as c:
        oid=c.execute("SELECT oid FROM nodes WHERE root='a' AND rel='fx.aex'").fetchone()[0]
        c.execute("INSERT INTO nodes VALUES(?,?,?,?,0)",(second.root_id,second.relative,second.case_hint,oid))
    assert run(w,"duplicate",copy(src,b)).status=="failed"
    assert w.resource(first) is None and w.resource(second) is None
    with w._volume() as c: assert c.execute("SELECT COUNT(*) FROM nodes WHERE oid=?",(oid,)).fetchone()[0]==2

def test_shared_leaf_cannot_be_overwritten_even_by_the_first_owner(w):
    root=w.root("ae"); src=put(w,"fx.aex",b"baseline"); target=tgt("ae","fx.aex")
    assert run(w,"initial",copy(src,root)).succeeded
    p=w.resource(target)["current"]
    with w._ledger() as db:
        db.begin_run("dep","two","two","install","S-1-5-21-42")
        db.prepare_step("dep","share",target,"link",p,p,ownership="claim")
        db.finalize_step("share","done","applied",p,expected_revision=0); db.finish_run("dep")
    src.write_bytes(b"replacement")
    assert run(w,"conflict",copy(src,root)).status=="failed"
    assert set(w.resource(target)["owners"])=={"one","two"} and w.read(target)==b"baseline"

def test_backup_read_fails_closed_after_post_install_storage_damage(w):
    w.root("ae"); t=tgt("ae","Tool.aex"); w.seed(t,b"before")
    assert run(w,"r",copy(put(w,"Tool.aex",b"after"),w.root("ae"))).succeeded
    backup=w.resource(t)["baseline_backup_id"]
    (w._vault/backup).write_bytes(b"broken")
    with pytest.raises(receipts.Conflict): w.backup(backup)
    assert w.read(t)==b"after"

def test_live_prepared_run_cannot_be_closed_by_recovery(w):
    dest=w.root("ae"); src=put(w,"fx.aex",b"new"); t=tgt("ae","fx.aex"); attempts=[]
    def recover(phase,target):
        if phase not in ("after_prepare","after_publish"): return
        prev=w.pending(); assert len(prev)==1
        with pytest.raises(receipts.Busy):
            with w.session("live","one") as second: second.reconcile()
        assert w.pending()==prev and w.resource(t) is None
        assert w.read(t)==(None if phase=="after_prepare" else b"new")
        attempts.append(phase)
    assert run(w,"live",copy(src,dest),hook=recover).succeeded
    assert attempts==["after_prepare","after_publish"] and w.resource(t)["owners"]==("one",)
    assert not w.pending()


@pytest.mark.parametrize("damage", ["bytes","missing","generation"])
def test_verify_original_baseline_before_later_update(w,damage):
    import os
    dest=w.root("ae"); src=put(w,"fx.aex",b"v1"); t=tgt("ae","fx.aex"); w.seed(t,b"original")
    assert run(w,"v1",copy(src,dest)).succeeded
    orig=w.resource(t); saved=w._vault/orig["baseline_backup_id"]
    if damage=="bytes": saved.write_bytes(b"damaged")
    elif damage=="missing": saved.unlink()
    else:
        replacement=w._vault/"replacement.tmp"; replacement.write_bytes(b"original"); os.replace(replacement,saved)
    src.write_bytes(b"v2")
    phases=[]
    result=run(w,"v2",copy(src,dest),hook=lambda phase,target: phases.append(phase))
    assert result.status=="needs_review" and "after_publish" not in phases
    assert w.read(t)==b"v1" and w.resource(t)==orig and not w.pending()


@pytest.mark.parametrize("upgrade", [False,True])
def test_recovery_does_not_claim_published_file_with_unusable_baseline(w,m,upgrade):
    dest=w.root("ae"); src=put(w,"fx.aex",b"v1"); t=tgt("ae","fx.aex"); w.seed(t,b"original")
    if upgrade:
        assert run(w,"v1",copy(src,dest)).succeeded
        src.write_bytes(b"v2")
    old=w.resource(t)
    def crash(phase,target):
        if phase=="after_publish": raise m.FixtureCrash
    with pytest.raises(m.FixtureCrash): run(w,"crashed",copy(src,dest),hook=crash)
    saved=old["baseline_backup_id"] if old else w.pending()[0]["backup_id"]
    (w._vault/saved).write_bytes(b"broken")
    with w.session("crashed","one") as session:
        assert session.reconcile()[0].status=="needs_review"
    assert w.pending()[0]["revision"]==1 and w.resource(t)==old
    assert w.read(t)==(b"v2" if upgrade else b"v1")


def _crashing_fixture_child(basename, phase):
    # Test-only bridge to the parent's synthetic volume. Never shipped as a reopen API.
    import os, re, sys, tempfile
    from ae_plugin_installer import mutations
    assert re.fullmatch(r"pi03-volume-[a-zA-Z0-9_]+",basename)
    base=Path(tempfile.gettempdir())/basename
    mutations._node(base,directory=True)
    view=object.__new__(mutations.FixtureWorkspace)
    view._base=base; view.sources=base/"sources"; view._vault=base/"objects"; view._labels=base/"virtual-roots"
    view._grants={"ae":view._labels/"ae"}
    def stop(name,target):
        if name!=phase: return
        (base/"test-ready").write_text("1")
        if sys.stdin.readline().strip()=="exit": os._exit(37)
        raise AssertionError("unrecognized test control")
    run(view,"process",copy(view.sources/"fx.aex",view._grants["ae"]),hook=stop)


@pytest.mark.parametrize("phase,expected", [("after_prepare","failed"),("after_publish","applied")])
def test_session_held_across_real_fixture_python_process_exit(w,phase,expected):
    import subprocess, sys, time
    w.root("ae"); put(w,"fx.aex",b"process"); target=tgt("ae","fx.aex")
    code=("import runpy,sys; runpy.run_path('tests/test_install_receipts.py')"
          "['_crashing_fixture_child'](sys.argv[1], sys.argv[2])")
    p=subprocess.Popen([sys.executable,"-B","-c",code,w._base.name,phase],stdin=subprocess.PIPE,
                       stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,
                       creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    try:
        until=time.monotonic()+15
        while not (w._base/"test-ready").is_file() and p.poll() is None and time.monotonic()<until:
            time.sleep(.025)
        assert (w._base/"test-ready").is_file()
        previous=w.pending()
        with pytest.raises(receipts.Busy):
            with w.session("process","one") as first: first.reconcile()
        assert w.pending()==previous and w.resource(target) is None
        assert w.read(target)==(b"process" if phase=="after_publish" else None)
        _,err=p.communicate("exit\n",timeout=10)
        assert p.returncode==37, err
    finally:
        if p.poll() is None: p.kill()
        p.wait(timeout=10)
        for stream in (p.stdin,p.stdout,p.stderr):
            if stream and not stream.closed: stream.close()
    with w.session("process","one") as next_session:
        assert next_session.reconcile()[0].status==expected
    assert not w.pending() and bool(w.resource(target))==(expected=="applied")

def test_exact_original_binding_and_immediate_prepublish_recheck(w):
    dest=w.root("ae"); src=put(w,"fx.aex",b"v1"); t=tgt("ae","fx.aex"); w.seed(t,b"original")
    assert run(w,"v1",copy(src,dest)).succeeded
    initial=w.resource(t); oid=initial["baseline_backup_id"]; src.write_bytes(b"v2")
    # Keep copy bytes valid, but move its fixture binding to a different logical target.
    with w._volume() as c:
        c.execute("UPDATE backup_objects SET resource_key='ae:other.aex' WHERE oid=?",(oid,))
    assert run(w,"bad-binding",copy(src,dest)).status=="needs_review"
    assert w.read(t)==b"v1" and w.resource(t)==initial
    with w._volume() as c:
        c.execute("UPDATE backup_objects SET resource_key=? WHERE oid=?",(t.key,oid))
    def damage_at_publish(phase,target):
        if phase=="before_publish": (w._vault/oid).write_bytes(b"late failure")
    result=run(w,"late",copy(src,dest),hook=damage_at_publish)
    assert result.status=="needs_review" and w.pending()[0]["status"]=="needs_review"
    assert w.read(t)==b"v1" and w.resource(t)==initial


def test_recovery_checks_recent_rollback_even_with_intact_historic_copy(w,m):
    dest=w.root("ae"); src=put(w,"fx.aex",b"v1"); t=tgt("ae","fx.aex"); w.seed(t,b"original")
    assert run(w,"v1",copy(src,dest)).succeeded
    previous=w.resource(t); src.write_bytes(b"v2")
    def crash(phase,target):
        if phase=="after_publish": raise m.FixtureCrash
    with pytest.raises(m.FixtureCrash): run(w,"v2",copy(src,dest),hook=crash)
    [pending]=w.pending()
    assert pending["backup_id"]!=previous["baseline_backup_id"]
    assert w.backup(previous["baseline_backup_id"])==b"original"
    (w._vault/pending["backup_id"]).write_bytes(b"unreadable rollback")
    with w.session("v2","one") as recovered:
        assert recovered.reconcile()[0].status=="needs_review"
    assert w.resource(t)==previous and w.read(t)==b"v2"
