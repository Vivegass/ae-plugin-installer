"""Top-level Pi CLI: only synthetic data and mocked native/delegated ports."""
from dataclasses import replace
from pathlib import Path
import json
from types import SimpleNamespace
import pytest

from ae_plugin_installer import inventory as I, product_cli as cli, ui_preview as P
from ae_plugin_installer import legacy_history as L, user_history_store as H
from ae_plugin_installer.uninstall import Revisions


@pytest.fixture
def snap(tmp_path):
    base=tmp_path/"fixture"
    a=base/"MediaCore";b=base/"Presets"
    files=(a/"Universe"/"Glow.aex",a/"Sapphire"/"Glow.aex",a/"Loose.aex",b/"Look.ffx")
    for p in files:
        p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b"fixture")
    return I.scan([I.ScanRoot("mediacore",a),I.ScanRoot("presets",b)])


def call(capsys,*args,code=0,status="OK"):
    assert cli.main([*args,"--json"])==code
    result=capsys.readouterr()
    assert not result.err
    d=json.loads(result.out)
    assert d["schema"]=="pi-cli-v1" and d["status"]==status
    assert d["command"]==args[0] and d["read_only"] is True and d["can_execute"] is False
    return d["data"]


def no(*a,**kw):
    pytest.fail("unexpected provider/delegated call")


def test_help_and_invalid_args_do_not_dispatch(monkeypatch,capsys):
    for name in ("_inventory","_history_port","_impact"):
        monkeypatch.setattr(cli,name,no)
    from ae_plugin_installer import cli as original
    monkeypatch.setattr(original,"main",no)
    assert cli.main(["--help"])==0
    out=capsys.readouterr().out
    assert all(x in out for x in ("install","list","history","preview","cep","remove","packages"))
    assert cli.main(["install","--help"])==0 and "UAC" in capsys.readouterr().out
    valid="entry-"+"a"*64
    for args in (["list","--lim","1"],["list","--offset","-1"],["list","--limit","501"],
                 ["list","--root","C:\\anything"],["history","--source","raw-txt"],
                 ["preview"],["preview","--id","C:\\some.aex"],
                 ["preview","--id",valid,"--id",valid],
                 ["preview",*sum((["--id","entry-"+f"{i:064x}"] for i in range(65)),[])],
                 ["remove","--path","anything"],["packages","--uninstall"]):
        assert cli.main(args)==2
        assert "error:" in capsys.readouterr().err


def test_list_existing_provider_pagination_exact_ids(monkeypatch,capsys,snap):
    seen=[]
    sentinel=object()
    monkeypatch.setattr(I,"windows_roots",lambda:sentinel)
    def scan(roots,*,cancelled):
        assert roots is sentinel and not cancelled()
        seen.append(True)
        return snap
    monkeypatch.setattr(I,"scan",scan)
    data=call(capsys,"list","--kind","aex","--search","Glow","--offset","1","--limit","1")
    assert len(seen)==1 and data["total"]==2 and data["returned"]==1 and data["complete"]
    selected=data["rows"][0]
    matches=[row for row in snap.entries if str(row.location)==selected["path"]]
    assert len(matches)==1 and selected["id"]==P.subject_id(matches[0])
    assert selected["can_execute"] is False and not selected["ambiguous_id"]
    every=call(capsys,"list","--limit","4")
    assert every["returned"]==4 and len({row["id"] for row in every["rows"]})==4
    assert all(row.location.read_bytes()==b"fixture" for row in snap.entries)
    assert cli.main(["list","--kind","ffx"])==0
    out=capsys.readouterr().out
    assert "[OK]" in out and "Look.ffx" in out and "glow.aex" not in out.lower()


def test_partial_duplicate_scan_and_sanitized_error(monkeypatch,capsys,snap):
    partial=replace(snap,issues=(I.Issue("unavailable_directory",snap.entries[0].location),),cancelled=True)
    monkeypatch.setattr(cli,"_inventory",lambda control:partial)
    d=call(capsys,"list",code=4,status="PARTIAL")
    assert not d["complete"] and d["cancelled"] and d["issues_total"]==1 and d["issues"][0]["code"]=="unavailable_directory"
    duplicate=replace(snap,entries=snap.entries+(snap.entries[0],))
    monkeypatch.setattr(cli,"_inventory",lambda control:duplicate)
    d=call(capsys,"list",code=4,status="PARTIAL")
    assert d["ambiguous_ids"] and sum(row["ambiguous_id"] for row in d["rows"])==2
    many=replace(snap,issues=tuple(I.Issue("unavailable",snap.entries[0].location) for _ in range(201)))
    monkeypatch.setattr(cli,"_inventory",lambda ctl:many)
    d=call(capsys,"list",code=4,status="PARTIAL")
    assert d["issues_truncated"] and d["issues_total"]==201 and len(d["issues"])==200
    def fail(_):raise RuntimeError("PRIVATE diagnostic")
    monkeypatch.setattr(cli,"_inventory",fail)
    assert cli.main(["list","--json"])==1
    out=capsys.readouterr()
    assert "PRIVATE" not in out.out+out.err and json.loads(out.out)["status"]=="ERROR"


def test_history_readonly_sanitized_with_partial_sources(monkeypatch,capsys):
    from ae_plugin_installer import native_user_history
    calls=[]
    event=H.ReceiptObservation({"sequence":1,"event_type":"report","utc":"2026-12-24T00:00:00Z",
                    "data":{"status":"needs_review","sandbox":False,"secret":"omit-me"},
                    "raw_path":"omit-me"},"Fixture")
    legacy=L.HistoryRow(L.SourceSlot.SOURCE,1,1,None,"not_covered","SECRET_TOKEN",None,False)
    class Port:
        fail=False
        def receipts(self,control):
            assert not control.cancelled and 0<control.remaining()<=3
            calls.append("receipts")
            return (event,)
        def legacy(self,empty,control):
            assert empty.cancelled and not empty.entries and not empty.root_reports
            calls.append("legacy")
            if self.fail:raise H.Unavailable("PRIVATE path")
            return (legacy,)
        def readers(self,*_):no()
        def import_legacy(self,*_):no()
    p=Port()
    monkeypatch.setattr(native_user_history,"current_user_history",lambda:p)
    monkeypatch.setattr(cli,"_inventory",no)
    d=call(capsys,"history")
    assert calls==["receipts","legacy"] and d["sources"]=={"receipts":"OK","legacy":"OK"}
    assert d["rows"][0]["event"]["data"]=={"status":"needs_review","sandbox":False}
    assert d["rows"][1]["status"]=="not_covered"
    assert "SECRET_TOKEN" not in json.dumps(d) and "omit-me" not in json.dumps(d)
    d=call(capsys,"history","--source","legacy","--limit","1")
    assert [r["source"] for r in d["rows"]]==["legacy"]
    p.fail=True
    d=call(capsys,"history",code=4,status="PARTIAL")
    assert d["sources"]=={"receipts":"OK","legacy":"BLOCKED"} and d["returned"]==1
    d=call(capsys,"history","--source","legacy",code=3,status="BLOCKED")
    assert not d["rows"] and "PRIVATE" not in json.dumps(d)


def test_preview_exact_fresh_id_and_stale_refusal(monkeypatch,capsys,snap):
    called=[]
    which=[snap]
    monkeypatch.setattr(cli,"_inventory",lambda control:which[0])
    d=call(capsys,"list","--kind","aex","--limit","1")
    token=d["rows"][0]["id"]
    class Port:
        def __init__(self,snapshot):
            assert snapshot is which[0]
            self.context=P.Context(Revisions(snapshot.revision,"fixture","fixture","fixture"),
                                   "fixture",P.snapshot_key(snapshot))
        def __call__(self,req,*,cancelled):
            called.append(req)
            assert not cancelled() and req.selected==(token,) and req.kind=="artifact"
            return P.Report(req,(P.Item(token,True,"fixture read-only member"),),context=self.context)
    monkeypatch.setattr(cli,"_impact",Port)
    which[0]=replace(snap,revision="fresh")
    d=call(capsys,"preview","--id",token)
    assert d["items"]==[{"id":token,"included":True,"text":"fixture read-only member"}]
    assert len(called)==1 and called[0].revision=="fresh"
    which[0]=replace(snap,entries=tuple(replace(r,physical_id="fixture changed") if P.subject_id(r)==token else r
                                         for r in snap.entries))
    d=call(capsys,"preview","--id",token,code=3,status="BLOCKED")
    assert d["missing_or_ambiguous"]==[token] and len(called)==1
    which[0]=replace(snap,entries=snap.entries+tuple(r for r in snap.entries if P.subject_id(r)==token))
    d=call(capsys,"preview","--id",token,code=3,status="BLOCKED")
    assert d["missing_or_ambiguous"]==[token] and len(called)==1
    which[0]=replace(snap,cancelled=True)
    d=call(capsys,"preview","--id",token,code=3,status="BLOCKED")
    assert d["cancelled"] and len(called)==1


@pytest.mark.parametrize("mode,code,status",[("partial",4,"PARTIAL"),("excluded",3,"BLOCKED"),
                  ("blocker",3,"BLOCKED"),("wrong",3,"BLOCKED"),("drift",3,"BLOCKED"),
                  ("scan_partial",4,"PARTIAL")])
def test_preview_refusals_never_grant_execution(monkeypatch,capsys,snap,mode,code,status):
    ids=tuple(P.subject_id(r) for r in snap.entries[:2])
    if mode=="scan_partial":
        snap=replace(snap,issues=(I.Issue("denied",snap.entries[0].location),))
    monkeypatch.setattr(cli,"_inventory",lambda ctl:snap)
    class Port:
        context=P.Context(Revisions(snap.revision,"fixture","fixture","fixture"),"fixture",P.snapshot_key(snap))
        def __call__(self,req,*,cancelled):
            if mode=="blocker":return P.Report(req,blocker="read-only blocker")
            if mode=="wrong":return P.Report(replace(req,view=8),(),context=self.context)
            context=self.context
            if mode=="drift":self.context=replace(context,actor_sid="foreign")
            return P.Report(req,tuple(P.Item(t,mode!="excluded" and (mode!="partial" or i==0),"read-only")
                                      for i,t in enumerate(ids)),context=context)
    monkeypatch.setattr(cli,"_impact",lambda _:Port())
    d=call(capsys,"preview","--id",ids[0],"--id",ids[1],code=code,status=status)
    if mode=="blocker":assert d["blocker"]=="read-only blocker"
    if mode in ("wrong","drift"):assert "items" not in d


def test_blocked_and_explicit_delegation(monkeypatch,capsys):
    from ae_plugin_installer import cli as old
    from ae_plugin_installer import cep_cli
    calls=[]
    monkeypatch.setattr(old,"main",lambda argv:calls.append(("install",argv)) or 2)
    monkeypatch.setattr(cep_cli,"main",lambda argv:calls.append(("cep",argv)) or 4)
    for attr in ("_inventory","_history_port","_impact"):
        monkeypatch.setattr(cli,attr,no)
    t="entry-"+"1"*64
    call(capsys,"remove","--id",t,code=3,status="BLOCKED")
    call(capsys,"packages",code=3,status="BLOCKED")
    assert not calls
    assert cli.main(["install","fixture.zip","--dry-run","--ae","2026","--no-ofx"])==2
    assert cli.main(["cep","inspect","op-"+"a"*32])==4
    assert calls==[("install",["fixture.zip","--dry-run","--ae","2026","--no-ofx"]),
                   ("cep",["inspect","op-"+"a"*32])]
    assert not capsys.readouterr().out


def test_scoped_large_inventory_skips_unrelated_root_and_checks_exact_ids(monkeypatch,capsys,tmp_path):
    # Real temporary inventory: 250 unrelated files must not be even visited
    # by the targeted list/preview. No live discovery, native account or GUI.
    media=tmp_path/"MediaCore"
    host=tmp_path/"Adobe After Effects 2026"
    unrelated=host/"Support Files"/"Plug-ins"
    media.mkdir();unrelated.mkdir(parents=True)
    for name in ("Diorama 3D.aex","Diorama Overflow.aex"):
        (media/name).write_bytes(b"fixture")
    for n in range(250):
        (unrelated/f"unrelated-{n}.aex").write_bytes(b"fixture")
    wanted=I.ScanRoot("mediacore",media)
    omitted=I.ScanRoot("ae_plugins",unrelated,host)
    discovered=I.Roots((omitted,wanted),(host,))
    discovery_calls=[]
    monkeypatch.setattr(I,"windows_roots",lambda:discovery_calls.append(True) or discovered)
    checked=I._checked; touched=[]
    def track(path):
        touched.append(path)
        assert not path.is_relative_to(unrelated), "unrelated root scanned"
        return checked(path)
    monkeypatch.setattr(I,"_checked",track)
    d=call(capsys,"list","--root-kind","mediacore","--search","Diorama","--scan-seconds","20",
           code=4,status="PARTIAL")
    assert d["total"]==2 and d["scope_complete"] and not d["complete"]
    assert d["scope"]=={"restricted":True,"root_kind":"mediacore","selected_roots":1,
                        "omitted_roots":1,"omitted_by_kind":{"ae_plugins":1},"scan_seconds":20}
    assert [r["path"] for r in d["roots"]]==[str(media)] and len(touched)<30
    ids=tuple(row["id"] for row in d["rows"])
    before=list(touched);called=[]
    class Port:
        def __init__(self,snapshot):
            assert snapshot.complete and not snapshot.cancelled
            assert snapshot.ae_hosts==(host,) and {row.root for row in snapshot.entries}=={wanted}
            self.context=P.Context(Revisions(snapshot.revision,"fixture","fixture","fixture"),
                                   "fixture",P.snapshot_key(snapshot))
        def __call__(self,req,*,cancelled):
            called.append(req)
            assert req.selected==ids and not cancelled()
            return P.Report(req,tuple(P.Item(t,True,"fixture read-only member") for t in ids),context=self.context)
    monkeypatch.setattr(cli,"_impact",Port)
    d=call(capsys,"preview","--root-kind","mediacore","--id",ids[0],"--id",ids[1],
           code=4,status="PARTIAL")
    assert d["scope_complete"] and not d["complete"] and d["scope"]["omitted_roots"]==1
    assert len(called)==1 and all(item["included"] for item in d["items"])
    assert "cross-root aliases" in d["note"] and len(touched)-len(before)<30
    assert len(discovery_calls)==2
    assert all(p.read_bytes()==b"fixture" for p in media.iterdir())
    # No hidden scan of unrelated roots could occur even with both IDs.


def test_scoped_keeps_all_same_kind_hosts_and_discovery_issues(monkeypatch,capsys,tmp_path):
    hosts=tuple(tmp_path/f"Adobe After Effects {year}" for year in (2025,2026))
    roots=[]
    for host in hosts:
        p=host/"Support Files"/"Plug-ins";p.mkdir(parents=True)
        (p/"SharedName.aex").write_bytes(b"fixture")
        roots.append(I.ScanRoot("ae_plugins",p,host))
    media=tmp_path/"MediaCore";media.mkdir()
    other=I.ScanRoot("mediacore",media)
    found=I.Roots((roots[0],other,roots[1]),hosts)
    monkeypatch.setattr(I,"windows_roots",lambda:found)
    d=call(capsys,"list","--root-kind","ae_plugins",code=4,status="PARTIAL")
    assert d["scope_complete"] and not d["complete"] and d["scope"]["selected_roots"]==2
    assert d["scope"]["omitted_by_kind"]=={"mediacore":1}
    assert len({r["id"] for r in d["rows"]})==2 and all(r["name"]=="SharedName.aex" for r in d["rows"])
    assert {r["path"] for r in d["roots"]}=={str(r.path) for r in roots}
    issue=I.Issue("registry_unavailable",tmp_path/"fixture-record","fixture")
    found=replace(found,issues=(issue,))
    d=call(capsys,"list","--root-kind","ae_plugins",code=4,status="PARTIAL")
    assert not d["scope_complete"] and d["issues_total"]==1 and d["issues"][0]["code"]=="registry_unavailable"


def test_scoped_invalid_absent_stale_duplicate_cancelled_foreign_fail_closed(monkeypatch,capsys,snap):
    roots=tuple(reported.root for reported in snap.root_reports)
    discovered=I.Roots(roots,snap.ae_hosts)
    monkeypatch.setattr(I,"windows_roots",lambda:discovered)
    monkeypatch.setattr(cli,"_impact",no)
    media=next(root for root in roots if root.kind=="mediacore")
    fresh=I.scan(I.Roots((media,),snap.ae_hosts))
    token=P.subject_id(fresh.entries[0])
    wrong=P.subject_id(next(row for row in snap.entries if row.root.kind=="presets"))
    for args in (["list","--root-kind","Mediacore"],["list","--root-kind",str(media.path)],
                 ["preview","--scan-seconds","4","--id",token],
                 ["preview","--scan-seconds","61","--id",token],
                 ["remove","--root-kind","mediacore","--id",token]):
        assert cli.main(args)==2 and "error:" in capsys.readouterr().err
    d=call(capsys,"list","--root-kind","cep_user",code=3,status="BLOCKED")
    assert not d["rows"] and not d["scope_complete"] and not d["scope"]["selected_roots"]
    d=call(capsys,"preview","--root-kind","cep_user","--id",token,code=3,status="BLOCKED")
    assert not d["scope"]["selected_roots"]
    d=call(capsys,"preview","--root-kind","mediacore","--id",wrong,code=3,status="BLOCKED")
    assert d["missing_or_ambiguous"]==[wrong]
    old_id=fresh.entries[0].physical_id
    changed=replace(fresh,entries=tuple(replace(r,physical_id="fixture changed") if P.subject_id(r)==token else r
                                       for r in fresh.entries),
                    resources=tuple(replace(r,id="fixture changed") if r.id==old_id else r for r in fresh.resources))
    value=[changed]
    monkeypatch.setattr(I,"scan",lambda roots,*,cancelled:value[0])
    d=call(capsys,"preview","--root-kind","mediacore","--id",token,code=3,status="BLOCKED")
    assert d["missing_or_ambiguous"]==[token]
    value[0]=replace(fresh,entries=fresh.entries+(fresh.entries[0],))
    d=call(capsys,"preview","--root-kind","mediacore","--id",token,code=3,status="BLOCKED")
    assert d["missing_or_ambiguous"]==[token] and not d["scope_complete"]
    value[0]=replace(fresh,cancelled=True,
                     root_reports=tuple(replace(r,status="cancelled") for r in fresh.root_reports))
    d=call(capsys,"preview","--root-kind","mediacore","--id",token,code=3,status="BLOCKED")
    assert d["cancelled"] and not d["scope_complete"] and "items" not in d
    value[0]=snap  # unexpected omitted root/row in scoped provider result
    call(capsys,"preview","--root-kind","mediacore","--id",token,code=1,status="ERROR")
    value[0]=replace(fresh,root_reports=())
    call(capsys,"list","--root-kind","mediacore",code=1,status="ERROR")


@pytest.mark.parametrize("relative",[
    Path("."),Path("C:drive-relative.aex"),Path("..")/"outside.aex",
    Path("CON.aex"),Path("nested.")/"valid.aex",Path("nested ")/"valid.aex",
    Path("bad:stream.aex"),Path("bad*.aex"),Path("bad\x01.aex"),"plain-string.aex",
])
def test_scoped_rejects_malformed_relative_even_with_matching_resource(monkeypatch,capsys,snap,relative):
    roots=tuple(r.root for r in snap.root_reports)
    media=next(root for root in roots if root.kind=="mediacore")
    fresh=I.scan(I.Roots((media,),snap.ae_hosts))
    forged=replace(fresh.entries[0],relative=relative)
    bad=replace(fresh,entries=(forged,),resources=(I.PhysicalResource(
        forged.physical_id,forged.identity_kind,(forged.location,)),))
    monkeypatch.setattr(I,"windows_roots",lambda:I.Roots(roots,snap.ae_hosts))
    monkeypatch.setattr(I,"scan",lambda *a,**kw:bad)
    monkeypatch.setattr(cli,"_impact",no)
    d=call(capsys,"list","--root-kind","mediacore",code=1,status="ERROR")
    assert not d
    call(capsys,"preview","--root-kind","mediacore","--id",P.subject_id(forged),code=1,status="ERROR")


@pytest.mark.parametrize("mode",["foreign_path","missing","duplicate","foreign_id",
                                  "case_only","duplicate_location","extra_resource"])
def test_scoped_rejects_uncorrelated_resource_roster(monkeypatch,capsys,snap,mode):
    roots=tuple(r.root for r in snap.root_reports)
    media=next(root for root in roots if root.kind=="mediacore")
    fresh=I.scan(I.Roots((media,),snap.ae_hosts))
    omitted=next(row.location for row in snap.entries if row.root.kind=="presets")
    first,*other=fresh.resources
    if mode=="foreign_path":resources=(replace(first,locations=(omitted,)),*other)
    elif mode=="missing":resources=tuple(other)
    elif mode=="duplicate":resources=fresh.resources+(first,)
    elif mode=="foreign_id":resources=(replace(first,id="unexpected identity"),*other)
    elif mode=="case_only":resources=(replace(first,locations=(Path(str(first.locations[0]).upper()),)),*other)
    elif mode=="duplicate_location":resources=(replace(first,locations=first.locations+first.locations),*other)
    else:resources=fresh.resources+(I.PhysicalResource("foreign","file_id",(omitted,)),)
    malformed=replace(fresh,resources=resources)
    monkeypatch.setattr(I,"windows_roots",lambda:I.Roots(roots,snap.ae_hosts))
    monkeypatch.setattr(I,"scan",lambda *a,**kw:malformed)
    monkeypatch.setattr(cli,"_impact",no)
    assert not call(capsys,"list","--root-kind","mediacore",code=1,status="ERROR")
    call(capsys,"preview","--root-kind","mediacore","--id",P.subject_id(fresh.entries[0]),code=1,status="ERROR")


def test_scoped_accepts_valid_unicode_ordinary_names_and_distinct_resources(monkeypatch,capsys,tmp_path):
    a=tmp_path/"MediaCore А";b=tmp_path/"MediaCore Б"
    name="Эффект 日本語 2.aex"
    for folder in (a,b):
        folder.mkdir();(folder/name).write_bytes(b"identical fixture")
    roots=tuple(I.ScanRoot("mediacore",folder) for folder in (a,b))
    monkeypatch.setattr(I,"windows_roots",lambda:I.Roots(roots))
    d=call(capsys,"list","--root-kind","mediacore",code=4,status="PARTIAL")
    assert d["scope_complete"] and not d["complete"] and d["scope"]["selected_roots"]==2
    assert len({r["id"] for r in d["rows"]})==2
    assert {r["name"] for r in d["rows"]}=={name}
    assert {r["path"] for r in d["rows"]}=={str(a/name),str(b/name)}

