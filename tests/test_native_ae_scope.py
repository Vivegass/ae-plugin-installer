"""W0c: read-only native integration on synthetic NTFS; never opens installed Adobe data."""
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
import os
import struct
import pytest

from ae_plugin_installer import ae_effect_display as d, inventory as inv, ui_preview
from ae_plugin_installer import native_ae_scope as s
from ae_plugin_installer.win_targets import FixtureVolume

pytestmark=pytest.mark.skipif(os.name!="nt",reason="Windows NTFS")


def version_exe(major=26, minor=3):
    from test_ae_effect_state import _pe
    # Resource-only native PE. Generate a valid image header for version.dll.
    import struct as st
    hdr=bytearray(st.pack("<HHH",0,52,0)+"VS_VERSION_INFO\0".encode("utf-16-le"))
    hdr.extend(bytes((-len(hdr))%4))
    hdr+=st.pack("<13I",0xfeef04bd,0x10000,(major<<16)|minor,(2<<16)|17,
                 (major<<16)|minor,(2<<16)|17,0x3f,0,0x40004,1,0,0,0)
    st.pack_into("<H",hdr,0,len(hdr))
    data=bytearray(_pe((1,1033,hdr),resource_type="X"))
    st.pack_into("<HH",data,0x400+12,0,1)
    st.pack_into("<I",data,0x400+16,16)  # RT_VERSION
    st.pack_into("<H",data,0x80+22,0x22)
    st.pack_into("<Q",data,0x98+24,0x140000000)
    st.pack_into("<II",data,0x98+32,0x1000,0x200)
    st.pack_into("<HH",data,0x98+40,6,0)
    st.pack_into("<HH",data,0x98+48,6,0)
    st.pack_into("<II",data,0x98+56,0x2000,0x400)
    st.pack_into("<H",data,0x98+68,3)
    section=0x98+240
    st.pack_into("<I",data,section+16,0x200)
    st.pack_into("<I",data,section+36,0x40000040)
    return bytes(data)+bytes(0x600-len(data))


@pytest.fixture
def tree(monkeypatch):
    from test_ae_effect_state import _pe,_pipl
    with FixtureVolume() as v:
        base=v._path
        pf=base/"live";profile=base/"copies"; roam=profile/"AppData"/"Roaming"
        host=pf/"Adobe"/"Adobe After Effects 2026"
        plug=host/"Support Files"/"Plug-ins"
        shared=pf/"Adobe"/"Common"/"Plug-ins"/"7.0"/"MediaCore"
        prefs=roam.joinpath(*s.r._PREF)
        files=[];dirs=[]
        def put(path,data):
            missing=[]
            now=path.parent
            while not now.exists():
                missing.append(now);now=now.parent
            for folder in reversed(missing):
                folder.mkdir();dirs.append(folder)
            path.write_bytes(data);files.append(path);return path
        exe=put(host/"Support Files"/"AfterFX.exe",version_exe())
        a=put(plug/"Example.aex",_pe((16000,1033,_pipl("Demo",525824))))
        b=put(shared/"Other.aex",_pe((16000,1033,_pipl("Other",525824))))
        put(prefs,b'["Demo 525824"]\r\n"isEnabled" = 00\r\n["Other 525824"]\r\n"isEnabled" = 01\r\n')
        records=(s._Registration(host,plug,shared),)
        monkeypatch.setattr(s,"_known_context",lambda w: s._Known(profile,roam,pf))
        monkeypatch.setattr(s,"_machine_records",lambda: records)
        roots=inv.collect_roots((host,),mediacore=shared)
        inventory=inv.scan(roots)
        selected=tuple(ui_preview.subject_id(e) for e in inventory.entries if e.kind=="aex")
        assert len(selected)==2
        req=d.DisplayRequest(s.registered_host_id(host),inventory.revision,"selection1",selected,selected[:1])
        try: yield v,host,plug,shared,profile,roam,prefs,exe,a,b,inventory,req
        finally:
            for path in reversed(files): path.unlink(missing_ok=True)
            for path in reversed(dirs): path.rmdir()


def test_explicit_registered_selection_reads_only_on_inspection(tree,monkeypatch):
    _,host,plug,shared,profile,roam,prefs,exe,a,b,inventory,req=tree
    data_reads=[]
    actual=s.r._slice
    def track(w,h,offset,n):
        data_reads.append(n)
        assert n<=64*1024
        return actual(w,h,offset,n)
    monkeypatch.setattr(s.r,"_slice",track)
    with s.open_registered_display(inventory,req) as admission:
        assert admission.reason=="ready" and not admission.skipped
        assert data_reads==[]
        with admission.port.begin(req) as session:
            assert session.scope.build=="26.3.2.17"
        calls=[]
        result=d.inspect_selected(req,admission.port,emit=calls.append)
        assert result.status is d.RunStatus.COMPLETE and calls
        seen={k.match_name:k.saved_flag for batch in calls for row in batch.rows for k in row.keys}
        assert seen=={"Demo":d.SavedFlag.OFF,"Other":d.SavedFlag.ON}
        assert data_reads
    with admission.port.begin(req) as expired: assert expired is None
    a.write_bytes(a.read_bytes())
    exe.write_bytes(exe.read_bytes())


@pytest.mark.parametrize("reason",["unregistered_host","unsupported_host_build","unverified_profile",
                                  "invalid_request","no_verified_candidates"])
def test_concrete_refusals_do_not_read_prefs_or_aex(tree,monkeypatch,reason):
    _,host,plug,shared,profile,roam,prefs,exe,a,b,inventory,req=tree
    if reason=="unregistered_host":monkeypatch.setattr(s,"_machine_records",lambda: ())
    if reason=="unsupported_host_build":exe.write_bytes(version_exe(25,6))
    if reason=="unverified_profile":monkeypatch.setattr(s,"_known_context",lambda w:s._Known(profile,profile.parent,host.parents[1]))
    if reason=="invalid_request":req=replace(req,inventory_revision="other")
    if reason=="no_verified_candidates":req=replace(req,subject_ids=("unissued",),visible_ids=())
    monkeypatch.setattr(s.r,"_slice",lambda *a:pytest.fail("unapproved file read"))
    with s.open_registered_display(inventory,req) as result:
        assert result.port is None and result.reason==reason


def test_wrong_shared_root_omits_only_shared_subject(tree,monkeypatch):
    _,host,plug,shared,profile,roam,prefs,exe,a,b,inventory,req=tree
    monkeypatch.setattr(s,"_machine_records",lambda:(s._Registration(host,plug,profile),))
    with s.open_registered_display(inventory,req) as result:
        assert result.reason=="partial" and result.port is not None and len(result.skipped)==1
        batches=[]
        run=d.inspect_selected(req,result.port,emit=batches.append)
        assert run.status is d.RunStatus.COMPLETE
        assert [k.match_name for batch in batches for row in batch.rows for k in row.keys]==["Demo"]


def test_stale_row_replacement_keeps_other_candidate(tree):
    _,host,plug,shared,profile,roam,prefs,exe,a,b,inventory,req=tree
    temp=a.with_suffix(".old")
    a.replace(temp)
    try:
        a.write_bytes(temp.read_bytes())
        with s.open_registered_display(inventory,req) as result:
            assert result.reason=="partial" and len(result.skipped)==1
            rows=[]
            assert d.inspect_selected(req,result.port,emit=rows.append).status is d.RunStatus.COMPLETE
            assert [k.match_name for z in rows for row in z.rows for k in row.keys]==["Other"]
    finally:temp.unlink()


def test_real_token_and_known_folder_names_no_profile_or_adobe_file_reads():
    # Only current OS token and path metadata from Shell/Userenv. Don't start the live issuer.
    w=s._Windows()
    sid,logon=s.r._token(w)
    result=s._known_context(w)
    assert sid.startswith("S-1-") and logon.startswith("session-")
    assert result.program.is_absolute() and result.roaming==result.profile/"AppData"/"Roaming"


def test_missing_prefs_reports_partial_and_never_adopts_late_file(tree):
    _,host,plug,shared,profile,roam,prefs,exe,a,b,inventory,req=tree
    prefs.unlink()
    with s.open_registered_display(inventory,req) as result:
        assert result.reason=="partial" and result.prefs_status=="prefs_unavailable" and not result.skipped
        prefs.write_bytes(b'["Demo 525824"]\r\n"isEnabled" = 01\r\n')
        batches=[]
        run=d.inspect_selected(req,result.port,emit=batches.append)
        assert run.status is d.RunStatus.COMPLETE
        states=[k.saved_flag for b in batches for row in b.rows for k in row.keys]
        assert states==[d.SavedFlag.UNKNOWN]*2


def test_prefs_is_pinned_until_refresh_closes_and_registration_change_discards(tree,monkeypatch):
    _,host,plug,shared,profile,roam,prefs,exe,a,b,inventory,req=tree
    original=prefs.read_bytes()
    with s.open_registered_display(inventory,req) as result:
        # A retained metadata handle is not an exclusive write lock; a live
        # Adobe process may still save. It must invalidate our original scope.
        with result.port.begin(req) as changed:
            assert changed.is_current(changed.scope,None)
            prefs.write_bytes(original.replace(b"= 00",b"= 01"))
            assert not changed.is_current(changed.scope,None)
    with s.open_registered_display(inventory,req) as result:
        with result.port.begin(req) as live:
            assert live.is_current(live.scope,None)
            monkeypatch.setattr(s,"_machine_records",lambda: ())
            assert not live.is_current(live.scope,None)
        emit=[]
        assert d.inspect_selected(req,result.port,emit=emit.append).status is d.RunStatus.UNAVAILABLE
        assert not emit
    prefs.write_bytes(original)


def test_native_registration_discovery_uses_hklm64_and_no_env_expansion(monkeypatch):
    import winreg
    base=r"SOFTWARE\Adobe\After Effects"
    app=r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\AfterFX.exe"
    host=Path(r"C:\Program Files\Adobe\Adobe After Effects 2026")
    local=host/"Support Files"/"Plug-ins"
    common=host.parents[1]/"Adobe"/"Common"/"Plug-ins"/"7.0"/"MediaCore"
    machine={base:{},base+"\\26.0":{"InstallPath":(str(host/"Support Files"),winreg.REG_SZ),
             "PluginInstallPath":(str(local)+"\\",winreg.REG_SZ),
             "CommonPluginInstallPath":(str(common),winreg.REG_SZ)},
             app:{"":(str(host/"Support Files"/"AfterFX.exe"),winreg.REG_SZ)}}
    @contextmanager
    def opened(parent,key,reserved=0,flags=0):
        assert flags==winreg.KEY_READ|winreg.KEY_WOW64_64KEY and not reserved
        path=key if parent is winreg.HKEY_LOCAL_MACHINE else parent+"\\"+key
        if path not in machine:raise FileNotFoundError
        yield path
    def value(key,name):
        if name not in machine[key]:raise FileNotFoundError
        return machine[key][name]
    monkeypatch.setattr(winreg,"OpenKey",opened);monkeypatch.setattr(winreg,"QueryValueEx",value)
    monkeypatch.setattr(winreg,"QueryInfoKey",lambda h:(2,0,0))
    monkeypatch.setattr(winreg,"EnumKey",lambda h,i:("26.0","25.6")[i])
    assert s._machine_records()==(s._Registration(host,local,common),s._Registration(host,None,None))
    machine[base+"\\26.0"]["CommonPluginInstallPath"]=("%OTHERPROFILE%\\X",winreg.REG_EXPAND_SZ)
    assert s._machine_records()[0].shared is False


@pytest.mark.parametrize("edition,custom,reason", [
    ("Adobe After Effects (Beta)",False,"unsupported_host_edition"),
    ("Adobe After Effects 2026 Beta",False,"unsupported_host_edition"),
    ("Adobe After Effects 2025",False,"unsupported_host_edition"),
    ("Adobe After Effects 2026",True,"unsupported_install_location"),
])
def test_parallel_registration_never_adopts_another_editions_prefs(tree,monkeypatch,edition,custom,reason):
    """Same 26.3 file version, same MediaCore binary; only one proven prefs namespace."""
    from contextlib import ExitStack
    v,standard,local,shared,profile,roaming,prefs,exe,a,b,_,_=tree
    with ExitStack() as cleanup:
        def mkdir(path):
            path.mkdir()
            cleanup.callback(path.rmdir)
            return path
        parent=mkdir(v._path/"vault"/"Adobe") if custom else standard.parent
        alternate=mkdir(parent/edition)
        support=mkdir(alternate/"Support Files")
        other_local=mkdir(support/"Plug-ins")
        variant=support/"AfterFX.exe"
        variant.write_bytes(exe.read_bytes())
        cleanup.callback(variant.unlink)
        monkeypatch.setattr(s,"_machine_records",lambda:(
            s._Registration(standard,local,shared),s._Registration(alternate,other_local,shared)))
        inventory=inv.scan(inv.collect_roots((standard,alternate),mediacore=shared))
        row=next(ui_preview.subject_id(entry) for entry in inventory.entries if entry.location==b)
        requested=d.DisplayRequest(s.registered_host_id(alternate),inventory.revision,"parallel",(row,))
        opened=[]
        normal=s._Pins.dir
        def track(pins,path):
            if path==roaming or roaming in path.parents:opened.append(path)
            return normal(pins,path)
        monkeypatch.setattr(s._Pins,"dir",track)
        batches=[]
        with s.open_registered_display(inventory,requested) as blocked:
            run=d.inspect_selected(requested,blocked.port,emit=batches.append)
            flags=[k.saved_flag.value for batch in batches for r in batch.rows for k in r.keys]
            assert (blocked.reason,flags)==(reason,[])
            assert blocked.port is None and blocked.prefs_status=="not_requested"
            assert run.status is d.RunStatus.UNAVAILABLE and not opened
        release_request=replace(requested,host_id=s.registered_host_id(standard))
        with s.open_registered_display(inventory,release_request) as admitted:
            assert admitted.reason=="ready" and admitted.prefs_status=="pinned"
            assert d.inspect_selected(release_request,admitted.port,emit=batches.append).status is d.RunStatus.COMPLETE
            assert [k.saved_flag for z in batches for r in z.rows for k in r.keys]==[d.SavedFlag.ON]
