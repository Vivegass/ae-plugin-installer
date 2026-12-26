"""Human AEX Explorer handoff: only disposable NTFS files, stubbed Shell/TTY."""
from contextlib import contextmanager
from dataclasses import replace
import ctypes
import json
from pathlib import Path
import os

import pytest

from ae_plugin_installer import aex_handoff_cli as A, product_cli as C
from ae_plugin_installer import inventory as I, native_ae_scope as S
from ae_plugin_installer import native_user_history as N, ui_preview as P
from test_native_ae_scope import tree


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows read-only NTFS observation")


def no(*args, **kwargs):
    pytest.fail("unwanted provider/Explorer call")


@pytest.fixture
def rig(tree, monkeypatch):
    volume, host, plug, shared, profile, _, _, _, _, leaf, snapshot, _ = tree
    roots = I.Roots(tuple(r.root for r in snapshot.root_reports), snapshot.ae_hosts)
    # Test-only current-user authority in allocator-minted path. Neither an
    # actual user profile nor a production TTY is claimed by this fixture.
    @contextmanager
    def actor(w):
        sid, logon = S.r._token(w)
        session, luid = logon.removeprefix("session-").split("-logon-")
        yield N._Scope(sid, session + ":" + luid, profile/"AppData"/"Local")
    monkeypatch.setattr(N, "_authority", actor)
    monkeypatch.setattr(I, "windows_roots", lambda: roots)
    scoped = I.scan(I.Roots(tuple(r for r in roots.roots if r.kind=="mediacore"), roots.ae_hosts))
    row, = tuple(r for r in scoped.entries if r.location == leaf)
    token = P.subject_id(row)
    opened=[]
    monkeypatch.setattr(C, "_manual_terminal", lambda: True)
    def show(path):
        assert path==leaf
        opened.append(path)
    monkeypatch.setattr(A, "_show_exact_selection", show)
    holding=shared.parent/"ManualFixtureHold"
    assert not holding.exists() and volume._path in holding.parents
    holding.mkdir()
    original=leaf.read_bytes(); ident=(leaf.stat().st_dev,leaf.stat().st_ino)
    try:
        yield leaf, holding/leaf.name, original, ident, token, opened, scoped, row
    finally:
        # External test fixture operations only; restore this just-created leaf
        # for the original fixture's own cleanup, never touch a real plugin.
        moved=holding/leaf.name
        if moved.exists():
            if leaf.exists(): leaf.unlink()
            moved.rename(leaf)
        holding.rmdir()


def args(token):
    return ["aex","handoff","--root-kind","mediacore","--id",token]


def test_real_synthetic_external_roundtrip_via_complete_cli(rig,monkeypatch,capsys):
    leaf,held,data,identity,token,opened,_,_=rig
    calls=[]
    def user(prompt):
        # Human steps are deliberately simulated only in a freshly minted
        # fixture, outside the handoff implementation. No real Explorer call.
        calls.append(prompt)
        if prompt=="OPEN "+token:
            assert not opened and leaf.read_bytes()==data
        elif prompt=="CHECK":
            assert opened==[leaf]
            leaf.rename(held)  # test-only external move after read handles closed
            assert not leaf.exists() and held.read_bytes()==data
        elif prompt=="RESTORE CHECK":
            held.rename(leaf)  # test-only external restore
            assert not held.exists() and leaf.read_bytes()==data
        else: pytest.fail(prompt)
        return True
    monkeypatch.setattr(C,"_manual_answer",user)
    assert C.main(args(token))==0
    assert calls==["OPEN "+token,"CHECK","RESTORE CHECK"] and opened==[leaf]
    assert leaf.read_bytes()==data and (leaf.stat().st_dev,leaf.stat().st_ino)==identity
    assert not held.exists()
    out=capsys.readouterr().out
    assert "исходное имя отсутствует" in out and "физический ID" in out
    assert "Pi не перемещал и не восстанавливал файл" in out and "Это не карантин" in out


def test_tty_invalid_or_refused_never_reaches_observer(monkeypatch,capsys):
    monkeypatch.setattr(C,"_manual_terminal",lambda:False)
    monkeypatch.setattr(A,"_selected",no);monkeypatch.setattr(A,"_observe",no)
    monkeypatch.setattr(A,"_show_exact_selection",no)
    token="entry-"+"a"*64
    assert C.main(args(token))==3
    assert "интерактивный терминал" in capsys.readouterr().out
    for extra in (["--yes"],["--json"],["--path","C:\\anything"],["--id",token]):
        # A repeat --id must also be rejected rather than silently choose last.
        with pytest.raises(SystemExit) as exc:
            C.main(args(token)+extra)
        assert exc.value.code==2
        capsys.readouterr()


def test_decline_stale_and_api_failure_without_file_change(rig,monkeypatch,capsys):
    leaf,held,data,identity,token,opened,_,_=rig
    monkeypatch.setattr(C,"_manual_answer",lambda prompt:False)
    assert C.main(args(token))==3 and not opened and leaf.read_bytes()==data
    capsys.readouterr()
    def change(prompt):
        assert prompt=="OPEN "+token
        leaf.write_bytes(data+b"external fixture modification")
        return True
    monkeypatch.setattr(C,"_manual_answer",change)
    assert C.main(args(token))==3 and not opened
    leaf.write_bytes(data)
    # Fresh ID for a newly scanned row, even if metadata revision changed.
    snapshot,_=C._snapshot(type("Args",(),{"root_kind":"mediacore","scan_seconds":15})())
    token=P.subject_id(next(r for r in snapshot.entries if r.location==leaf))
    monkeypatch.setattr(C,"_manual_answer",lambda _:True)
    def rejected(path):
        assert path==leaf
        raise RuntimeError("PRIVATE")
    monkeypatch.setattr(A,"_show_exact_selection",rejected)
    assert C.main(args(token))==4
    out=capsys.readouterr().out
    assert "UNKNOWN" in out and "PRIVATE" not in out
    assert leaf.read_bytes()==data and (leaf.stat().st_dev,leaf.stat().st_ino)==identity and not held.exists()


@pytest.mark.parametrize("mode",["replacement","other_member","no_check"])
def test_external_uncertainty_never_claims_absence_or_restore(rig,monkeypatch,capsys,mode):
    leaf,held,data,identity,token,opened,_,_=rig
    extra=leaf.parent/"ExternalFixtureNew.txt"
    def user(prompt):
        if prompt=="OPEN "+token:return True
        assert prompt=="CHECK"
        if mode=="no_check":return False
        leaf.rename(held)  # external, disposable synthetic action
        if mode=="replacement":leaf.write_bytes(data)
        else:extra.write_bytes(b"fixture unrelated change")
        return True
    monkeypatch.setattr(C,"_manual_answer",user)
    try:
        assert C.main(args(token))==4
        out=capsys.readouterr().out
        assert "UNKNOWN" in out and "исходное имя отсутствует" not in out
        assert opened==[leaf]
    finally:
        if extra.exists():extra.unlink()
        if held.exists():
            if leaf.exists():leaf.unlink()
            held.rename(leaf)
    assert leaf.read_bytes()==data and (leaf.stat().st_dev,leaf.stat().st_ino)==identity


def test_parent_scope_drift_and_duplicate_are_unknown(rig):
    leaf,held,data,identity,token,opened,snapshot,row=rig
    before=A._observe(snapshot,row)
    fake=replace(before,chain=("different parent",),state=None,fs_id=None,generation=None,
                 roster=tuple(x for x in before.roster if x[0]!=leaf.name))
    assert A._classify(before,fake,leaf.name)=="unknown"
    fake=replace(before,roster=before.roster+(("unknown duplicate.aex",False),))
    assert A._classify(before,fake,leaf.name)=="unknown"
    assert A._classify(before,replace(before,authority=("other account",)),leaf.name)=="unknown"
    assert leaf.read_bytes()==data and (leaf.stat().st_dev,leaf.stat().st_ino)==identity


@pytest.mark.parametrize("mode",["ok","foreign_roundtrip","shell_failure","com_failure"])
def test_documented_shell_api_only_exact_pidl_and_cleanup(monkeypatch,tmp_path,mode):
    # No native shell activity; fake ONLY the documented read-only selection APIs.
    path=tmp_path/"OwnedFixture.aex"
    events=[]
    class Fn:
        def __init__(self,fun):self.fun=fun
        def __call__(self,*args):return self.fun(*args)
    def init(p,flags):
        assert p is None and flags==2;events.append("init")
        return -1 if mode=="com_failure" else 0
    def create(text):
        assert text==str(path);events.append("pidl")
        return 17
    def roundtrip(pidl,buf):
        assert pidl==17;events.append("roundtrip")
        buf.value=str(path if mode!="foreign_roundtrip" else path.with_name("Other.aex"))
        return 1
    def select(pidl,cidl,array,flags):
        assert (pidl,cidl,array,flags)==(17,0,None,0)
        events.append("select")
        return -1 if mode=="shell_failure" else 0
    def free(pidl):
        assert pidl==17;events.append("free")
    ole=type("Ole",(),{})()
    ole.CoInitializeEx=Fn(init);ole.CoUninitialize=Fn(lambda:events.append("uninit"))
    shell=type("Shell",(),{})()
    shell.ILCreateFromPathW=Fn(create);shell.SHGetPathFromIDListW=Fn(roundtrip)
    shell.SHOpenFolderAndSelectItems=Fn(select);shell.ILFree=Fn(free)
    def dll(name,*,winmode):
        assert winmode==0x800 and name in ("ole32","shell32")
        return ole if name=="ole32" else shell
    monkeypatch.setattr(ctypes,"WinDLL",dll)
    if mode=="ok":
        A._show_exact_selection(path)
    else:
        with pytest.raises(A._Refused):A._show_exact_selection(path)
    if mode=="com_failure":assert events==["init"]
    elif mode=="foreign_roundtrip":assert events==["init","pidl","roundtrip","free","uninit"]
    else:assert events==["init","pidl","roundtrip","select","free","uninit"]

