"""Manual registered-product handoff; synthetic registry/MSI and Settings acknowledgment only.

No actual Settings window, registry query, uninstall, elevation, or plugin file mutation.
"""
from dataclasses import replace
import json
import runpy
import sys

import pytest

from ae_plugin_installer import product_cli as C, registered_products as R
from test_registered_products import Reader, ROW, KEY, CODE, SID, OTHER
from test_cep_cli import Terminal


class Products(Reader):
    def __init__(self):
        super().__init__()
        self.checked=[]
        self.raw=[]
    def locations(self,code):
        self.raw.append(code)
        return self.extra|{(r.hive,r.view) for r in self.catalog if r.subkey.casefold()==code.casefold()}
    def postcheck_instances(self,code):
        assert code==CODE
        self.checked.append(code)
        return self.keys


def invoke(monkeypatch,args,answers="",*,tty_in=True,tty_out=True,callback=None,module=False):
    out=Terminal(tty=tty_out)
    err=Terminal()
    inp=Terminal(answers,tty=tty_in,on_read=(lambda:callback(out.getvalue(),inp.reads)) if callback else None)
    with monkeypatch.context() as m:
        m.setattr(sys,"stdin",inp);m.setattr(sys,"stdout",out);m.setattr(sys,"stderr",err)
        if module:
            m.setattr(sys,"argv",["ae_plugin_installer.product_cli",*args])
            m.delitem(sys.modules,"ae_plugin_installer.product_cli",raising=False)
            try:runpy.run_module("ae_plugin_installer.product_cli",run_name="__main__")
            except SystemExit as exc:code=exc.code
            else:pytest.fail("module entry did not exit")
        else:code=C.main(args)
    return code,out.getvalue(),err.getvalue(),inp.reads


def fixture(monkeypatch):
    f=Products()
    opens=[]
    monkeypatch.setattr(R,"_Native",lambda:f)
    def settings(*args,**kwargs):
        # Even the actual wrapper must pass a single literal Settings URI.
        assert args==("ms-settings:appsfeatures",) and not kwargs
        opens.append(args[0])
    monkeypatch.setattr(C.os,"startfile",settings)
    return f,opens


def confirmation(row=ROW):
    return "HANDOFF "+row.id+"\nCHECK\n"


def forbidden(*args,**kwargs):
    pytest.fail("unexpected native reader or Settings handoff")


def test_exact_registration_list_json_and_text_read_only(monkeypatch):
    f,opens=fixture(monkeypatch)
    code,out,err,reads=invoke(monkeypatch,["packages","list","--json"],tty_in=False,tty_out=False,module=True)
    data=json.loads(out)
    assert code==C.OK and not err and reads==0
    assert data["read_only"] is True and data["can_execute"] is False
    assert data["data"]["complete"] is True and data["data"]["membership_verified"] is False
    assert data["data"]["rows"]==[{"id":ROW.id,"name":ROW.name,"publisher":ROW.publisher,
                                  "version":ROW.version,"scope":"machine","registry_view":"64","msi_reported":True}]
    assert SID not in out and "Vendor" not in out and f.checked==[] and opens==[]
    code,out,err,reads=invoke(monkeypatch,["packages","list"],tty_in=False,tty_out=False)
    assert code==C.OK and ROW.id in out and ROW.name in out and not err and reads==0 and not opens


def test_incomplete_registration_list_is_not_empty_success(monkeypatch):
    f,opens=fixture(monkeypatch)
    f.rows=lambda *a: (_ for _ in ()).throw(OSError("PRIVATE registry error"))
    code,out,err,reads=invoke(monkeypatch,["packages","list","--json"],tty_in=False,tty_out=False)
    data=json.loads(out)
    assert code==C.BLOCKED and data["data"]["complete"] is False
    assert data["data"]["rows"]==[] and "PRIVATE" not in out and not opens and not reads


@pytest.mark.parametrize("args",[
    ["packages","handoff",CODE],["packages","handoff","entry-"+"a"*64],
    ["packages","handoff",r"C:\Windows"],["packages","handoff",ROW.id,"--yes"],
    ["packages","handoff",ROW.id,"--json"],["packages","--json","handoff",ROW.id],
    ["packages","--uninstall"],["packages","handoff",ROW.id,"--run"],
])
def test_invalid_or_batch_args_never_reach_provider(monkeypatch,args):
    monkeypatch.setattr(R,"_Native",forbidden)
    monkeypatch.setattr(C.os,"startfile",forbidden)
    code,_,err,reads=invoke(monkeypatch,args)
    assert code==C.INVALID and err and reads==0


@pytest.mark.parametrize("tty_in,tty_out",[(False,True),(True,False),(False,False)])
def test_handoff_tty_before_provider(monkeypatch,tty_in,tty_out):
    monkeypatch.setattr(R,"_Native",forbidden);monkeypatch.setattr(C.os,"startfile",forbidden)
    code,out,_,reads=invoke(monkeypatch,["packages","handoff",ROW.id],confirmation(),tty_in=tty_in,tty_out=tty_out)
    assert code==C.BLOCKED and "интерактивный терминал" in out and reads==0


def test_manual_handoff_module_entry_exact_absent_registration_only(monkeypatch):
    f,opens=fixture(monkeypatch)
    def inputs(text,reads):
        if reads==1:
            assert not opens and ROW.name in text and ROW.publisher in text and ROW.version in text
            assert "продукта целиком" in text and "Состав установленных файлов" in text
            assert "Universe" in text and ROW.id in text and SID not in text
        else:
            assert opens==["ms-settings:appsfeatures"] and "Pi ничего не удалял" in text
            # Imagine external USER action. Only a synthetic observer changes.
            f.catalog=[];f.keys=()
    code,out,err,reads=invoke(monkeypatch,["packages","handoff",ROW.id],confirmation(),callback=inputs,module=True)
    assert code==C.OK and reads==2 and not err and f.checked==[CODE,CODE]
    assert opens==["ms-settings:appsfeatures"]
    assert "Точная регистрация отсутствует" in out
    assert "Полное удаление пакета и его файлов не подтверждено" in out
    assert "не получает его код завершения" in out and SID not in out


@pytest.mark.parametrize("kind",["empty","decline","truncated","wrong_id"])
def test_decline_before_handoff_never_opens_or_observes(monkeypatch,kind):
    f,opens=fixture(monkeypatch)
    answer={"empty":"","decline":"no\n","truncated":"HANDOFF "+ROW.id,
            "wrong_id":"HANDOFF reg-"+"b"*64+"\n"}[kind]
    code,out,err,reads=invoke(monkeypatch,["packages","handoff",ROW.id],answer)
    assert code==C.BLOCKED and "переход отменён" in out and reads==1
    assert not opens and not f.checked and not err


def test_stale_registration_between_preview_and_handoff_refused(monkeypatch):
    f,opens=fixture(monkeypatch)
    def changed(_text,reads):
        assert reads==1 and not opens
        f.catalog=[replace(ROW,version="new")]
        f.properties["VersionString"]="new"
    code,out,_,reads=invoke(monkeypatch,["packages","handoff",ROW.id],confirmation(),callback=changed)
    assert code==C.BLOCKED and reads==1 and "изменились" in out
    assert not opens and not f.checked


def test_visually_indistinguishable_registrations_block_targeted_handoff(monkeypatch):
    f,opens=fixture(monkeypatch)
    f.catalog.append(replace(ROW,subkey=OTHER,view="32"))
    code,out,_,reads=invoke(monkeypatch,["packages","handoff",ROW.id],confirmation())
    assert code==C.BLOCKED and reads==0 and "Отказ" in out and not opens and not f.checked


@pytest.mark.parametrize("after,expected",[
    ("same","по-прежнему присутствует"),
    ("version","изменена либо неоднозначна"),
    ("filtered_away","изменена либо неоднозначна"),
    ("raw_absent_msi_present","изменена либо неоднозначна"),
    ("msi_absent_raw_present","изменена либо неоднозначна"),
    ("actor","согласованную повторную проверку"),
    ("denied","согласованную повторную проверку"),
])
def test_postcheck_keeps_present_conflicting_or_unverified_distinct(monkeypatch,after,expected):
    f,opens=fixture(monkeypatch)
    def external(_text,reads):
        if reads!=2:return
        assert opens==["ms-settings:appsfeatures"]
        if after=="version":
            f.catalog=[replace(ROW,version="new")]
            f.properties["VersionString"]="new"
        elif after=="filtered_away":
            f.catalog=[];f.extra=frozenset({("HKLM","64")})  # raw key remains
        elif after=="raw_absent_msi_present":f.catalog=[]
        elif after=="msi_absent_raw_present":f.keys=()
        elif after=="actor":f.who=(SID,"different-session")
        elif after=="denied":
            def denied(*a):raise OSError("PRIVATE registry")
            f.postcheck_instances=denied
    code,out,_,reads=invoke(monkeypatch,["packages","handoff",ROW.id],confirmation(),callback=external)
    assert code==C.PARTIAL and reads==2 and expected in out
    assert "Точная регистрация отсутствует" not in out and "PRIVATE" not in out
    assert "Полное удаление пакета и его файлов не подтверждено" in out


def test_non_msi_exact_registration_observation_never_as_msi_identity(monkeypatch):
    f,opens=fixture(monkeypatch)
    row=R.Registration("HKCU",SID,"64","BorisFxRegisteredSuite","Boris FX","Continuum","2026",r"C:\Vendor",False)
    f.catalog=[row]
    f.instances=f.postcheck_instances=forbidden
    def external(_text,reads):
        if reads==2:f.catalog=[]
    code,out,_,reads=invoke(monkeypatch,["packages","handoff",row.id],confirmation(row),callback=external)
    assert code==C.OK and reads==2 and opens==["ms-settings:appsfeatures"]
    assert "только запись регистрации" in out and "Точная регистрация отсутствует" in out
    assert "MSI-идентичность подтверждена" not in out
    assert "Полное удаление пакета и его файлов не подтверждено" in out


def test_settings_declined_or_eof_after_open_not_a_result(monkeypatch):
    f,opens=fixture(monkeypatch)
    f.postcheck_instances=forbidden
    code,out,_,reads=invoke(monkeypatch,["packages","handoff",ROW.id],"HANDOFF "+ROW.id+"\n")
    assert code==C.PARTIAL and reads==2 and opens==["ms-settings:appsfeatures"]
    assert "после внешней операции не проверена" in out
    assert "Точная регистрация отсутствует" not in out


def test_settings_open_failure_not_uninstall_and_no_readback(monkeypatch):
    f,opens=fixture(monkeypatch)
    def fail(*args):
        opens.append(args);raise OSError("PRIVATE shell diagnostic")
    monkeypatch.setattr(C.os,"startfile",fail)
    code,out,_,reads=invoke(monkeypatch,["packages","handoff",ROW.id],confirmation())
    assert code==C.BLOCKED and reads==1 and opens==[("ms-settings:appsfeatures",)]
    assert "не подтвердила открытие" in out and "PRIVATE" not in out and not f.checked


def test_read_only_session_one_shot_never_uses_forged_offer():
    f=Products();session=R.ManualProductSession(_reader=f)
    offer=session.prepare(ROW.id)
    foreign=replace(offer,route="foreign")
    assert not session.recheck(foreign)
    assert session.observe(offer).status=="not_verified"
    offer=session.prepare(ROW.id);assert session.recheck(offer)
    f.catalog=[];f.keys=()
    assert session.observe(offer)==R.ManualObservation(ROW.id,"registration_absent",True)
    assert session.observe(offer).status=="not_verified"
    assert f.checked==[CODE,CODE]


def test_documented_exact_msi_absence_only_at_first_index():
    reader=object.__new__(R._Native)
    observed=[]
    def missing(code,user,ctx,idx,*args):
        assert (code,user,ctx,idx)==(CODE,None,7,0)
        observed.append(True);return 1605
    reader.enum=missing
    assert reader.postcheck_instances(CODE)==() and observed==[True]
    # The existing preflight API is not loosened by the read-only postcheck.
    with pytest.raises(R.Refused):reader.instances(CODE)
    def partial(code,user,ctx,idx,buf,out,sid,size):
        if idx:return 1605
        out._obj.value=4;sid.value="";buf.value=CODE
        return 0
    reader.enum=partial
    with pytest.raises(R.Refused):reader.postcheck_instances(CODE)
    for status in (5,234,1610):
        reader.enum=lambda *args:status
        with pytest.raises(R.Refused):reader.postcheck_instances(CODE)
