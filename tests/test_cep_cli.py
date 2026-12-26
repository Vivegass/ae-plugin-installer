"""Headless CEP command tests on the existing synthetic, ordinary-profile NTFS fixture.

No native shell/real profile is resolved. No Qt, extra child process or elevation.
"""
from io import StringIO
from pathlib import Path
import re
import runpy
import sys

import pytest

from ae_plugin_installer import cep_cli as C
from ae_plugin_installer import native_cep_admission as A, native_cep_quarantine as Q
from ae_plugin_installer import user_history_store as H, win_targets as nt
from test_native_cep_admission import tree, Ctl, make_dir
from test_native_cep_quarantine import package


class Terminal(StringIO):
    def __init__(self, value="", *, tty=True, on_read=None):
        super().__init__(value)
        self.tty=tty
        self.on_read=on_read
        self.reads=0

    def isatty(self):
        return self.tty

    def readline(self, size=-1):
        self.reads += 1
        if self.on_read is not None:
            self.on_read()
        return super().readline(size)


def invoke(monkeypatch, args, answer="", *, tty_in=True, tty_out=True, before_read=None,
           module=False):
    out=Terminal(tty=tty_out)
    inp=Terminal(answer,tty=tty_in,on_read=(lambda:before_read(out.getvalue())) if before_read else None)
    err=Terminal()
    with monkeypatch.context() as m:
        m.setattr(sys,"stdin",inp);m.setattr(sys,"stdout",out);m.setattr(sys,"stderr",err)
        if module:
            # Exercise the actual python -m entry without another executable.
            m.setattr(sys,"argv",["ae_plugin_installer.cep_cli",*args])
            m.delitem(sys.modules,"ae_plugin_installer.cep_cli",raising=False)
            try:
                runpy.run_module("ae_plugin_installer.cep_cli",run_name="__main__")
            except SystemExit as exc:
                code=exc.code
            else:
                pytest.fail("module entry did not exit")
        else:
            try:code=C.main(args)
            except SystemExit as exc:code=exc.code
    return code,out.getvalue()+err.getvalue(),inp.reads


def op_in(output):
    rows=set(re.findall(r"op-[0-9a-f]{32}",output))
    assert len(rows)==1
    return rows.pop()


def good_answer(folder):
    return "QUARANTINE "+folder.name+"\n"


def slot_for(home,operation):
    return home/H.APP_DIR/Q._STORE/operation


def forbid_services(monkeypatch):
    def blocked(*_a,**_k):
        pytest.fail("provider reached before argument/terminal validation")
    monkeypatch.setattr(A,"current_user_cep",blocked)
    monkeypatch.setattr(Q,"current_user_cep_quarantine",blocked)


@pytest.mark.parametrize("args",[
    ["quarantine","C:\\Windows\\bad"],["quarantine","A"*64],
    ["quarantine","a"*64,"--yes"],["quarantine","a"*64,"--sandbox","C:\\bad"],
    ["restore","..\\panel"],["inspect","OP-"+"a"*32],["list","--yes"],
    ["restore","op-"+"a"*32,"--yes"],["delete","a"*64],
])
def test_invalid_arguments_never_touch_provider(monkeypatch,args):
    forbid_services(monkeypatch)
    code,_,reads=invoke(monkeypatch,args)
    assert code==C.USAGE and reads==0


@pytest.mark.parametrize("command",["quarantine","restore"])
@pytest.mark.parametrize("tty_in,tty_out",[(False,True),(True,False),(False,False)])
def test_mutation_requires_two_tty_streams_before_native_access(monkeypatch,command,tty_in,tty_out):
    forbid_services(monkeypatch)
    key="a"*64 if command=="quarantine" else "op-"+"a"*32
    code,out,reads=invoke(monkeypatch,[command,key],"ignored\n",tty_in=tty_in,tty_out=tty_out)
    assert code==C.REFUSED and "интерактивный терминал" in out and reads==0


def test_read_only_commands_headless_module_entry(package,monkeypatch):
    # GUI test collection may already have imported Qt. Reject even cached imports here.
    import builtins
    original_import = builtins.__import__
    def headless(name, *args, **kwargs):
        assert name.split(".", 1)[0] != "PySide6"
        return original_import(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", headless)
    before_modules = set(sys.modules)
    folder,home,key=package;uid=folder.stat().st_ino
    code,text,reads=invoke(monkeypatch,["list"],tty_in=False,tty_out=False,module=True)
    assert code==C.OK and key in text and folder.name in text and "кандидаты" in text
    assert reads==0 and not list(home.iterdir()) and folder.stat().st_ino==uid
    code,text,reads=invoke(monkeypatch,["history"],tty_in=False,tty_out=False)
    assert code==C.OK and "не доказательство" in text and reads==0 and not list(home.iterdir())
    code,text,reads=invoke(monkeypatch,["inspect","op-"+"a"*32],tty_in=False,tty_out=False)
    assert code==C.REFUSED and reads==0 and folder.stat().st_ino==uid and not list(home.iterdir())
    assert not any(n=="PySide6" or n.startswith("PySide6.") for n in set(sys.modules)-before_modules)


def test_real_synthetic_ntfs_quarantine_restore_identity_and_receipt(package,monkeypatch):
    folder,home,key=package
    marker=folder/"user preset.txt";marker.write_bytes(b"fixture user settings")
    uid=folder.stat().st_ino;fid=marker.stat().st_ino
    def before(text):
        assert "ПРЕДПРОСМОТР" in text and folder.name in text and "user preset.txt" in text
        assert "вся текущая папка" in text and "Запуск хоста" in text
        assert folder.stat().st_ino==uid and not list(home.iterdir())
    code,text,reads=invoke(monkeypatch,["quarantine",key],good_answer(folder),before_read=before)
    assert code==C.OK and reads==1 and "observed_in_quarantine" in text
    op=op_in(text);slot=slot_for(home,op)
    assert not folder.exists() and (slot/"panel").stat().st_ino==uid
    assert (slot/"panel"/marker.name).stat().st_ino==fid
    assert (slot/"panel"/marker.name).read_bytes()==b"fixture user settings"
    assert (slot/"backup.bin").is_file() and (slot/"prepared.json").is_file() and (slot/"quarantined.ok").is_file()
    code,text,reads=invoke(monkeypatch,["history"],tty_in=False,tty_out=False)
    assert code==C.OK and op in text and "quarantined_recorded" in text and reads==0
    code,text,reads=invoke(monkeypatch,["inspect",op],tty_in=False,tty_out=False)
    assert code==C.OK and "observed_in_quarantine" in text and reads==0
    def before_restore(text):
        assert op in text and folder.name in text and "user preset.txt" in text
        assert not folder.exists() and (slot/"panel").stat().st_ino==uid
    code,text,reads=invoke(monkeypatch,["restore",op],"RESTORE "+op+"\n",before_read=before_restore)
    assert code==C.OK and "observed_restored" in text and reads==1
    assert folder.stat().st_ino==uid and marker.stat().st_ino==fid and marker.read_bytes()==b"fixture user settings"
    assert not (slot/"panel").exists() and (slot/"backup.bin").is_file() and (slot/"restored.ok").is_file()


@pytest.mark.parametrize("kind",["empty","decline","exact_no_newline","extra","lowercase"])
def test_decline_eof_truncated_or_ambiguous_confirmation_no_move(package,monkeypatch,kind):
    folder,home,key=package;uid=folder.stat().st_ino
    expected=good_answer(folder)
    answer={"empty":"","decline":"no\n","exact_no_newline":expected.rstrip("\n"),
            "extra":expected.rstrip("\n")+" extra\n","lowercase":expected.lower()}[kind]
    code,text,reads=invoke(monkeypatch,["quarantine",key],answer)
    assert code==C.REFUSED and "Отменено" in text and reads==1
    assert folder.stat().st_ino==uid and not list(home.iterdir())


def test_stale_key_not_dispatched(package,monkeypatch):
    folder,home,key=package
    manifest=folder/"CSXS"/"manifest.xml";manifest.write_bytes(manifest.read_bytes()+b"\n")
    code,text,reads=invoke(monkeypatch,["quarantine",key],good_answer(folder))
    assert code==C.REFUSED and reads==0 and "Перенос не запускался" in text
    assert folder.exists() and not list(home.iterdir())


@pytest.mark.parametrize("change",["files","host"])
def test_change_after_preview_never_claims_success_or_retries(package,monkeypatch,change):
    folder,home,key=package;uid=folder.stat().st_ino;calls=[]
    original=Q.CurrentUserCEPQuarantine.apply
    def tracked(self,*args,**kwargs):
        calls.append(True)
        return original(self,*args,**kwargs)
    monkeypatch.setattr(Q.CurrentUserCEPQuarantine,"apply",tracked)
    def before(_text):
        if change=="files":(folder/"late.txt").write_bytes(b"late")
        else:monkeypatch.setattr(A.AE,"_toolhelp_snapshot",
                                lambda:A.AE.ProcessTable(((17,"CEPHtmlEngine.exe"),),True))
    code,text,reads=invoke(monkeypatch,["quarantine",key],good_answer(folder),before_read=before)
    assert code==C.REVIEW and "Результат не подтверждён" in text and "Не повторяйте" in text
    assert "Подтверждено: вся папка" not in text and calls==[True] and reads==1
    assert folder.stat().st_ino==uid and (folder/"index.html").is_file()


def test_restore_never_overwrites_occupied_original(package,monkeypatch):
    folder,home,key=package;uid=folder.stat().st_ino
    code,text,_=invoke(monkeypatch,["quarantine",key],good_answer(folder))
    assert code==C.OK
    op=op_in(text);slot=slot_for(home,op)
    def before(_text):
        make_dir(nt._Windows(),folder.parent,folder.name)
        (folder/"replacement.txt").write_bytes(b"replacement")
    code,text,reads=invoke(monkeypatch,["restore",op],"RESTORE "+op+"\n",before_read=before)
    assert code==C.REVIEW and "Не повторяйте" in text and "Подтверждено: вся папка" not in text and reads==1
    assert (folder/"replacement.txt").read_bytes()==b"replacement"
    assert (slot/"panel").stat().st_ino==uid and (slot/"panel"/"index.html").is_file()


def test_lost_ack_after_actual_synthetic_move_stays_unknown(package,monkeypatch):
    folder,home,key=package;uid=folder.stat().st_ino;calls=[]
    original=Q.CurrentUserCEPQuarantine.apply
    def lost(self,*args,**kw):
        calls.append(original(self,*args,**kw))
        raise RuntimeError("PRIVATE diagnostic")
    with monkeypatch.context() as m:
        m.setattr(Q.CurrentUserCEPQuarantine,"apply",lost)
        code,text,reads=invoke(m,["quarantine",key],good_answer(folder))
    assert code==C.REVIEW and len(calls)==1 and reads==1
    assert "Не повторяйте" in text and "PRIVATE" not in text and "Подтверждено: вся папка" not in text
    op=calls[0].operation;assert not folder.exists() and (slot_for(home,op)/"panel").stat().st_ino==uid
    code,text,_=invoke(monkeypatch,["inspect",op],tty_in=False,tty_out=False)
    assert code==C.OK and "observed_in_quarantine" in text


@pytest.mark.parametrize("failure",["foreign","interrupt"])
def test_wrong_or_missing_result_never_claims_success(package,monkeypatch,failure):
    folder,home,key=package;calls=[]
    def broken(*a,**k):
        calls.append(True)
        if failure=="interrupt":raise KeyboardInterrupt
        return Q.Result("op-"+"a"*32,"restored")
    monkeypatch.setattr(Q.CurrentUserCEPQuarantine,"apply",broken)
    code,text,reads=invoke(monkeypatch,["quarantine",key],good_answer(folder))
    assert code==C.REVIEW and reads==1 and calls==[True]
    assert "Не повторяйте" in text and "Подтверждено: вся папка" not in text
    assert folder.exists() and not list(home.iterdir())


def test_independent_observation_is_required_even_after_confirmed_receipt(package,monkeypatch):
    folder,home,key=package;uid=folder.stat().st_ino;seen=[]
    def wrong(self,operation,control):
        seen.append((self,operation))
        return Q.RecoveryObservation(operation,"quarantined_recorded","observed_in_quarantine",True,True)
    with monkeypatch.context() as m:
        m.setattr(Q.CurrentUserCEPQuarantine,"inspect_operation",wrong)
        code,text,_=invoke(m,["quarantine",key],good_answer(folder))
    assert code==C.REVIEW and len(seen)==1 and "Получена запись" in text and "Подтверждено: вся папка" not in text
    op=seen[0][1]
    assert not folder.exists() and (slot_for(home,op)/"panel").stat().st_ino==uid
    assert Q.current_user_cep_quarantine().inspect_operation(op,Ctl()).status=="observed_in_quarantine"


def test_replayed_old_receipt_cannot_confirm_new_quarantine(package,monkeypatch):
    folder,home,key=package
    code,text,_=invoke(monkeypatch,["quarantine",key],good_answer(folder));assert code==C.OK
    op=op_in(text)
    code,_,_=invoke(monkeypatch,["restore",op],"RESTORE "+op+"\n");assert code==C.OK
    key=A.current_user_cep().discover(Ctl()).panels[0].key
    calls=[]
    def replay(*a,**kw):
        calls.append(True);return Q.Result(op,"quarantined")
    monkeypatch.setattr(Q.CurrentUserCEPQuarantine,"apply",replay)
    code,text,_=invoke(monkeypatch,["quarantine",key],good_answer(folder))
    assert code==C.REVIEW and calls==[True] and "Подтверждено: вся папка" not in text
    assert folder.exists() and not (slot_for(home,op)/"panel").exists()


def test_unknown_restore_receipt_or_unconfirmed_history_no_consent(package,monkeypatch):
    folder,home,key=package;uid=folder.stat().st_ino
    code,text,reads=invoke(monkeypatch,["restore","op-"+"a"*32],"RESTORE op-"+"a"*32+"\n")
    assert code==C.REFUSED and reads==0 and folder.stat().st_ino==uid and not list(home.iterdir())


def test_quarantine_receipt_exact_inverse_preview_never_applied(package,monkeypatch):
    folder,home,key=package;uid=folder.stat().st_ino;applied=[];proofs=[]
    real_apply=Q.CurrentUserCEPQuarantine.apply
    real_preview=Q.CurrentUserCEPQuarantine.preview_restore
    def track_apply(self,ticket,control,**kw):
        applied.append((self,ticket))
        return real_apply(self,ticket,control,**kw)
    def track_preview(self,op,control):
        proof=real_preview(self,op,control)
        proofs.append((self,op,proof))
        return proof
    monkeypatch.setattr(Q.CurrentUserCEPQuarantine,"apply",track_apply)
    monkeypatch.setattr(Q.CurrentUserCEPQuarantine,"preview_restore",track_preview)
    code,text,reads=invoke(monkeypatch,["quarantine",key],good_answer(folder))
    assert code==C.OK and reads==1 and len(applied)==len(proofs)==1
    svc,ticket=applied[0];other,op,proof=proofs[0]
    assert svc is not other and ticket.action=="quarantine" and proof.action=="restore"
    assert (ticket.folder,ticket.bundle,ticket.tree,ticket.observed_files,ticket.bytes)==(
        proof.folder,proof.bundle,proof.tree,proof.observed_files,proof.bytes)
    assert "Связь записи с исходной папкой" in text
    slot=slot_for(home,op)
    assert not folder.exists() and (slot/"panel").stat().st_ino==uid
    assert (slot/"quarantined.ok").exists() and not (slot/"restore-prepared").exists()
    assert not (slot/"restored.ok").exists()
    assert len(Q.current_user_cep_quarantine().list_operations(Ctl()))==1


@pytest.mark.parametrize("field",["folder_bundle","tree","files","bytes","scope","restart_race","owner_evidence"])
def test_mismatched_inverse_receipt_fails_closed_even_after_real_move(package,monkeypatch,field):
    from dataclasses import replace
    folder,home,key=package;uid=folder.stat().st_ino;calls=[]
    real=Q.CurrentUserCEPQuarantine.preview_restore
    def altered(self,op,control):
        proof=real(self,op,control);calls.append(op)
        changes={
            "folder_bundle":{"folder":"com.example.other","bundle":"com.example.other"},
            "tree":{"tree":"0"*64 if proof.tree!="0"*64 else "1"*64},
            "files":{"observed_files":proof.observed_files+("unexpected.txt",)},
            "bytes":{"bytes":proof.bytes+1},
            "scope":{"scope":"foreign_scope"},
            "restart_race":{"restart_race":"different_race"},
            "owner_evidence":{"owner_evidence":True},
        }[field]
        return replace(proof,**changes)
    monkeypatch.setattr(Q.CurrentUserCEPQuarantine,"preview_restore",altered)
    code,text,reads=invoke(monkeypatch,["quarantine",key],good_answer(folder))
    assert code==C.REVIEW and reads==1 and len(calls)==1
    assert "Не повторяйте" in text and "Подтверждено: вся папка" not in text
    slot=slot_for(home,calls[0])
    assert not folder.exists() and (slot/"panel").stat().st_ino==uid
    assert not (slot/"restore-prepared").exists()


def test_host_starts_before_inverse_readback_requires_review(package,monkeypatch):
    folder,home,key=package;uid=folder.stat().st_ino;calls=[]
    real=Q.CurrentUserCEPQuarantine.preview_restore
    def late_host(self,op,control):
        calls.append(op)
        monkeypatch.setattr(A.AE,"_toolhelp_snapshot",
                            lambda:A.AE.ProcessTable(((17,"CEPHtmlEngine.exe"),),True))
        return real(self,op,control)
    monkeypatch.setattr(Q.CurrentUserCEPQuarantine,"preview_restore",late_host)
    code,text,reads=invoke(monkeypatch,["quarantine",key],good_answer(folder))
    assert code==C.REVIEW and reads==1 and len(calls)==1
    assert "Не повторяйте" in text and "After Effects и CEP закрыты" in text
    assert "Подтверждено: вся папка" not in text
    slot=slot_for(home,calls[0])
    assert not folder.exists() and (slot/"panel").stat().st_ino==uid
    assert (slot/"quarantined.ok").exists() and not (slot/"restore-prepared").exists()


@pytest.mark.parametrize("reason,word",[
    ("wrong_owner","владелец"),
    ("untrusted_writer","запись разрешена"),
    ("unprotected_acl","DACL"),
    ("unrecognized_dacl","списка прав"),
    ("unsupported_ace","неподдерживаемый формат"),
    ("noninteractive_token","интерактивный сеанс"),
    ("unsupported_token","обычный токен"),
    ("shell_unavailable","интерактивной оболочки"),
    ("known_folder_unavailable","папку профиля"),
    ("redirected_profile","LocalAppData"),
    ("unexpected_home_layout","AppData"),
    ("mapped_volume","локальному тому"),
    ("not_plain_ntfs","NTFS"),
    ("unverified_user_volume","единый том"),
    ("thread_token_unverified","подмены токена"),
])
def test_known_list_refusals_show_only_fixed_actual_reason(monkeypatch,reason,word):
    class Service:
        def discover(self,control):
            raise H.Unavailable(reason)
    monkeypatch.setattr(A,"current_user_cep",lambda:Service())
    monkeypatch.setattr(Q,"current_user_cep_quarantine",lambda:pytest.fail("unexpected vault"))
    code,text,reads=invoke(monkeypatch,["list"],tty_in=False,tty_out=False)
    assert code==C.REFUSED and reads==0
    assert "Чтение списка CEP не завершено" in text
    assert word in text and f"[код: {reason}]" in text
    assert "Перенос не запускался" in text
    assert "Пользовательские CEP-панели (кандидаты" not in text
    assert "Неподтверждённых каталогов:" not in text


@pytest.mark.parametrize("exception,expected",[
    (nt.TargetConflict("reparse, hardlink, pending deletion or wrong type"),"native_object_type"),
    (nt.TargetConflict("case, alias or namespace mismatch"),"native_exact_name"),
    (nt.TargetConflict("unavailable owner/group/DACL"),"native_security_descriptor"),
    (nt.TargetConflict("fixture open conflict: c0000043"),"native_open_conflict; NTSTATUS 0xC0000043"),
    (nt.NativeUnavailable("NtCreateFile: c0000022"),"native_open; NTSTATUS 0xC0000022"),
    (nt.NativeUnavailable("owner/group/DACL: WinError 5"),"native_security_descriptor; WinError 5"),
    (nt.NativeUnavailable("token details: WinError 87"),"native_token_info; WinError 87"),
    (nt.NativeUnavailable("handle info 9: WinError 87"),"native_handle_info; WinError 87"),
    (nt.NativeUnavailable("directory enumeration failed"),"native_directory_unavailable"),
    (nt.NativeUnavailable("fixture requires 64-bit Windows"),"native_64bit_required"),
])
def test_exact_native_types_and_fixed_numeric_codes(monkeypatch,exception,expected):
    class Service:
        def discover(self,control):
            raise exception
    monkeypatch.setattr(A,"current_user_cep",lambda:Service())
    monkeypatch.setattr(Q,"current_user_cep_quarantine",lambda:pytest.fail("unexpected vault"))
    code,text,reads=invoke(monkeypatch,["list"],tty_in=False,tty_out=False)
    assert code==C.REFUSED and reads==0
    assert "Чтение списка CEP не завершено" in text and f"[код: {expected}]" in text
    # Raw internal exception labels (including "fixture") are never copied.
    assert str(exception) not in text


@pytest.mark.parametrize("exception",[
    H.Unavailable("unknown_PRIVATE_reason"),
    H.Unavailable("wrong_owner\nPRIVATE"),
    H.Unavailable("wrong_owner","PRIVATE"),
    nt.NativeUnavailable(r"C:\PRIVATE\folder: WinError 5"),
    nt.NativeUnavailable("token details: WinError 4294967296"),
    nt.NativeUnavailable("NtCreateFile: c0000022\nPRIVATE"),
    nt.TargetConflict("fixture open conflict: c0000043\nPRIVATE"),
    RuntimeError("PRIVATE document: wrong_owner"),
    OSError("PRIVATE path"),
])
def test_unknown_or_malformed_reason_never_leaks_or_guesses(monkeypatch,exception):
    class Service:
        def discover(self,control):
            raise exception
    monkeypatch.setattr(A,"current_user_cep",lambda:Service())
    code,text,reads=invoke(monkeypatch,["list"],tty_in=False,tty_out=False)
    assert code==C.REFUSED and reads==0
    assert "Чтение списка CEP не завершено" in text and "точная причина" in text
    assert "PRIVATE" not in text and "[код:" not in text
    assert "WinError 5" not in text and "NTSTATUS" not in text
    assert "Неподтверждённых каталогов:" not in text


@pytest.mark.parametrize("command,stage",[
    (["history"],"Чтение истории CEP не завершено"),
    (["inspect","op-"+"a"*32],"Проверка записи CEP не завершена"),
])
def test_read_only_other_stage_typed_refusal(monkeypatch,command,stage):
    class Service:
        def list_operations(self,control):
            raise H.Unavailable("noncanonical_private_acl")
        def inspect_operation(self,operation,control):
            raise H.Unavailable("noncanonical_private_acl")
    monkeypatch.setattr(Q,"current_user_cep_quarantine",lambda:Service())
    code,text,reads=invoke(monkeypatch,command,tty_in=False,tty_out=False)
    assert code==C.REFUSED and reads==0 and stage in text
    assert "[код: noncanonical_private_acl]" in text and "Перенос не запускался" in text


def test_help_static_prerequisites_never_probes_or_claims_actual_state(monkeypatch):
    forbid_services(monkeypatch)
    code,text,reads=invoke(monkeypatch,["--help"],tty_in=False,tty_out=False,module=True)
    assert code==C.OK and reads==0
    assert "Требования (справка, без проверки компьютера):\n" in text
    assert "неповышенный интерактивный процесс" in text
    assert "AppData" in text and "NTFS" in text and "владельцы и списки прав доступа" in text
    assert "AEFT" in text and "384 объектов" in text and "4 МиБ" in text
    assert "Отказ list означает, что список не подтверждён" in text
    assert "Не меняйте права доступа и не повышайте права" in text
    assert "--yes" not in text and "[код:" not in text
