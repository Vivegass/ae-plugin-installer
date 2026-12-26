"""Qt + real synthetic NTFS: no real user profile, Adobe, registry, UAC, or effect load."""
import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from dataclasses import replace
from threading import Event, get_ident
from time import monotonic, sleep
import pytest
from PySide6.QtCore import QCoreApplication,QEvent,Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication,QMainWindow
from ae_plugin_installer import ui_cep_mutation as U,ui_preview as P,inventory as I
from ae_plugin_installer import user_history_store as H,win_targets as nt
from test_native_cep_admission import tree,Ctl
from test_native_cep_quarantine import package


@pytest.fixture(scope="module")
def app():
    existing=QApplication.instance()
    a=existing or QApplication([])
    yield a
    QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete);a.processEvents()
    if existing is None:a.shutdown()


def wait(a,condition):
    end=monotonic()+9
    while not condition() and monotonic()<end:
        a.processEvents();sleep(.010)  # let the real Python native worker run, as QApplication.exec() does
    assert condition()


def click(w):
    QTest.mouseClick(w,Qt.MouseButton.LeftButton)


def claim_for(p,*,epoch=1,sid=None):
    root=I.ScanRoot("cep_user",p.parent,sid=sid)
    sn=I.scan([root]);e,=sn.entries;t=P.subject_id(e)
    c=U.selected_cep(sn,(t,),{t},epoch=epoch)
    assert c is not None
    return sn,t,c


@pytest.fixture
def windows(app):
    live=[]
    def create(read,factory=None):
        w=QMainWindow();w.resize(1440,900);w.show()
        actions=U.CepActions(w,current_selection=read,service_factory=factory)
        live.append((w,actions))
        return actions
    yield create
    for w,actions in live:
        if actions.dialog:
            wait(app,lambda:not actions.dialog or not actions.dialog.busy)
        actions.request_close();w.close();w.deleteLater()
    QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete);app.processEvents()


def test_ui_real_ntfs_quarantine_durable_history_and_restore(package,app,windows):
    p,home,key=package;_,_,c=claim_for(p);original=p.stat().st_ino;sid=nt._Windows().principal()
    current=[c];r=windows(lambda:current[0]);refresh=[];r.refreshNeeded.connect(lambda:refresh.append(1))
    d=r.open_selected();wait(app,lambda:d.phase!="busy")
    assert d.phase=="view" and d.view.origin==str(p) and d.view.bundle==p.name
    assert "index.html" in d.view.files and not d.consent.isChecked() and not d.apply_btn.isEnabled()
    assert d.cancel.isDefault() and not d.apply_btn.isDefault() and p.is_dir()
    assert d.path_text.toPlainText()==str(p) and d.path_text.isReadOnly()
    click(d.consent);assert d.apply_btn.isEnabled()
    click(d.apply_btn);wait(app,lambda:d.phase in ("done","error"))
    assert d.phase=="done" and not p.exists() and refresh==[1]
    d.reject();wait(app,lambda:r.dialog is None)
    # A new controller/port, not a held writer or in-memory receipt.
    other=windows(lambda:None);hist=other.open_history();wait(app,lambda:hist.phase=="history")
    assert hist.list.count()==1 and p.name in hist.list.item(0).text()
    assert not hist.preview_btn.isEnabled()
    hist.list.setCurrentRow(0);assert hist.inspect_btn.isEnabled() and not hist.preview_btn.isEnabled()
    click(hist.inspect_btn);wait(app,lambda:hist.phase=="history" and not hist.busy)
    assert hist.preview_btn.isEnabled() and "сейчас в карантине" in hist.status.text()
    click(hist.preview_btn);wait(app,lambda:hist.phase=="view")
    assert hist.view.action=="restore" and not hist.apply_btn.isEnabled() and hist.cancel.isDefault()
    click(hist.consent);click(hist.apply_btn);wait(app,lambda:hist.phase in ("done","error"))
    assert hist.phase=="done" and p.stat().st_ino==original and (p/"index.html").read_bytes()==b"fixture payload"


def test_replaced_or_hidden_row_never_authorizes(package,app,windows):
    p,h,key=package;sn,t,c=claim_for(p)
    assert U.selected_cep(sn,(t,),set(),epoch=1) is None
    assert U.selected_cep(sn,(t,t),{t},epoch=1) is None
    assert U.selected_cep(replace(sn,cancelled=True),(t,),{t},epoch=1) is None
    assert U.selected_cep(replace(sn,entries=sn.entries*2),(t,),{t},epoch=1) is None
    for wrong in (replace(c,physical="fs:123:456"),replace(c,sid="S-1-5-21-9-9-9-1001"),
                  replace(c,root=str(p.parent.parent))):
        with pytest.raises(H.Unavailable):U._NativePort().quarantine(wrong,Ctl())
    assert p.exists() and not list(h.iterdir())


def test_changed_selection_invalidates_with_no_write(package,app,windows):
    p,h,key=package;_,_,c=claim_for(p);current=[c];r=windows(lambda:current[0])
    d=r.open_selected();wait(app,lambda:d.phase=="view")
    click(d.consent);assert d.apply_btn.isEnabled()
    current[0]=replace(c,epoch=c.epoch+1);d.submit()
    assert d.phase=="error" and not d.apply_btn.isEnabled()
    assert p.exists() and not list(h.iterdir())


def test_return_on_default_is_not_consent(package,app,windows):
    p,h,key=package;_,_,c=claim_for(p);r=windows(lambda:c)
    d=r.open_selected();wait(app,lambda:d.phase=="view")
    QTest.keyClick(d,Qt.Key.Key_Return)
    wait(app,lambda:r.dialog is None)
    assert p.exists() and not list(h.iterdir())


def test_restore_observation_collision_no_replace(package,app,windows):
    p,h,key=package;svc=U.Q.current_user_cep_quarantine();t=svc.preview_quarantine(key,Ctl())
    out=svc.apply(t,Ctl(),approved_whole_current_folder=True)
    p.mkdir();(p/"new.txt").write_bytes(b"existing destination")
    r=windows(lambda:None);d=r.open_history();wait(app,lambda:d.phase=="history")
    d.list.setCurrentRow(0);click(d.inspect_btn);wait(app,lambda:d.phase=="history" and not d.busy)
    assert "ручная проверка" in d.status.text() and not d.preview_btn.isEnabled()
    assert (p/"new.txt").read_bytes()==b"existing destination"
    assert (h/H.APP_DIR/U.Q._STORE/out.operation/"panel"/"index.html").is_file()


def test_quarantine_read_cancel_and_inflight_close_are_nonblocking(package,app,windows):
    p,h,key=package;_,_,c=claim_for(p);entered=Event();release=Event();cancelled=[];threads=[]
    class Slow:
        def quarantine(self,selection,ctrl):
            threads.append(get_ident());entered.set();release.wait(2)
            cancelled.append(ctrl.cancelled);raise H.Unavailable("cancelled")
    main=get_ident();r=windows(lambda:c,Slow);d=r.open_selected()
    wait(app,entered.is_set)
    assert not r.request_close() and d.busy and d.isVisible()
    release.set();wait(app,lambda:r.dialog is None)
    assert cancelled==[True] and threads[0]!=main and not list(h.iterdir())


def test_dont_quit_or_dispatch_twice_during_confirmed_move(package,app,windows):
    p,h,key=package;_,_,c=claim_for(p);entered=Event();release=Event();calls=[];main=get_ident()
    class SlowApply(U._NativePort):
        def apply(self,view,ctrl):
            calls.append(get_ident());entered.set();release.wait(2)
            return super().apply(view,ctrl)
    r=windows(lambda:c,SlowApply);d=r.open_selected();wait(app,lambda:d.phase=="view")
    click(d.consent);click(d.apply_btn);wait(app,entered.is_set)
    assert not r.request_close() and not d.cancel.isEnabled()
    d.submit();assert len(calls)==1 and calls[0]!=main
    release.set();wait(app,lambda:d.phase=="done");assert not p.exists()
