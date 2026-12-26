import os
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from dataclasses import dataclass, replace
from pathlib import Path
from threading import Event, Lock
from time import monotonic
from enum import Enum
import pytest
from ae_plugin_installer import ui_registered_products as old, ui_product_workflow as u
from ae_plugin_installer import registered_products as rp, vendor as v

# This repository-native suite exercises the actual picker and typed UI port
# with a fully in-memory provider. No F08 fixture/SQLite/child imports. The six
# OS return-code values below are modeled. Actual process-exit evidence is
# separately frozen in the F08/J09 external acceptance suites.
SID="S-1-5-21-91-92-93-1001"
CODE="{AA000001-FA08-4123-8D9A-010000000001}"
KEY=v.MsiInstance(CODE,"machine",None)
ROW=rp.Registration("HKLM",None,"64",CODE,"Boris FX","Sapphire 0.0","0.0-fixture","",True)
M=v.Mark("F1","physical1","generation-a")
MEMBERS=("FixtureBlur","FixtureGlow")
HOSTS=("FixtureAE","FixturePremiere")

class Case(Enum):
    OK=0
    CANCEL=1602
    FAILURE=1603
    ABSENT=1605
    REBOOT=3010
    REBOOT_STARTED=1641

@dataclass(frozen=True)
class Observation:
    complete:bool=True
    boot:str="bootA"
    candidates:tuple[v.Mark,...]=(M,)

class Reader:
    def __init__(self):
        self.rows_=(ROW,);self.keys=(KEY,);self.locs=frozenset({("HKLM","64")});self.who=(SID,"fixture-logon")
        self.properties=dict(State="5",InstalledProductName=ROW.name,Publisher=ROW.publisher,
                             VersionString=ROW.version,InstallLocation=ROW.install_location)
    def actor(self):return self.who
    def rows(self,h,view,sid):return tuple(r for r in self.rows_ if (r.hive,r.view)==(h,view))
    def instances(self,code):return self.keys if code==CODE else ()
    def locations(self,code):return self.locs if code==CODE else frozenset()
    def prop(self,key,name):
        assert key==KEY
        return self.properties[name]
    def gone(self):self.rows_=();self.locs=frozenset();self.keys=()

class MemoryJournal:
    # Not durable persistence. A shared object only models prior attempts
    # across reopened Qt dialogs, with a lock for simultaneous synthetic ports.
    def __init__(self):self.lock=Lock();self.attempted=False

from PySide6.QtCore import QCoreApplication,QEvent,QPoint,Qt
from PySide6.QtGui import QFontDatabase,QFont,QRawFont
from PySide6.QtWidgets import QApplication,QWidget,QCheckBox
from PySide6.QtTest import QTest

ALT=rp.Registration("HKLM",None,"32","RedGiantUnknown","Maxon Computer GmbH","Red Giant","2026","",False)
MAX=rp.Registration("HKLM",None,"32","{C1234567-0001-4123-8123-000000000001}","Maxon Computer GmbH","Red Giant","2026","",True)

@pytest.fixture(scope="module")
def app():
    existing=QApplication.instance();a=existing or QApplication([])
    fonts=[]
    if os.name=="nt" and "Segoe UI" not in QFontDatabase.families():
        for name in ("segoeui.ttf","segoeuib.ttf"):
            idx=QFontDatabase.addApplicationFont(str(Path(os.environ["SystemRoot"])/"Fonts"/name));assert idx>=0
            fonts.append(idx)
    yield a
    QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete);a.processEvents()
    for i in fonts:QFontDatabase.removeApplicationFont(i)
    if existing is None:a.shutdown()

@pytest.fixture(autouse=True)
def reject_live(monkeypatch):
    attempted=[]
    class Forbidden:
        def __init__(self):attempted.append("native");raise RuntimeError("live forbidden")
    monkeypatch.setattr(rp,"_Native",Forbidden)
    monkeypatch.setattr(old.QDesktopServices,"openUrl",lambda *_:attempted.append("url") or False)
    yield attempted
    assert not attempted

def wait(app,fn):
    until=monotonic()+8
    while not fn() and monotonic()<until:
        app.processEvents();QTest.qWait(8)
    assert fn()

def click(widget):
    assert widget.isEnabled() and widget.isVisible()
    if isinstance(widget,QCheckBox):
        QTest.mouseClick(widget,Qt.MouseButton.LeftButton,pos=QPoint(9,widget.height()//2))
    else:QTest.mouseClick(widget,Qt.MouseButton.LeftButton)

def select(w,row):
    item=next(w.table.topLevelItem(i) for i in range(w.table.topLevelItemCount())
              if w.table.topLevelItem(i).data(0,Qt.ItemDataRole.UserRole)==row.id)
    pos=w.table.visualItemRect(item).center();assert w.table.itemAt(pos)==item
    QTest.mouseClick(w.table.viewport(),Qt.MouseButton.LeftButton,pos=pos)

class FixtureSession:
    def __init__(self,journal,reader,after,scenario):
        self.journal=journal;self.reader=reader;self.after=after;self.scenario=scenario
        self.offer=None;self.consent=None;self.calls=0;self.dispatched=0
    def gate(self):
        with self.journal.lock:
            return u.Gate.BLOCKED if self.journal.attempted else u.Gate.READY
    def review(self,key):
        cat=rp.discover(_reader=self.reader)
        checked=rp.preview(cat,key.registration_id,_reader=self.reader)
        assert cat.stamp==key.catalog_stamp and checked.identity==key.instance==KEY
        self.offer=u.Offer(key,"a"*32,"b"*64,MEMBERS,HOSTS)
        return self.offer
    def submit(self,consent):
        self.calls+=1;self.consent=consent
        assert consent.key==self.offer.key and consent.review_id==self.offer.review_id and consent.scope_digest==self.offer.scope_digest
        with self.journal.lock:
            if self.journal.attempted:return u.AttemptReply(consent.key,consent.attempt_id,u.Phase.UNKNOWN,None)
            self.journal.attempted=True
        self.dispatched+=1
        return u.AttemptReply(consent.key,consent.attempt_id,u.Phase.CHILD_EXITED,self.scenario.value)
    def _status(self,after):
        code=self.scenario.value
        if code==1602:return v.Status.CANCELLED
        if code==1605:return v.Status.NOT_VERIFIED
        if code not in (0,1641,3010):return v.Status.ERROR
        absent=(after.complete and self.reader.actor()==(SID,"fixture-logon")
                and not self.reader.instances(CODE) and not self.reader.locations(CODE)
                and not any(r.subkey.upper()==CODE for r in rp.discover(_reader=self.reader).rows))
        if code in (1641,3010):return v.Status.REMOVED if absent and after.boot!="bootA" else v.Status.REBOOT_PENDING
        return v.Status.REMOVED if absent else v.Status.NOT_VERIFIED
    def reconcile(self,key,attempt):
        assert self.consent.key==key and self.consent.attempt_id==attempt
        return u.ReconcileReply(key,attempt,self._status(self.after()))
    def leftovers(self,key,attempt):
        assert key==self.consent.key and attempt==self.consent.attempt_id
        after=self.after();status=self._status(after)
        return u.LeftoversReply(key,attempt,status,after.candidates if status is v.Status.REMOVED else ())
    def close(self):pass

@pytest.fixture
def factory(app,tmp_path):
    windows=[];gates=[]
    def create(case=Case.OK,cls=FixtureSession,journal=None,extra=(),ids=None,reader=None,preview=None):
        r=reader or Reader();r.rows_=(ROW,ALT,*extra)
        shown=r;s=[None];a=[Observation()];manual=[];sessions=[]
        state=journal if journal is not None else MemoryJournal()
        def make():
            x=cls(state,r,lambda:a[0],case)
            sessions.append(x);return x
        port=u.SyntheticPort(ids or frozenset({ROW.id}),make)
        w=old.RegisteredProductPicker(discover=lambda:rp.discover(_reader=shown),
            preview=preview or (lambda c,k:rp.preview(c,k,_reader=shown)),
            open_settings=lambda:manual.append("settings") or True,_workflow_port=port)
        w.show();windows.append(w);b=w._workflow
        wait(app,lambda:b.controller._initialized)
        click(w.scan);wait(app,lambda:w.table.topLevelItemCount()==2+len(extra))
        return w,b,r,s,a,manual,sessions
    create.gates=gates
    yield create
    for g in gates:g.set()
    for w in windows:
        worker=w._workflow.controller._worker;w.reject()
        worker.thread.join(timeout=12);assert not worker.thread.is_alive()
        w.deleteLater()
    QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete);app.processEvents()

def review(app,w,b):
    select(w,ROW);click(b.panel.review)
    wait(app,lambda:b.panel.whole.isEnabled())
    assert all(x in b.panel.scope.toPlainText() for x in ("FixtureGlow","FixtureBlur","FixtureAE","FixturePremiere",CODE))
    assert not b.panel.submit.isEnabled()
def launch(app,w,b):
    review(app,w,b);click(b.panel.whole);click(b.panel.submit);wait(app,lambda:not b.controller.busy)
    assert not b.panel.submit.isEnabled()
    return b.controller.receipt

def test_actual_default_factory_no_direct_module_panel(app):
    owner=QWidget();w=old.open_registered_product_picker(owner)
    assert w._workflow is None and not w.settings.isEnabled() and not w.table.selectedItems()
    w.reject();owner.deleteLater();QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete);app.processEvents()

def test_synthetic_port_cannot_pair_with_default_windows_readers(app):
    p=u.SyntheticPort(frozenset({ROW.id}),lambda:None)
    with pytest.raises(ValueError):old.RegisteredProductPicker(_workflow_port=p)

def test_unknown_red_giant_manual_route_not_broadened(app,factory):
    w,b,r,s,a,manual,sessions=factory(extra=(MAX,),ids=frozenset({ROW.id,MAX.id,ALT.id}))
    select(w,MAX);assert not b.controller.direct_selected and not b.panel.isVisible()
    select(w,ALT);assert not b.controller.direct_selected
    click(w.review);wait(app,lambda:w.scan.isEnabled())
    assert not w.whole.isEnabled() # two indistinguishable registrations: manual refusal too
    r.rows_=(ROW,ALT)
    click(w.scan);wait(app,lambda:w.table.topLevelItemCount()==2)
    select(w,ALT);click(w.review);wait(app,lambda:w.whole.isEnabled())
    click(w.whole);click(w.settings);assert manual==["settings"]
    assert sessions[0].calls==0 and b.controller.receipt is None

@pytest.mark.parametrize("bad",["missing","empty_members","duplicate_hosts","other_guid","other_catalog","bad_nonce","invalid_label"])
def test_provider_invalid_scope_falls_back_to_real_manual_ui(app,factory,bad):
    class Session(FixtureSession):
        def review(self,key):
            result=super().review(key)
            if bad=="missing":return None
            if bad=="empty_members":return replace(result,members=())
            if bad=="duplicate_hosts":return replace(result,hosts=("x","x"))
            if bad=="other_guid":return replace(result,key=replace(key,instance=v.MsiInstance(MAX.subkey,"machine",None)))
            if bad=="other_catalog":return replace(result,key=replace(key,catalog_stamp="e"*64))
            if bad=="bad_nonce":return replace(result,review_id="fake")
            return replace(result,members=("bad\nname",))
    w,b,r,s,a,manual,sessions=factory(cls=Session)
    select(w,ROW);click(b.panel.review);wait(app,lambda:not b.controller.busy)
    assert not b.controller.direct_selected and b.controller.fallback_note
    assert w.review.isVisible() and not b.panel.submit.isVisible() and sessions[0].calls==0
    click(w.review);wait(app,lambda:w.whole.isEnabled());click(w.whole);click(w.settings)
    assert manual==["settings"]

def test_registration_checked_again_before_port_submit(app,factory):
    w,b,r,s,a,manual,sessions=factory();review(app,w,b);click(b.panel.whole)
    r.properties["State"]="3"
    click(b.panel.submit);wait(app,lambda:not b.controller.busy)
    assert b.controller.receipt.phase is u.Phase.NOT_DISPATCHED and sessions[0].calls==0
    assert not b.controller.request_submit()

def test_selection_epoch_invalidates_whole_product_consent(app,factory):
    w,b,r,s,a,manual,sessions=factory()
    review(app,w,b);click(b.panel.whole);select(w,ALT);select(w,ROW)
    assert not b.panel.submit.isEnabled() and not b.controller.checked
    review(app,w,b);click(b.panel.whole);click(w.scan);wait(app,lambda:w.scan.isEnabled() and w.table.topLevelItemCount()==2)
    assert not b.controller.checked and not b.controller.request_submit() and sessions[0].calls==0

@pytest.mark.parametrize("case,status",[(Case.OK,v.Status.NOT_VERIFIED),(Case.CANCEL,v.Status.CANCELLED),
 (Case.FAILURE,v.Status.ERROR),(Case.ABSENT,v.Status.NOT_VERIFIED),
 (Case.REBOOT,v.Status.REBOOT_PENDING),(Case.REBOOT_STARTED,v.Status.REBOOT_PENDING)])
def test_modeled_os_exit_codes_and_separate_receipt_rescan(app,factory,case,status):
    w,b,r,s,a,manual,sessions=factory(case);rec=launch(app,w,b)
    assert (rec.key.instance,rec.phase,rec.rc,rec.status)==(KEY,u.Phase.CHILD_EXITED,case.value,status)
    assert rec.attempt_id==sessions[0].consent.attempt_id and sessions[0].calls==1 and not b.panel.leftovers.isEnabled()
    select(w,ALT);assert b.controller.receipt is rec and CODE in b.panel.result.text()
    r.gone();click(b.panel.scan_result);wait(app,lambda:not b.controller.busy)
    expected=v.Status.REMOVED if case is Case.OK else status
    assert b.controller.receipt.status is expected and b.controller.receipt.attempt_id==rec.attempt_id
    if expected is v.Status.REMOVED:
        assert not b.controller.request_leftovers(rec)
        click(b.panel.leftovers);wait(app,lambda:not b.controller.busy)
        assert b.controller.receipt.candidates==(M,) and b.controller.receipt.candidates_checked
    else:assert not b.panel.leftovers.isEnabled()

@pytest.mark.parametrize("bad",["wrong_attempt","wrong_key","wrong_phase","malformed_rc","lost_ack"])
def test_wrong_or_lost_reply_is_unknown_and_never_redispatched(app,factory,bad):
    class Session(FixtureSession):
        def submit(self,consent):
            r=super().submit(consent) # modeled completion, then wrong/lost reply
            if bad=="wrong_attempt":return replace(r,attempt_id="c"*32)
            if bad=="wrong_key":return replace(r,key=replace(r.key,catalog_stamp="d"*64))
            if bad=="wrong_phase":return replace(r,phase=u.Phase.WAITING)
            if bad=="malformed_rc":return replace(r,rc=True)
            raise OSError("test ACK lost")
    w,b,r,s,a,manual,sessions=factory(cls=Session);rec=launch(app,w,b)
    assert rec.phase is u.Phase.UNKNOWN and rec.rc is None and not b.panel.scan_result.isEnabled()
    select(w,ALT);select(w,ROW)
    assert sessions[0].calls==1 and not b.controller.request_review() and not b.controller.request_submit()

def test_reopen_prior_modeled_attempt_preserves_block_without_other_receipt(app,factory,tmp_path):
    class Session(FixtureSession):
        def submit(self,consent):
            super().submit(consent);raise OSError("lost ACK")
    journal=MemoryJournal()
    w,b,r,s,a,manual,sessions=factory(cls=Session,journal=journal)
    assert launch(app,w,b).phase is u.Phase.UNKNOWN
    w.reject();b.controller._worker.thread.join(timeout=8)
    x,y,*_=factory(journal=journal)
    select(x,ROW);assert y.controller.receipt is None and not y.controller.can_review
    assert "журнал" in y.panel.note.text().casefold() and "запуск запрещ" in y.panel.note.text().casefold()

def test_cancellation_cannot_be_reported_as_removed(app,factory):
    class Session(FixtureSession):
        def reconcile(self,key,attempt):return u.ReconcileReply(key,attempt,v.Status.REMOVED)
    w,b,r,s,a,manual,sessions=factory(Case.CANCEL,cls=Session);launch(app,w,b)
    click(b.panel.scan_result);wait(app,lambda:not b.controller.busy)
    assert b.controller.receipt.status is v.Status.CANCELLED and not b.panel.leftovers.isEnabled()

@pytest.mark.parametrize("bad",["wrong_attempt","duplicate_physical","nonremoved_with_marks"])
def test_leftover_reply_never_adopts_ambiguous_or_foreign_candidates(app,factory,bad):
    class Session(FixtureSession):
        def leftovers(self,key,attempt):
            answer=super().leftovers(key,attempt)
            if bad=="wrong_attempt":return replace(answer,attempt_id="c"*32)
            if bad=="duplicate_physical":return replace(answer,candidates=(M,replace(M,id="alias")))
            return replace(answer,status=v.Status.NOT_VERIFIED,candidates=(M,))
    w,b,r,s,a,manual,sessions=factory(cls=Session);launch(app,w,b);r.gone()
    click(b.panel.scan_result);wait(app,lambda:b.panel.leftovers.isEnabled())
    click(b.panel.leftovers);wait(app,lambda:not b.controller.busy)
    assert b.controller.receipt.status is v.Status.NOT_VERIFIED and not b.controller.receipt.candidates

def test_stale_rescan_envelope_cannot_clear_current_job(app,factory):
    w,b,r,s,a,manual,sessions=factory();launch(app,w,b);r.gone()
    click(b.panel.scan_result);old_seq=b.controller._job.seq;wait(app,lambda:not b.controller.busy)
    rec=b.controller.receipt;entered=Event();release=Event();factory.gates.append(release)
    sess=sessions[0];original=sess.reconcile
    def later(*args):entered.set();assert release.wait(5);return original(*args)
    sess.reconcile=later;r.keys=(KEY,)
    click(b.panel.scan_result);wait(app,entered.is_set)
    job=b.controller._job
    b.controller._worker.outbox.put(("rescan",old_seq,True,u.ReconcileReply(rec.key,rec.attempt_id,v.Status.REMOVED)))
    b.controller._receive()
    assert b.controller._job==job and not b.panel.leftovers.isEnabled()
    release.set();wait(app,lambda:not b.controller.busy);assert b.controller.receipt.status is v.Status.NOT_VERIFIED

@pytest.mark.parametrize("wh",[(1440,900),(1920,1080)])
def test_picker_visual_full_size_review_and_result(app,factory,tmp_path,wh):
    w,b,r,s,a,manual,sessions=factory();w.resize(*wh);review(app,w,b);click(b.panel.whole)
    app.processEvents()
    if os.name=="nt":
        raw=QRawFont.fromFont(QFont("Segoe UI",9));assert raw.isValid() and all(raw.glyphIndexesForString("AaСведения"))
    pic=w.grab();assert (pic.width(),pic.height())==wh
    assert pic.save(str(tmp_path/f"port-review-{wh[0]}x{wh[1]}.png"))
    assert not any(x.isVisible() for x in (w.whole,w.review,w.settings))
    click(b.panel.submit);wait(app,lambda:not b.controller.busy)
    select(w,ALT);r.gone();click(b.panel.scan_result);wait(app,lambda:b.panel.leftovers.isEnabled())
    click(b.panel.leftovers);wait(app,lambda:not b.controller.busy);app.processEvents()
    pic=w.grab();assert (pic.width(),pic.height())==wh
    assert pic.save(str(tmp_path/f"port-result-{wh[0]}x{wh[1]}.png"))
    assert b.panel.result.isVisible() and not b.panel.scope.isVisible() and b.controller.receipt.candidates==(M,)

def test_stale_review_envelope_on_reselection_does_not_restore_consent(app,factory):
    entered=Event();release=Event();factory.gates.append(release)
    class Session(FixtureSession):
        def review(self,key):
            result=super().review(key);entered.set();assert release.wait(5);return result
    w,b,r,s,a,manual,sessions=factory(cls=Session)
    select(w,ROW);click(b.panel.review);wait(app,entered.is_set)
    select(w,ALT);select(w,ROW);release.set()
    wait(app,lambda:not b.controller.busy)
    assert b.controller.review_view is None and not b.controller.can_submit and sessions[0].calls==0

def test_missing_scope_fallback_is_read_only_until_separate_manual_consent(app,factory):
    class Session(FixtureSession):
        def review(self,key):return None
    w,b,r,s,a,manual,sessions=factory(cls=Session)
    select(w,ROW);click(b.panel.review);wait(app,lambda:not b.controller.busy)
    assert b.controller.fallback_note and w.review.isVisible() and not manual and not w.settings.isEnabled()
    click(w.review);wait(app,lambda:w.whole.isEnabled())
    assert not w.settings.isEnabled() and not manual
    click(w.whole);click(w.settings);assert manual==["settings"] and sessions[0].calls==0

def test_mirrored_guid_refuses_direct_before_provider(app,factory):
    w,b,r,s,a,manual,sessions=factory(extra=(replace(ROW,view="32"),))
    r.locs|={("HKLM","32")}
    select(w,ROW)
    assert not b.controller.direct_selected and not b.controller.request_review() and sessions[0].calls==0
