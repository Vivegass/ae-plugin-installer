from dataclasses import replace
import hashlib, struct
from pathlib import Path
import pytest
from PySide6.QtWidgets import QMainWindow,QTabWidget,QComboBox,QWidget
from PySide6.QtCore import QCoreApplication,QEvent,Qt
from PySide6.QtTest import QTest
from test_inventory_ui import app,wait_for
from ae_plugin_installer import inventory as I,ui_inventory as V,ui_aex_catalog as K

A=b'a'*32; B=b'b'*32; RA=b'r'*16; RB=b's'*16; P=b'p'*32; S=b's'*32
FX=('Glow','Light Rays'); GROUPS=('Vendor A','Vendor B')
CH=b'c'*16
def stamp(row):
    v,n=(int(x,16) for x in row.physical_id.split(':')[1:])
    return struct.pack('<Q16sQ16sQqqI64s',v,(n+1).to_bytes(16,'little'),v,n.to_bytes(16,'little'),
                       8,12,13,32,hashlib.sha256(b'fixture!').hexdigest().encode())
def u(text,n):
    b=text.encode('utf-16-le');assert len(b)<=2*n
    return len(b)//2,b.ljust(2*n,b'\0')
def item(key,group='Vendor A',state=1,label='Glow.aex'):
    n,l=u(label,120);g,b=u(group,40)
    return struct.pack('<I16s32sHH240s80sI',state,key if state==2 else b'\0'*16,key if state==1 else b'\0'*32,n,g,l,b,2)
def result(v,count=0,receipt=b'\0'*16,magic=K.MAGIC,challenge=CH):
    return struct.pack('<II16s16sI',magic,int(v),challenge,receipt,count)
def catalog(*items,v=K.Verb.CATALOG):
    return K.Reply(CH,result(v,len(items)),tuple(items))
def detail(row,key,state=1,policy=P,source=S,effects=FX):
    out=struct.pack('<II16s16s32s32s32s',K.MAGIC,state,CH,key if state==2 else b'\0'*16,key if state==1 else b'\0'*32,policy,source)
    out+=stamp(row)+struct.pack('<I',len(effects))
    for k in range(4):
        n,b=u(effects[k],40) if k<len(effects) else (0,b'\0'*80)
        out+=struct.pack('<H',n)+b
    assert len(out)==608
    return K.Reply(CH,result(K.Verb.DESCRIBE,1,key if state==2 else b'\0'*16),detail=out)
def ack(v,key):return K.Reply(CH,result(v,receipt=key))

class Window:
    def __init__(self,app,report,root,ledger,size):
        self.app=app;self.w=QMainWindow();self.tabs=QTabWidget(self.w);self.w.setCentralWidget(self.tabs)
        self.p=V.InventoryPane();self.tabs.addTab(self.p,'Installed');self.history=QWidget();self.tabs.addTab(self.history,'History')
        self.host=QComboBox(self.w);self.host.addItems(['AE2026','AE2025'])
        self.w.resize(*size);self.w.show();self.p.show_snapshot(report);self.p.tree.expandAll();self.app.processEvents()
        self.current=K.PaneContext(self.w,self.p,self.tabs,self.host,str(root))
        self.port=K.FixturePort(ledger);self.ctrl=K.Controller(self.current,self.port,self.w)
    def select(self,g):
        self.p.clear_selection();self.p.tree.expandAll()
        k,row = next(x for x in self.p._leaves.values() if x[1].relative.parts[0]==g)
        idx=self.p.tree.indexFromItem(k,1)
        QTest.mouseClick(self.p.tree.viewport(),Qt.MouseButton.LeftButton,pos=self.p.tree.visualRect(idx).center())
        assert self.current() is not None and self.current().physical==row.physical_id
    def close(self):
        self.ctrl.close();self.w.close();self.w.deleteLater()
        QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete);self.app.processEvents()

@pytest.fixture
def case(app,tmp_path):
    root=tmp_path/'MediaCore'
    for g in GROUPS:
        path=root/g/'Glow.aex';path.parent.mkdir(parents=True);path.write_bytes(b'fixture!')
    report=I.scan([I.ScanRoot('mediacore',root)])
    a,b=sorted(report.entries,key=lambda r:r.relative.parts)
    assert a.relative.name==b.relative.name and a.physical_id!=b.physical_id
    l=K.Ledger();x=Window(app,report,root,l,(1440,900));y=Window(app,report,root,l,(1920,1080))
    x.select(GROUPS[0]);y.select(GROUPS[1])
    yield x,y,a,b,l
    x.close();y.close()

def prep(w,a,b):
    # Reversed catalog order; same label/bytes, only physical IDs distinguish.
    w.port.answers += [catalog(item(B,GROUPS[1]),item(A,GROUPS[0])),
                       detail(b,B),detail(a,A)]
    assert w.ctrl.preview()
    wait_for(w.app,lambda:w.ctrl.phase is not K.Phase.READING)
    assert w.ctrl.phase is K.Phase.REVIEW
    return w.ctrl.offer
def inspect(w,*replies):
    w.port.answers+=list(replies);assert w.ctrl.inspect_receipts()
    wait_for(w.app,lambda:w.ctrl.phase is not K.Phase.READING)
    assert w.ctrl.phase is K.Phase.INSPECTED
def submit(w,o,reply,phase=K.Phase.DONE):
    w.port.answers.append(reply);w.ctrl.consent(o,True);assert w.ctrl.submit(o)
    wait_for(w.app,lambda:w.ctrl.phase is phase)

def test_default_and_wire_identity(case):
    x,y,a,b,l=case
    blocked=K.Controller(x.current);assert not blocked.preview() and not blocked.inspect_receipts() and not blocked.submit(None)
    with pytest.raises(TypeError):K.Controller(x.current,object())
    o=prep(x,a,b)
    assert o.entry.item.key==A and o.effects==FX and o.selection.physical==a.physical_id
    assert o.digest==hashlib.sha256(b'fixture!').hexdigest()
    assert not x.ctrl.submit(o)
    x.ctrl.consent(replace(o),True);assert not x.ctrl.submit(o)
    submit(x,o,ack(K.Verb.PUT,RA))
    assert x.port.calls[-1]==(K.Verb.PUT,A) and l.generation==1
    assert a.location.read_bytes()==b.location.read_bytes()==b'fixture!'

@pytest.mark.parametrize('which',['collapse','host','tab','selection','hide','snapshot'])
def test_stale_ui(case,which):
    x,y,a,b,l=case;o=prep(x,a,b);x.ctrl.consent(o,True)
    if which=='collapse':x.p.tree.collapseAll();x.p.tree.expandAll()
    if which=='host':x.host.setCurrentIndex(1);x.host.setCurrentIndex(0)
    if which=='tab':x.tabs.setCurrentWidget(x.history);x.tabs.setCurrentWidget(x.p)
    if which=='selection':x.select(GROUPS[1]);x.select(GROUPS[0])
    if which=='hide':x.w.hide();x.w.show()
    if which=='snapshot':x.p.show_snapshot(x.p._saved_snapshot);x.p.tree.expandAll()
    assert not x.ctrl.submit(o) and l.pending is None and l.generation==0
    assert all(v is not K.Verb.PUT for v,_ in x.port.calls)

@pytest.mark.parametrize('bad',['old_magic','bad_count','wrong_key','wrong_challenge','duplicate_physical','roster_count','empty_effect','bad_sha','no_detail'])
def test_no_guessing_or_partial_authority(case,bad):
    x,y,a,b,l=case;cat=catalog(item(A),item(B,GROUPS[1]));d1=detail(a,A);d2=detail(b,B)
    if bad=='old_magic':cat=replace(cat,result=result(K.Verb.CATALOG,2,magic=0x50344B01))
    if bad=='bad_count':cat=replace(cat,result=result(K.Verb.CATALOG,3))
    if bad=='wrong_key':d1=detail(a,B)
    if bad=='wrong_challenge':d1=replace(d1,challenge=b'x'*16)
    if bad=='duplicate_physical':d2=detail(a,B)
    if bad=='roster_count':d1=detail(a,A,effects=('One',))
    if bad=='empty_effect':d1=detail(a,A,effects=('Glow',''))
    if bad=='bad_sha':
        wire=bytearray(d1.detail);wire[212]=ord('g');d1=replace(d1,detail=bytes(wire))
    if bad=='no_detail':d1=RuntimeError('detail unavailable')
    x.port.answers.extend([cat,d1,d2])
    assert x.ctrl.preview();wait_for(x.app,lambda:x.ctrl.phase is not K.Phase.READING)
    assert x.ctrl.offer is None and l.pending is None and l.generation==0
    assert all(v is not K.Verb.PUT for v,_ in x.port.calls)

def test_two_window_old_offer_not_reused(case):
    x,y,a,b,l=case
    old=prep(x,a,b);x.ctrl.consent(old,True)
    other=prep(y,a,b);assert other.entry.item.key==B
    submit(y,other,ack(K.Verb.PUT,RB))
    assert x.ctrl.offer is None and not x.ctrl.submit(old)
    inspect(y,catalog(item(RB,GROUPS[1],2),v=K.Verb.RECEIPTS),detail(b,RB,2))
    assert y.ctrl.preview_restore(y.ctrl.rows[0])
    submit(y,y.ctrl.offer,ack(K.Verb.RESTORE,RB))
    assert l.generation==2 and not x.ctrl.submit(old)
    fresh=prep(x,a,b);assert fresh.generation==2
    x.ctrl.consent(old,True);assert not x.ctrl.submit(fresh)

def test_after_lost_ack_explicit_receipt_restore(case):
    x,y,a,b,l=case
    o=prep(x,a,b);submit(x,o,RuntimeError('lost ACK'),K.Phase.UNCERTAIN)
    assert l.pending is o and l.uncertain and l.generation==1
    assert not x.ctrl.preview() and not y.ctrl.preview() and not x.ctrl.submit(o)
    # No current policy is needed for receipts. Both active, restore matches exact original.
    inspect(y,catalog(item(RB,GROUPS[1],2),item(RA,GROUPS[0],2),v=K.Verb.RECEIPTS),
            detail(b,RB,2),detail(a,RA,2))
    assert not y.ctrl.preview_restore(y.ctrl.rows[0])
    assert y.ctrl.preview_restore(y.ctrl.rows[1])
    back=y.ctrl.offer;assert back.effects==FX and back.entry.detail.policy==P
    submit(y,back,ack(K.Verb.RESTORE,RA))
    assert l.pending is None and l.generation==2
    assert [v for v,_ in x.port.calls].count(K.Verb.PUT)==1
    assert y.port.calls[-1]==(K.Verb.RESTORE,RA)

def test_after_restart_active_receipts_without_catalog(case):
    x,y,a,b,l=case
    # Fresh controller/ledger receives native receipts; no local remembered transaction.
    inspect(y,catalog(item(RA,state=2),item(RB,GROUPS[1],2),v=K.Verb.RECEIPTS),detail(a,RA,2),detail(b,RB,2))
    assert not y.ctrl.preview_restore(replace(y.ctrl.rows[1]))
    assert y.ctrl.preview_restore(y.ctrl.rows[1]);o=y.ctrl.offer
    submit(y,o,ack(K.Verb.RESTORE,RA),K.Phase.UNCERTAIN)
    assert l.uncertain and not y.ctrl.preview() and y.port.calls[-1]==(K.Verb.RESTORE,RB)
    inspect(x,catalog(item(RB,GROUPS[1],2),v=K.Verb.RECEIPTS),detail(b,RB,2,policy=b'z'*32))
    assert not x.ctrl.preview_restore(x.ctrl.rows[0]) and l.pending is o


@pytest.mark.parametrize('point',['read','submit','sent','transport'])
def test_reentrant_and_disappearing_widget(case,monkeypatch,point):
    x,y,a,b,l=case
    if point=='read':
        x.port.answers.extend([catalog(item(A)),detail(a,A)])
        original=x.port.exchange
        def reenter(v,k):
            ans=original(v,k)
            if v is K.Verb.DESCRIBE:x.ctrl.cancel()
            return ans
        monkeypatch.setattr(x.port,'exchange',reenter)
        assert x.ctrl.preview();wait_for(x.app,lambda:x.ctrl.phase is not K.Phase.READING)
        assert x.ctrl.offer is None and not l.pending
        return
    o=prep(x,a,b);x.ctrl.consent(o,True)
    if point=='submit':
        original=x.ctrl._select
        def reenter():
            monkeypatch.setattr(x.ctrl,'_select',original)
            x.ctrl.cancel()
            fresh=prep(x,a,b)
            assert fresh is not o
            return original()
        monkeypatch.setattr(x.ctrl,'_select',reenter)
        assert not x.ctrl.submit(o) and x.ctrl.offer is not o and not l.pending
        assert not x.ctrl.submit(x.ctrl.offer)
        return
    if point=='sent':
        def see():
            if x.ctrl.phase is K.Phase.SENT:x.ctrl.cancel()
        x.ctrl.changed.connect(see)
        assert x.ctrl.submit(o)
        wait_for(x.app,lambda:x.ctrl.phase is K.Phase.UNCERTAIN)
        assert not any(v is K.Verb.PUT for v,_ in x.port.calls)
    else:
        def finish(v,k):
            x.port.calls.append((v,k));x.ctrl.close();return ack(K.Verb.PUT,RA)
        monkeypatch.setattr(x.port,'exchange',finish)
        assert x.ctrl.submit(o)
        wait_for(x.app,lambda:x.ctrl.phase is K.Phase.CLOSED)
        assert x.port.calls[-1]==(K.Verb.PUT,A)
    assert l.pending is o and l.uncertain and l.generation==1
    assert not y.ctrl.preview()

def test_review_panel_full_sizes_and_real_checkbox(case,tmp_path):
    from PySide6.QtWidgets import QScrollArea
    from PySide6.QtGui import QFont,QFontDatabase
    from ae_plugin_installer import gui
    import os
    x,y,a,b,l=case
    for name in ('segoeui.ttf','segoeuib.ttf','seguisb.ttf'):
        assert QFontDatabase.addApplicationFont(str(Path(os.environ['SystemRoot'])/'Fonts'/name))>=0
    x.app.setStyle('Fusion');x.app.setPalette(gui.dark_palette());x.app.setFont(QFont('Segoe UI',9));x.app.setStyleSheet(gui.QSS)
    for w,size in ((x,(1440,900)),(y,(1920,1080))):
        w.host.hide()
        view=w.p.detail.parentWidget()
        while not isinstance(view,QScrollArea):view=view.parentWidget()
        existing=view.parentWidget()
        panel=K.ReviewPanel(w.ctrl,existing)
        view.hide();existing.layout().addWidget(panel,1)
        w.w.setStyleSheet(V.STYLES);w.w.resize(*size);w.app.processEvents()
        o=prep(w,a,b)
        assert panel.effects.count()==2 and panel.effects.item(0).text()==FX[0]
        assert not panel.execute.isEnabled() and not panel.check.isChecked()
        assert panel.body.toolTip()==o.digest
        assert panel.path.toolTip()==o.selection.display_path
        assert ''.join(panel.path.text().splitlines()[1:])==o.selection.display_path
        assert w.w.size().width() in (1440,1920) and w.w.size().height() in (900,1080)
        img=w.w.grab();assert not img.isNull() and img.save(str(tmp_path/f'k6-review-{w.w.width()}.png'))
        QTest.mouseClick(panel.check,Qt.MouseButton.LeftButton)
        assert panel.check.isChecked() and panel.execute.isEnabled()
        w.ctrl.cancel();assert not panel.check.isChecked() and w.ctrl.offer is None

def test_no_context_provider_access_after_closed_or_blocked(case):
    x,y,a,b,l=case
    accesses=[]
    class Dead:
        def context(self):accesses.append("context");return None
        def __call__(self):accesses.append("selection");return None
    dead=Dead()
    blocked=K.Controller(dead);assert not blocked.preview() and not blocked.inspect_receipts()
    x.ctrl.close();x.ctrl.current=dead
    assert not x.ctrl.preview() and not x.ctrl.inspect_receipts() and not x.port.calls and not accesses

def test_reentrant_read_context_cannot_replace_newer_read(case,monkeypatch):
    x,y,a,b,l=case;old=x.current.context
    def nested():
        monkeypatch.setattr(x.current,'context',old)
        assert x.ctrl.inspect_receipts()
        return old()
    monkeypatch.setattr(x.current,'context',nested)
    x.port.answers.extend([catalog(item(RA,state=2),v=K.Verb.RECEIPTS),detail(a,RA,2)])
    assert not x.ctrl.inspect_receipts()
    wait_for(x.app,lambda:x.ctrl.phase is K.Phase.INSPECTED)
    assert x.port.calls==[(K.Verb.RECEIPTS,b""),(K.Verb.DESCRIBE,RA)]

@pytest.mark.parametrize('point',['queued','after_catalog'])
def test_fresh_context_before_each_read(case,monkeypatch,point):
    x,y,a,b,l=case
    x.port.answers.extend([catalog(item(A)),detail(a,A)])
    if point=='after_catalog':
        old=x.port.exchange
        def reenter(v,k):
            ans=old(v,k)
            if v is K.Verb.CATALOG:
                x.host.setCurrentIndex(1);x.host.setCurrentIndex(0)
            return ans
        monkeypatch.setattr(x.port,'exchange',reenter)
    assert x.ctrl.preview()
    if point=='queued':
        x.host.setCurrentIndex(1);x.host.setCurrentIndex(0)
    wait_for(x.app,lambda:x.ctrl.phase is K.Phase.IDLE)
    assert x.ctrl.offer is None and x.port.calls==([] if point=='queued' else [(K.Verb.CATALOG,b"")])
