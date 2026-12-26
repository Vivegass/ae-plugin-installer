"""Fixture-only tests: no actual plugin or binary, shell, elevation, registry or UI profile."""
from dataclasses import replace
from pathlib import Path
import struct
import pytest
from PySide6.QtWidgets import QMainWindow,QTabWidget,QComboBox,QWidget
from PySide6.QtCore import QEvent,QCoreApplication
from ae_plugin_installer import inventory as I,ui_inventory as V,ui_preview as P
from test_inventory_ui import app, wait_for
from ae_plugin_installer import ui_artifact_gate as U


@pytest.fixture
def case(app,tmp_path):
    root=tmp_path/"MediaCore";leaf=root/"BorisFX"/"Continuum"/"Borders.aex";leaf.parent.mkdir(parents=True)
    leaf.write_bytes(b"fixture bytes")
    report=I.scan([I.ScanRoot("mediacore",root)])
    r,=report.entries;v,ino=(int(x,16) for x in r.physical_id.split(":")[1:])
    # Independent layout of the native v1 little-endian response.
    def key(n):return v.to_bytes(8,"little")+n.to_bytes(16,"little")
    wire=key(ino+1)+key(ino)+struct.pack("<QqqI",len(b"fixture bytes"),13,14,32)+b"2"*64
    assert len(wire)==140
    line=b"PI_ARTIFACT_PREVIEW_V1 "+wire.hex().encode()+b"\r\n"
    w=QMainWindow();t=QTabWidget(w);w.setCentralWidget(t);p=V.InventoryPane()
    t.addTab(p,"Installed");other=QWidget();t.addTab(other,"History");host=QComboBox(w);host.addItems(["A","B"])
    w.resize(1440,900);w.show();p.show_snapshot(report);p.tree.expandAll();app.processEvents()
    row,=p._leaves.values();p._activate(row[0],1)
    reader=U.PaneSelection(w,p,t,host,str(root))
    port=U.FixturePort(U.FixtureLedger(),str(root),line);ctrl=U.ArtifactController(reader,port,w)
    ctx=type("Context",(),{})()
    for k,obj in locals().copy().items():setattr(ctx,k,obj)
    yield ctx
    ctrl.close();w.close();w.deleteLater();QCoreApplication.sendPostedEvents(None,QEvent.Type.DeferredDelete);app.processEvents()


def review(c):
    assert c.ctrl.preview()
    wait_for(c.app,lambda:c.ctrl.phase==U.Phase.REVIEW)
    o=c.ctrl.offer;assert o.selection==c.reader() and o.stamp.physical==c.r.physical_id
    return o


def accept(c):
    o=review(c);c.ctrl.consent(o,True);assert c.ctrl.submit(o)
    wait_for(c.app,lambda:c.ctrl.phase in (U.Phase.RECEIPTED,U.Phase.CHECK_JOURNAL))


def test_default_blocked_no_operations(case):
    a=U.ArtifactController(case.reader)
    assert a.phase is U.Phase.BLOCKED and not a.preview() and not a.preview_restore() and not a.submit(None)
    assert not case.port.calls
    with pytest.raises(TypeError):U.ArtifactController(case.reader,object())


def test_wire_fixture_roundtrip(case):
    c=case;refresh=[];c.ctrl.refreshNeeded.connect(lambda:refresh.append(1))
    o=review(c);assert o.stamp.size==len(b"fixture bytes")
    assert not c.ctrl.submit(o)
    c.ctrl.consent(replace(o),True);assert not c.ctrl.submit(o)
    c.ctrl.consent(o,True);assert c.ctrl.submit(o) and not c.ctrl.submit(o)
    wait_for(c.app,lambda:c.ctrl.phase is U.Phase.RECEIPTED)
    assert c.port.calls==[("--artifact-preview",),("--artifact-put",o.stamp.wire)] and refresh==[1]
    assert c.port.ledger.active.id==b"a"*32 and not c.ctrl.preview()
    assert c.ctrl.preview_restore()
    back=c.ctrl.offer;assert not c.ctrl.submit(back) and not c.ctrl.submit(o)
    c.ctrl.consent(back,True);assert c.ctrl.submit(back)
    wait_for(c.app,lambda:c.ctrl.phase is U.Phase.RECEIPTED)
    assert c.port.calls[-1]==("--artifact-restore",b"a"*32) and c.port.ledger.active is None and refresh==[1,1]
    assert c.leaf.read_bytes()==b"fixture bytes"


@pytest.mark.parametrize("event",["collapse","collapse_expand","filter","tab","host","snapshot","hide","uncheck","close_window"])
def test_old_offer_rejected(case,event):
    c=case;o=review(c);c.ctrl.consent(o,True)
    if event=="collapse":c.p.tree.collapseAll()
    if event=="collapse_expand":c.p.tree.collapseAll();c.p.tree.expandAll()
    if event=="filter":c.p.search.setText("absent");c.p.search.clear()
    if event=="tab":c.t.setCurrentWidget(c.other);c.t.setCurrentWidget(c.p)
    if event=="host":c.host.setCurrentIndex(1);c.host.setCurrentIndex(0)
    if event=="snapshot":c.p.show_snapshot(c.report)
    if event=="hide":c.row[0].setHidden(True)
    if event=="uncheck":c.p.clear_selection()
    if event=="close_window":c.w.hide();c.w.show()
    assert not c.ctrl.submit(o) and c.port.calls==[("--artifact-preview",)] and c.port.ledger.pending is None


@pytest.mark.parametrize("change",["duplicate","otherroot","filename","group","hidden","mixed","stale_scan"])
def test_selected_requires_exact_physical_leaf(case,change):
    c=case;sn=c.report;row=c.r;token=P.subject_id(row);active=token;checked=(token,);root=str(c.root);visible=True
    if change=="duplicate":sn=replace(sn,entries=(row,row))
    if change=="otherroot":root+="x"
    if change=="filename":row=replace(row,relative=Path("Other/Borders.aex"));sn=replace(sn,entries=(row,));active=P.subject_id(row);checked=(active,)
    if change=="group":active=None
    if change=="hidden":visible=False
    if change=="mixed":checked+=(token,)
    if change=="stale_scan":sn=replace(sn,cancelled=True)
    assert U.selected(sn,active=active,checked=checked,visible=visible,epoch=1,scope_root=root) is None


@pytest.mark.parametrize("bad",["empty","upper","trailing","nul","oversized","mismatch","zero"])
def test_preview_invalid_no_consent(case,bad):
    c=case;s=c.line
    if bad=="empty":s=b""
    if bad=="upper":s=s[:1]+s[1:].upper().replace(b"0000",b"ABCD",1)
    if bad=="trailing":s+=b"ok"
    if bad=="nul":s+=b"\x00"
    if bad=="oversized":s=b"X"*1200
    if bad=="mismatch":
        raw=bytearray.fromhex(s.split()[1].decode());raw[32]^=1;s=b"PI_ARTIFACT_PREVIEW_V1 "+raw.hex().encode()+b"\n"
    if bad=="zero":s=b"PI_ARTIFACT_PREVIEW_V1 "+b"0"*280+b"\n"
    c.port.preview=s;assert c.ctrl.preview()
    wait_for(c.app,lambda:c.ctrl.phase!=U.Phase.READING)
    assert c.ctrl.offer is None and c.ctrl.phase is U.Phase.IDLE and c.port.ledger.pending is None


@pytest.mark.parametrize("out",[(78,b""),(0,b""),(0,b"PI_ARTIFACT_RECEIPT_V1 "+b"0"*32+b"\n"),
                                 (0,b"PI_ARTIFACT_RECEIPT_V1 "+b"a"*32+b"\njunk"),(0,b"x"*4000)])
def test_bad_after_send_remains_uncertain_no_retry(case,monkeypatch,out):
    c=case;calls=[];monkeypatch.setattr(c.port,"send",lambda offer:(calls.append(offer.action),out)[1])
    accept(c)
    assert c.ctrl.phase is U.Phase.CHECK_JOURNAL and c.port.ledger.pending and not c.port.ledger.active
    assert not c.ctrl.preview() and not c.ctrl.preview_restore()
    c.ctrl.close()
    another=U.ArtifactController(c.reader,c.port)
    assert another.phase is U.Phase.CHECK_JOURNAL and not another.preview() and calls==["put"]


def test_wrong_restore_receipt_and_close_after_send(case,monkeypatch):
    c=case;accept(c);assert c.ctrl.preview_restore()
    current=c.port.ledger.active;back=c.ctrl.offer;c.ctrl.consent(back,True)
    monkeypatch.setattr(c.port,"send",lambda _: (0,b"PI_ARTIFACT_RECEIPT_V1 "+b"b"*32+b"\n"))
    assert c.ctrl.submit(back);wait_for(c.app,lambda:c.ctrl.phase==U.Phase.CHECK_JOURNAL)
    assert c.port.ledger.active==current and c.port.ledger.pending==back.nonce


@pytest.mark.parametrize("when",["reading","review","sent"])
def test_close_and_cancellation(case,when):
    c=case
    if when=="reading":assert c.ctrl.preview()
    else:
        o=review(c)
        if when=="sent":c.ctrl.consent(o,True);assert c.ctrl.submit(o)
    c.ctrl.close();c.app.processEvents()
    assert c.ctrl.phase is U.Phase.CLOSED and c.ctrl.offer is None and not c.ctrl.preview()
    assert len(c.port.calls)==(0 if when=="reading" else 1)
    assert bool(c.port.ledger.pending)==(when=="sent")


def test_two_windows_cannot_duplicate(case):
    c=case;other=U.ArtifactController(c.reader,c.port)
    o=review(c);assert other.preview();wait_for(c.app,lambda:other.offer is not None)
    b=other.offer;c.ctrl.consent(o,True);other.consent(b,True);assert c.ctrl.submit(o) and not other.submit(b)
    wait_for(c.app,lambda:c.ctrl.phase is U.Phase.RECEIPTED)
    assert len([r for r in c.port.calls if r[0]=="--artifact-put"])==1
    other.close()


def test_expired_preview(case,monkeypatch):
    c=case;o=review(c);c.ctrl.consent(o,True)
    monkeypatch.setattr(U,"monotonic",lambda:o.expires)
    assert not c.ctrl.submit(o) and not c.port.ledger.pending


def test_same_receipt_restore_offer_expires_after_peer_cycle(case):
    c=case;accept(c);other=U.ArtifactController(c.reader,c.port)
    assert c.ctrl.preview_restore();first=c.ctrl.offer;c.ctrl.consent(first,True)
    assert other.preview_restore();back=other.offer;other.consent(back,True);assert other.submit(back)
    wait_for(c.app,lambda:other.phase is U.Phase.RECEIPTED)
    assert other.preview();wait_for(c.app,lambda:other.offer is not None)
    again=other.offer;other.consent(again,True);assert other.submit(again)
    wait_for(c.app,lambda:other.phase is U.Phase.RECEIPTED)
    assert c.port.ledger.active==first.previous
    assert not c.ctrl.submit(first)
    assert [r[0] for r in c.port.calls].count("--artifact-restore")==1
    other.close()


def test_pending_read_invalidated_if_peer_completed_in_callback(case,monkeypatch):
    c=case;second=U.FixturePort(c.port.ledger,str(c.root),c.line)
    other=U.ArtifactController(c.reader,second);original=c.port.read
    def during_read():
        assert other.preview();wait_for(c.app,lambda:other.offer is not None)
        put=other.offer;other.consent(put,True);assert other.submit(put)
        wait_for(c.app,lambda:other.phase is U.Phase.RECEIPTED)
        assert other.preview_restore();back=other.offer;other.consent(back,True);assert other.submit(back)
        wait_for(c.app,lambda:other.phase is U.Phase.RECEIPTED)
        return original()
    monkeypatch.setattr(c.port,"read",during_read)
    assert c.ctrl.preview();wait_for(c.app,lambda:c.ctrl.phase is not U.Phase.READING)
    assert c.ctrl.phase is U.Phase.IDLE and c.ctrl.offer is None
    other.close()


@pytest.mark.parametrize('point',['submit','queued'])
def test_unavailable_selection_provider_fails_closed(case,monkeypatch,point):
    c=case;o=review(c);c.ctrl.consent(o,True)
    def unavailable():raise RuntimeError('fixture widget gone')
    if point=='submit':
        monkeypatch.setattr(c.ctrl,'_current',unavailable)
        assert not c.ctrl.submit(o) and c.ctrl.phase is U.Phase.IDLE
    else:
        assert c.ctrl.submit(o);monkeypatch.setattr(c.ctrl,'_current',unavailable)
        wait_for(c.app,lambda:c.ctrl.phase is U.Phase.CHECK_JOURNAL)
        assert c.port.ledger.pending==o.nonce
    assert all(r[0]!='--artifact-put' for r in c.port.calls)


def test_real_start_invalidates_other_window_but_preview_and_cancel_do_not(case):
    c=case;ledger=c.port.ledger
    otherport=U.FixturePort(ledger,str(c.root),c.line)
    other=U.ArtifactController(c.reader,otherport,c.w)
    still_valid=review(c);c.ctrl.consent(still_valid,True)
    assert other.preview()
    wait_for(c.app,lambda:other.offer is not None)
    other.cancel()
    assert c.ctrl.offer is still_valid and ledger.generation==still_valid.ledger_generation
    assert other.preview()
    wait_for(c.app,lambda:other.offer is not None)
    stale=other.offer;other.consent(stale,True)
    assert c.ctrl.submit(still_valid)
    # No pump between reservation and this assertion. The second window
    # updates immediately; there is no stale enabled confirmation.
    assert ledger.generation==still_valid.ledger_generation+1
    assert other.offer is None and other.phase is U.Phase.IDLE
    assert not other.submit(stale) and not other.preview()
    wait_for(c.app,lambda:c.ctrl.phase is U.Phase.RECEIPTED)
    assert other.preview_restore()
    back=other.offer;other.consent(back,True);assert other.submit(back)
    wait_for(c.app,lambda:other.phase is U.Phase.RECEIPTED)
    fresh=review(c)
    assert fresh.ledger_generation==still_valid.ledger_generation+2
    assert not c.ctrl.submit(fresh) and not c.ctrl.submit(still_valid)
    c.ctrl.consent(fresh,True);assert c.ctrl.submit(fresh)
    wait_for(c.app,lambda:c.ctrl.phase is U.Phase.RECEIPTED)
    assert ledger.generation==fresh.ledger_generation+1
    other.close()


def test_transport_returns_after_close_hold_receipt_for_review(case,monkeypatch):
    c=case;calls=[];o=review(c)
    def close_and_reply(offer):
        calls.append(offer)
        c.ctrl.close()
        return 0,b"PI_ARTIFACT_RECEIPT_V1 "+b"a"*32+b"\n"
    monkeypatch.setattr(c.port,"send",close_and_reply)
    c.ctrl.consent(o,True);assert c.ctrl.submit(o)
    wait_for(c.app,lambda:c.ctrl.phase is U.Phase.CLOSED)
    assert calls==[o] and c.port.ledger.pending==o.nonce and c.port.ledger.active is None
    other=U.ArtifactController(c.reader,c.port,c.w)
    assert other.phase is U.Phase.CHECK_JOURNAL and not other.preview() and not other.preview_restore()
    other.close()


def test_reader_reenters_during_submit_cannot_consume_replaced_offer(case,monkeypatch):
    c=case;old=review(c);c.ctrl.consent(old,True)
    def renew():
        monkeypatch.setattr(c.ctrl,"_current",c.reader)
        c.ctrl.cancel()
        assert c.ctrl.preview()
        wait_for(c.app,lambda:c.ctrl.phase is U.Phase.REVIEW)
        return old.selection
    monkeypatch.setattr(c.ctrl,"_current",renew)
    assert not c.ctrl.submit(old)
    new=c.ctrl.offer
    assert new is not old and new.selection==old.selection and new.ledger_generation==old.ledger_generation
    assert c.ctrl.phase is U.Phase.REVIEW and not c.ctrl.submit(new)
    assert c.port.ledger.pending is None and all(op[0]=="--artifact-preview" for op in c.port.calls)
