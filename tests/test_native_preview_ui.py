"""G2 async preview. Only synthetic snapshots/NTFS, never installed Adobe files."""
from dataclasses import replace
from threading import Event, current_thread, main_thread

import pytest
from PySide6.QtCore import QTimer
from ae_plugin_installer import ui_inventory as ui, ui_preview as p, inventory as inv
from ae_plugin_installer import removal_impact, gui
from test_inventory_ui import app, close_fixture_windows, snap, wait_for
from test_native_ae_scope import tree


class Factory:
    def __init__(self):
        self.opened, self.release = Event(), Event()
        self.requests = []
        self.prepared = []
        self.stall = False
        self.fail = False
        self.scope_change = False
        self.high = self.active = 0

    def __call__(self, snapshot):
        assert current_thread() is not main_thread()
        self.prepared.append(snapshot)
        context = removal_impact.PreparedImpact(snapshot).context
        def read(request, *, cancelled):
            assert current_thread() is not main_thread()
            self.active += 1
            self.high = max(self.high, self.active)
            self.requests.append((request, cancelled))
            self.opened.set()
            try:
                if self.stall:
                    assert self.release.wait(3)
                if self.fail:
                    raise RuntimeError('PRIVATE fixture diagnostic')
                if self.scope_change:
                    read.context = replace(context,actor_sid='unrelated')
                return p.Report(request, tuple(p.Item(token,True,'synthetic verified member') for token in request.selected),
                                context=context)
            finally:
                self.active -= 1
        read.context = context
        return read


def leaf(w, name):
    return next(i for i, e in w._leaves.values() if e.relative.name==name)


def choose(w, kind='artifact'):
    w.preview_button.menu().aboutToShow.emit()
    assert w.preview_actions[kind].isEnabled()
    w.preview_actions[kind].trigger()


def pane(app, snapshot, factory, size=(1440,900)):
    w=ui.InventoryPane(native_preview_factory=factory)
    w.setStyleSheet(gui.QSS + ui.STYLES)
    w.resize(*size); w.show(); w.show_snapshot(snapshot); w.tree.expandAll(); app.processEvents()
    return w


def idle(w):
    return not w._native_jobs and w._native_pending is None


def test_native_worker_only_explicit_group_action_and_respins_ui(app,snap):
    factory=Factory();factory.stall=True
    w=pane(app,snap,factory)
    w._activate(w.tree.topLevelItem(0),0)
    assert w.selected_count==2 and not factory.prepared
    assert all(not b.isEnabled() for b in w.mutation_buttons[:3])
    choose(w)
    try:
        alive=Event();QTimer.singleShot(0,alive.set)
        wait_for(app,lambda:factory.opened.is_set() and alive.is_set())
        assert not w.last_preview and factory.prepared==[snap]
        assert len(factory.requests[0][0].selected)==2
    finally:
        factory.release.set()
    wait_for(app,lambda:idle(w))
    assert w.last_preview and not w.last_preview.can_execute and 'synthetic verified member' in w.detail.text()


@pytest.mark.parametrize('which',['filter','catalog','host','clear','close','snapshot','menu','hidden_menu'])
def test_obsolete_worker_or_menu_never_publishes(app,snap,which):
    factory=Factory();factory.stall=True
    w=pane(app,snap,factory);w._activate(leaf(w,'Glow.aex'),1)
    if which=='hidden_menu':
        menu=w.preview_button.menu()
        menu.aboutToShow.emit();menu.aboutToHide.emit()
        wait_for(app,lambda:not w._pending_menu)
        w.preview_actions['artifact'].trigger()
        assert not factory.prepared
        return
    choose(w)
    try:
        wait_for(app,factory.opened.is_set)
        if which=='filter': w.search.setText('Shake');w.search.clear()
        elif which=='catalog': w.catalog.setCurrentRow(3);w.catalog.setCurrentRow(0)
        elif which=='host': w.set_saved_host('another')
        elif which=='clear': w.clear_selection()
        elif which=='close': w.close()
        elif which=='snapshot': w.show_snapshot(snap)
        else: w.preview_button.menu().aboutToShow.emit()
        assert factory.requests[0][1]()
    finally:
        factory.release.set()
    wait_for(app,lambda:idle(w))
    assert w.last_preview is None and 'synthetic verified member' not in w.detail.text()


def test_single_flight_and_latest_explicit_only(app,snap):
    factory=Factory();factory.stall=True
    w=pane(app,snap,factory);w._activate(leaf(w,'Glow.aex'),1)
    choose(w)
    try:
        wait_for(app,factory.opened.is_set)
        w.clear_selection();w._activate(leaf(w,'Independent.aex'),1)
        choose(w);choose(w)
        assert len(factory.requests)==1 and factory.requests[0][1]()
    finally:
        factory.release.set()
    wait_for(app,lambda:idle(w))
    assert factory.high==1 and len(factory.requests)==2 and len(factory.prepared)==2
    assert w.last_preview.request==factory.requests[1][0]


@pytest.mark.parametrize('mode',['fail','scope_change'])
def test_worker_failure_or_context_drift_never_leaks_diagnostic(app,snap,mode):
    f=Factory();setattr(f,mode,True);w=pane(app,snap,f);w._activate(leaf(w,'Glow.aex'),1);choose(w)
    wait_for(app,lambda:idle(w))
    assert w.last_preview is None and 'PRIVATE' not in w.detail.text()
    assert 'synthetic verified member' not in w.detail.text() and 'провер' in w.detail.text().lower()


def test_duplicate_display_keys_and_oversize_group_denied_before_factory(app,snap):
    f=Factory();e=snap.entries[0]
    dup=replace(snap,entries=(e,replace(e,owner='other')))
    w=pane(app,dup,f);w._activate(leaf(w,e.relative.name),1)
    assert not w.preview_button.isEnabled() and not f.prepared
    rep=next(r for r in snap.entries if r.group)
    rows=tuple(replace(rep,relative=rep.relative.with_name(f'{n}.aex'),physical_id=f'fs:2:{n}') for n in range(65))
    w.show_snapshot(replace(snap,entries=rows))
    w._activate(w.tree.topLevelItem(0),0)
    assert w.selected_count==65 and not w.preview_button.isEnabled() and '64' in w.preview_button.toolTip()


@pytest.mark.parametrize('size,kind',[((1440,900),'artifact'),((1920,1080),'product')])
def test_real_prepared_impact_in_worker_partial_and_no_unproved_product(app,tree,size,kind,tmp_path):
    _,_,_,_,_,_,_,_,_,b,snap,_=tree
    row=next(e for e in snap.entries if e.location==b)
    tagged=replace(row,product_id='unproven-fixture-name')
    snapshot=replace(snap,entries=tuple(tagged if e==row else e for e in snap.entries),
                     issues=(inv.Issue('fixture_missing_root',row.root.path),))
    w=pane(app,snapshot,removal_impact.PreparedImpact,size)
    w._activate(leaf(w,b.name),1);choose(w,kind)
    wait_for(app,lambda:idle(w))
    report=w.last_preview
    assert report and not report.can_execute and len(report.items)==1
    assert all(not b.isEnabled() for b in w.mutation_buttons[:3])
    if kind=='artifact':
        assert report.items[0].included and 'MediaCore' in w.detail.text() and 'неполн' in w.detail.text()
    else:
        assert not report.items[0].included and 'продукт' in w.detail.text() and 'не подтвержден' in w.detail.text()
    app.processEvents()
    pix=w.grab()
    assert (pix.width(),pix.height())==size
    assert pix.save(str(tmp_path / f'g2-{size[0]}x{size[1]}-{kind}.png'))


def test_ports_cannot_be_ambiguous(app):
    with pytest.raises(ValueError):
        ui.InventoryPane(native_preview_factory=Factory(),preview_provider=lambda req: None)


def test_physical_qt_menu_click_publishes_exactly_once(app,snap):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    fac=Factory()
    w=pane(app,snap,fac)
    w._activate(leaf(w,'Glow.aex'),1)
    menu=w.preview_button.menu()
    timer=QTimer(w); timer.setSingleShot(True);timer.timeout.connect(menu.close);timer.start(3000)
    def click_visible_action():
        if menu.isVisible():
            QTest.mouseClick(menu,Qt.MouseButton.LeftButton,
                             pos=menu.actionGeometry(w.preview_actions['artifact']).center())
    menu.aboutToShow.connect(lambda:QTimer.singleShot(0,menu,click_visible_action))
    QTest.mouseClick(w.preview_button,Qt.MouseButton.LeftButton)
    wait_for(app,lambda:w.last_preview is not None)
    timer.stop()
    assert len(fac.requests)==1 and idle(w) and not w.last_preview.can_execute
