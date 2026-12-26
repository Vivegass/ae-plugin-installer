"""Only synthetic snapshots, evidence and local Qt widgets. No live state or execution."""
import os
from dataclasses import replace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
import pytest
from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtWidgets import QApplication, QPushButton

from ae_plugin_installer import ui_inventory as ui, ui_preview as p
from ae_plugin_installer import inventory as i
from test_uninstall_preview import world, SID, OTHER


@pytest.fixture(scope="module")
def app():
    existing = QApplication.instance()
    app = existing or QApplication([])
    yield app
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()
    if existing is None:
        app.shutdown()


@pytest.fixture
def pane(app, tmp_path):
    snap, facts = world(tmp_path)
    # A second leaf in the same display family; intentionally no facts for it.
    ent = snap.entries[0]
    other = replace(ent, relative=ent.relative.with_name('shake.aex'), physical_id='fs:1:02',
                    product_id=None, effects=(), effects_complete=False)
    snap = replace(snap, entries=snap.entries+(other,), resources=snap.resources+(
        i.PhysicalResource(other.physical_id,'file_id',(other.location,)),))
    requests = []
    reader = p.EvidenceReader(snap, facts, actor_sid=SID)
    def read(request):
        requests.append(request)
        return reader(request)
    read.context = reader.context
    w = ui.InventoryPane(preview_provider=read)
    w.show_snapshot(snap)
    yield w, requests, snap, facts
    w.close()
    w.deleteLater()
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    app.processEvents()


def leaf(w, name):
    return next(it for it, row in w._leaves.values() if row.relative.name==name)


def choose(w, kind):
    menu = w.mutation_buttons[-1].menu()
    menu.aboutToShow.emit()
    action = menu.actions()[0 if kind == 'artifact' else 1]
    assert action.isEnabled()
    action.trigger()


def test_explicit_intents_same_file_and_product_are_distinct(pane):
    w, requests, snap, _ = pane
    w._activate(leaf(w, 'shine.aex'), 3)
    assert not requests
    choose(w, 'artifact')
    assert requests[-1] == p.Request(snap.revision,p.snapshot_key(snap), requests[-1].view, 'artifact', (p.subject_id(snap.entries[0]),))
    assert not w.last_preview.can_execute
    for visible in ('shine.aex', 'AE', 'Premiere', 'universe.shine', 'Копия', 'эффект', 'Продукт останется'):
        assert visible in w.detail.text()
    assert 'shake.aex' not in w.detail.text()
    for proven in (SID,'scan-1','receipt-3','facts-9','filter-4'):
        assert proven in w.detail.text()
    choose(w, 'product')
    assert requests[-1].kind == 'product'
    assert 'Maxon Universe' in w.detail.text() and 'Состав продукта не подтверждён' in w.detail.text()
    assert not w.last_preview.can_execute
    assert all(not btn.isEnabled() for btn in w.mutation_buttons[:3])
    assert not any(b.text() in ('Удалить','Выполнить') for b in w.findChildren(QPushButton))


def test_family_filters_and_pending_menu_do_not_retarget(pane):
    w, requests, snap, _ = pane
    ids = tuple(p.subject_id(row) for row in snap.entries)
    w._activate(w.tree.topLevelItem(0), 0)
    menu = w.mutation_buttons[-1].menu()
    menu.aboutToShow.emit()
    assert not menu.actions()[1].isEnabled()
    menu.actions()[0].trigger()
    assert requests[-1].selected == ids
    assert 'Исключено' in w.detail.text() and 'shake.aex' in w.detail.text()
    menu.aboutToShow.emit()
    w.search.setText('shine')
    assert not w.last_preview and w.selected_count == 1
    # QAction triggered after filter changed cannot switch to a new selection.
    menu.actions()[0].trigger()
    assert len(requests)==1
    choose(w, 'artifact')
    assert requests[-1].selected==ids[:1]
    w.clear_selection()
    assert not w.last_preview and not w.mutation_buttons[-1].isEnabled()


@pytest.mark.parametrize('which',['refresh','clear','selection','install','filter','catalog','snapshot'])
def test_obsolete_callback_never_replaces_new_details(pane, which):
    w, requests, snap, facts=pane
    reader=p.EvidenceReader(snap, facts, actor_sid=SID)
    def reentrant(req):
        if which=='refresh':
            w._provider=lambda cancel: snap
            w.refresh()
        elif which=='install': w.invalidate()
        elif which=='selection': w._activate(leaf(w,'shake.aex'),1)
        elif which=='clear': w.clear_selection()
        elif which=='catalog': w.catalog.setCurrentRow(3)
        elif which=='snapshot': w.show_snapshot(snap)
        else: w.search.setText('shine')
        return reader(req)
    reentrant.context=reader.context
    w._preview_provider=reentrant
    w._activate(leaf(w,'shine.aex'),2)
    choose(w,'artifact')
    assert not w.last_preview and 'Копия:' not in w.detail.text()


def test_default_partial_and_missing_evidence_are_honest(pane):
    w, _, snap, facts=pane
    w._activate(leaf(w,'shake.aex'),1)
    choose(w,'artifact')
    assert 'Исключено' in w.detail.text() and 'Нет проверенной привязки' in w.detail.text()
    w.show_snapshot(replace(snap, issues=(i.Issue('denied',snap.entries[0].location),)))
    w._activate(leaf(w,'shine.aex'),1)
    assert not w.mutation_buttons[-1].isEnabled()
    w._preview_provider=None
    w.show_snapshot(snap)
    w._activate(leaf(w,'shine.aex'),1)
    assert not w.mutation_buttons[-1].isEnabled() and 'проверенн' in w.detail.text().lower()


def test_reader_rejects_stale_unseen_foreign_and_unproved_product(tmp_path):
    snap, facts=world(tmp_path)
    req=p.Request(snap.revision,p.snapshot_key(snap),3,'artifact',(p.subject_id(snap.entries[0]),))
    reader=p.EvidenceReader(snap,facts,actor_sid=SID)
    assert not reader(replace(req,revision='elsewhere')).items
    for f,actor in ((replace(facts,visible_subjects=frozenset()),SID),(facts,OTHER)):
        result=p.EvidenceReader(snap,f,actor_sid=actor)(req)
        assert not any(x.included for x in result.items)
    changed=replace(facts,candidates=(replace(facts.candidates[0],product_id=None),))
    product=p.EvidenceReader(snap,changed,actor_sid=SID)(replace(req,kind='product'))
    assert not any(x.included for x in product.items)
    with pytest.raises(ValueError):
        replace(req,selected=('C:/path/plugin.aex',))
    with pytest.raises(ValueError):
        replace(req,kind='product',selected=('entry-0','entry-1'))


def test_foreign_stale_or_partial_response_not_accepted(pane):
    w,_,snap,facts=pane
    w._activate(leaf(w,'shine.aex'),1)
    reader=p.EvidenceReader(snap,facts,actor_sid=SID)
    for fault in ('request','extra','missing','duplicate'):
        def corrupt(req):
            report=reader(req)
            if fault=='request':
                return replace(report,request=replace(req,view=req.view+1))
            rows=report.items
            if fault=='extra': rows=rows+(replace(rows[0],subject='entry-1'),)
            elif fault=='missing': rows=()
            else: rows=rows*2
            return replace(report,items=rows)
        corrupt.context=reader.context
        w._preview_provider=corrupt
        choose(w,'artifact')
        assert w.last_preview is None and 'провер' in w.detail.text().lower()

def test_registered_product_does_not_depend_on_file_backup(tmp_path):
    snap, facts=world(tmp_path)
    c=facts.candidates[0]
    no_backup=replace(c,artifact=replace(c.artifact,backup=None))
    reader=p.EvidenceReader(snap,replace(facts,candidates=(no_backup,)),actor_sid=SID)
    req=p.Request(snap.revision,p.snapshot_key(snap),1,'artifact',(p.subject_id(snap.entries[0]),))
    assert not reader(req).items[0].included
    assert reader(replace(req,kind='product')).items[0].included
    # A same-name registration is insufficient when the component observation changed.
    swapped=replace(no_backup,artifact=replace(no_backup.artifact,current=replace(c.artifact.current,generation='another')))
    bad=p.EvidenceReader(snap,replace(facts,candidates=(swapped,)),actor_sid=SID)
    assert not bad(replace(req,kind='product')).items[0].included


def test_single_visible_group_check_is_not_explicit_product_pick(pane):
    w, requests, _, _=pane
    w.search.setText('shine')
    w._activate(w.tree.topLevelItem(0),0)
    menu=w.preview_button.menu()
    menu.aboutToShow.emit()
    assert w.selected_count==1 and not menu.actions()[1].isEnabled()
    menu.actions()[1].trigger()
    assert not requests

def test_bottom_strip_order_and_actual_menu_click(pane, app):
    from PySide6.QtCore import Qt
    from PySide6.QtTest import QTest
    w, requests, _, _=pane
    w.resize(1440,900)
    w.show()
    w.tree.expandAll()
    app.processEvents()
    row=leaf(w,'shine.aex')
    pos=w.tree.visualRect(w.tree.indexFromItem(row,2)).center()
    QTest.mouseClick(w.tree.viewport(),Qt.MouseButton.LeftButton,pos=pos)
    first,second,settings,preview=w.mutation_buttons
    assert first.x()<second.x()<settings.x()<w.clear_button.x()<preview.x()
    assert preview.isEnabled()
    menu = preview.menu()
    QTest.mouseClick(preview, Qt.MouseButton.LeftButton)
    assert QTest.qWaitForWindowExposed(menu, 2000), "preview menu did not open"
    action = menu.actions()[0]
    point = menu.actionGeometry(action).center()
    assert action.isEnabled() and menu.actionAt(point) is action
    QTest.mouseClick(menu, Qt.MouseButton.LeftButton, pos=point)
    assert not menu.isVisible()
    assert len(requests)==1 and w.last_preview and 'shine.aex' in w.detail.text()

def test_same_revision_reordered_or_missing_rows_cannot_redirect_preview(pane):
    w, requests, snap, facts=pane
    w.show_snapshot(replace(snap,entries=tuple(reversed(snap.entries))))
    w._activate(leaf(w,'shake.aex'),1)
    choose(w,'artifact')
    assert all(not x.included for x in w.last_preview.items)
    assert 'shine.aex' not in w.detail.text()
    w.clear_selection()
    w._activate(leaf(w,'shine.aex'),1)
    choose(w,'artifact')
    assert w.last_preview.items[0].included and 'shine.aex' in w.detail.text()
    # Even if the producer erroneously reuses a revision and drops a row, do not
    # redirect a click to a different file that happens to inherit its position.
    reader=p.EvidenceReader(replace(snap,entries=(snap.entries[1],)),facts,actor_sid=SID)
    assert reader(requests[-1]).blocker

@pytest.mark.parametrize('fault',['foreign_sid','stale_receipt','stale_evidence','reentrant_actor'])
def test_response_context_must_match_previously_bound_actor_and_evidence(pane, fault):
    w, _, snap, facts=pane
    reader=p.EvidenceReader(snap,facts,actor_sid=SID)
    def switched(req):
        report=reader(req)
        ctx=report.context
        if fault=='reentrant_actor':
            switched.context=replace(ctx,actor_sid=OTHER)
            return report
        if fault=='foreign_sid':
            return replace(report,context=replace(ctx,actor_sid=OTHER))
        rev=replace(ctx.revisions,**({'receipts':'stale'} if fault=='stale_receipt' else {'evidence':'stale'}))
        return replace(report,context=replace(ctx,revisions=rev))
    switched.context=reader.context
    w._preview_provider=switched
    w._activate(leaf(w,'shine.aex'),1)
    choose(w,'artifact')
    assert not w.last_preview and 'Копия:' not in w.detail.text()

def test_same_revision_added_alias_blocks_old_file_proposal(pane):
    w,_,snap,_=pane
    first=snap.entries[0]
    alias=replace(first,relative=first.relative.with_name('another.aex'))
    resources=(replace(snap.resources[0],locations=(first.location,alias.location)),)+snap.resources[1:]
    changed=replace(snap,entries=snap.entries+(alias,),resources=resources)
    w.show_snapshot(changed)
    w._activate(leaf(w,'shine.aex'),1)
    choose(w,'artifact')
    assert w.last_preview.blocker and not w.last_preview.items
    assert SID not in w.detail.text() # Do not present context as verified if snapshots differ.

@pytest.mark.parametrize('fault',['other_resource','wrong_root','other_entry','other_candidate','alias_candidate',
                                  'unknown_parent','reparse','moved_identity'])
def test_leaf_product_binding_denies_contradictions_without_poisoning_explicit_registration(tmp_path,fault):
    from ae_plugin_installer import uninstall as model
    snap,facts=world(tmp_path)
    entry=snap.entries[0]
    c=facts.candidates[0]
    w=c.artifact.before
    def changed_witness(new_state):
        return replace(facts,candidates=(replace(c,artifact=replace(c.artifact,
                                       before=new_state,current=new_state)),))
    if fault=='other_resource':
        snap=replace(snap,resources=snap.resources+(i.PhysicalResource('another','file_id',(entry.location,)),))
    elif fault=='wrong_root':
        facts=replace(facts,roots=(replace(facts.roots[0],physical_root='replaced-root'),))
    elif fault=='other_entry':
        snap=replace(snap,entries=(entry,replace(entry,physical_id='another')))
    elif fault in ('other_candidate','alias_candidate'):
        new=replace(w,identity='another',proof=replace(w.proof,identity='another')) if fault=='other_candidate' else replace(
            w,target=replace(w.target,relative='other.aex'))
        c2=replace(c,id='second',artifact=replace(c.artifact,before=new,current=new))
        facts=replace(facts,candidates=(c,c2))
    elif fault=='unknown_parent':
        facts=changed_witness(replace(w,parents=(w.parents[0],'',w.parents[-1])))
    elif fault=='reparse':
        facts=changed_witness(replace(w,reparse_free=False))
    elif fault=='moved_identity':
        snap=replace(snap,resources=(replace(snap.resources[0],locations=(entry.location,entry.location.with_name('other.aex'))),))
    req=p.Request(snap.revision,p.snapshot_key(snap),1,'product',(p.subject_id(entry),))
    report=p.EvidenceReader(snap,facts,actor_sid=SID)(req)
    assert report.blocker or (report.items and not any(x.included for x in report.items))
    assert 'весь зарегистрированный продукт' not in report.format_text()
    # Control: an explicitly selected registered product has a distinct PI06
    # intent. Its read-only OS listing does not derive authority from a file.
    selection=model.Selection(facts.revisions,(model.Intent('product','uni'),),frozenset({'uni'}))
    global_report=model.preview(snap,facts,selection,actor_sid=SID)
    if fault!='alias_candidate':  # globally conflicting candidate identities invalidate the whole PI06 catalog
        assert global_report.rows[0].route=='windows_apps' and not global_report.can_execute
