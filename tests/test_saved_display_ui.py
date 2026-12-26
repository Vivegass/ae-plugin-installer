"""W0c/E2 UI: actual Qt, memory-only saved-read port and synthetic plugin files."""
from contextlib import contextmanager
from dataclasses import replace
from threading import Event, current_thread
from types import SimpleNamespace

import pytest
from PySide6.QtTest import QTest

from ae_plugin_installer import ae_effect_display as d, inventory as inv, ui_inventory as ui, ui_preview
from test_ae_effect_display import MemoryPort, BASE, _pe, _pipl, _prefs, TEST_MATCH, FIXTURE_VERSION
from test_inventory_ui import app, close_fixture_windows, snap, wait_for


class Capture:
    def __init__(self):
        self.calls = []
        self.ready = Event()
        self.block = Event()
        self.stall = False
        self.fail = False
        self.active = self.high = 0

    @contextmanager
    def __call__(self, snapshot, request):
        assert current_thread().name == "PiSavedFlagsReadOnly"
        self.calls.append((snapshot, request))
        self.active += 1
        self.high = max(self.high, self.active)
        try:
            self.ready.set()
            if self.stall:
                self.block.wait(3)
            if self.fail:
                raise RuntimeError("PRIVATE-do-not-display")
            files = {s: (BASE, len(BASE), i+100) for i, s in enumerate(request.subject_ids)}
            yield SimpleNamespace(port=MemoryPort(request, files))
        finally:
            self.active -= 1


def idle(w):
    return not w._saved_jobs and w._saved_pending is None


def pane(app, snap, factory, size=(1440,900)):
    w = ui.InventoryPane(lambda cancelled: snap, saved_display_provider=factory, saved_host_id="fixture-host")
    w.resize(*size)
    w.show()
    w.show_snapshot(snap)
    app.processEvents()
    assert not factory.calls
    return w


def item(w, name):
    return next(it for it, row in w._leaves.values() if row.relative.name == name)


def test_one_exact_saved_row_real_inspector_no_mutation_and_clear(app, snap):
    factory = Capture()
    w = pane(app, snap, factory)
    cell = item(w, "Glow.aex")
    w._activate(cell, 1)
    wait_for(app, lambda: idle(w))
    request = factory.calls[0][1]
    row = next(r for r in snap.entries if r.relative.name == "Glow.aex")
    assert factory.calls[0][0] is snap and request.inventory_revision == snap.revision
    assert request.subject_ids == request.visible_ids == (ui_preview.subject_id(row),)
    assert cell.text(2) == "\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e: \u0432\u044b\u043a\u043b."
    assert TEST_MATCH in w.detail.text() and "\u043d\u0435 \u043f\u0440\u043e\u0432\u0435\u0440\u044f\u043b\u043e\u0441\u044c" in w.detail.text()
    assert not any(b.isEnabled() for b in w.mutation_buttons)
    w.clear_selection()
    assert cell.text(2) == ui.UNKNOWN and not w.saved_status.isVisible()
    w.close()


@pytest.mark.parametrize("change", ["filter","host","close","selection","invalidate"])
def test_async_context_change_discards_blocked_read(app, snap, change):
    factory = Capture()
    factory.stall = True
    w = pane(app, snap, factory)
    w._activate(item(w,"Glow.aex"),1)
    wait_for(app,factory.ready.is_set)
    if change == "filter":
        w.search.setText("Shake")
        w.search.setText("")
    elif change == "host":
        w.set_saved_host("second-host")
    elif change == "selection":
        w.clear_selection()
        w._activate(item(w,"Shake.aex"),2)
    elif change == "close":
        w.close()
    else:
        w.invalidate()
    factory.block.set()
    wait_for(app, lambda: idle(w))
    assert factory.high == 1
    assert len(factory.calls) == (2 if change == "selection" else 1)
    if change == "selection":
        assert item(w,"Shake.aex").text(2) == "\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e: \u0432\u044b\u043a\u043b."
        assert item(w,"Glow.aex").text(2) == ui.UNKNOWN
    else:
        assert not w._saved_observed
    w.close()


def test_unavailable_port_keeps_inventory_private_error_and_actions_closed(app,snap):
    factory = Capture()
    factory.fail = True
    w = pane(app,snap,factory)
    w._activate(item(w,"Shake.aex"),1)
    wait_for(app,lambda: idle(w))
    assert len(w._entries) == len(snap.entries) and w.selected_count == 1
    assert item(w,"Shake.aex").text(2) == ui.UNKNOWN
    assert "\u0421\u043f\u0438\u0441\u043e\u043a \u043f\u043b\u0430\u0433\u0438\u043d\u043e\u0432 \u0434\u043e\u0441\u0442\u0443\u043f\u0435\u043d" in w.saved_status.text()
    assert "PRIVATE" not in w.detail.text()+w.saved_status.text()+w.saved_status.toolTip()
    assert not any(b.isEnabled() for b in w.mutation_buttons)
    w.close()


def test_visible_or_group_request_bounded_to_20_real_rows(app,tmp_path):
    root = tmp_path / "fake-media"
    (root/"Universe").mkdir(parents=True)
    for n in range(75):
        (root/"Universe"/f"Effect-{n:03}.aex").write_bytes(b"synthetic only")
    snap = inv.scan([inv.ScanRoot("mediacore",root)])
    factory = Capture()
    w = pane(app,snap,factory,(1920,1080))
    w.tree.expandAll()
    app.processEvents()
    w.request_visible_saved()
    wait_for(app,lambda: idle(w))
    first = factory.calls[0][1]
    assert len(first.subject_ids) == 20
    cell = w.tree.topLevelItem(0)
    w._activate(cell,0)
    wait_for(app,lambda: idle(w))
    assert w.selected_count == 75
    assert len(factory.calls[1][1].subject_ids) == 20
    # Collision across the selection invalidates earlier partial candidate flags.
    assert not any(it.text(2).startswith("\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e:") for it,_ in w._leaves.values())
    w.close()


def test_multikey_details_and_no_missing_inference(app,snap):
    class Source(Capture):
        @contextmanager
        def __call__(self,snapshot,req):
            blob = _pe((4,1033,_pipl()),(5,1033,_pipl("OTHER KEY",125)))
            self.calls.append((snapshot,req))
            yield SimpleNamespace(port=MemoryPort(req,{req.subject_ids[0]:(blob,len(blob),300)},_prefs(value=b"01")))
    factory=Source()
    w=pane(app,snap,factory)
    cell=item(w,"Independent.aex")
    w._activate(cell,1)
    wait_for(app,lambda: idle(w))
    assert cell.text(2) == "\u041f\u043e \u044d\u0444\u0444\u0435\u043a\u0442\u0430\u043c: 2"
    assert "\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e: \u0432\u043a\u043b." in w.detail.text() and "OTHER KEY" in w.detail.text()
    assert "\u041d\u0435\u0438\u0437\u0432\u0435\u0441\u0442\u043d\u043e (\u043d\u0435\u0442 \u0437\u0430\u043f\u0438\u0441\u0438)" in w.detail.text()
    assert not any(b.isEnabled() for b in w.mutation_buttons)
    w.close()


def test_explicit_refresh_fetches_only_on_screen_no_implicit_reads(app,snap):
    factory=Capture()
    w=pane(app,snap,factory)
    w.refresh_button.click()
    wait_for(app,lambda: not w.running and idle(w))
    assert factory.calls and factory.calls[0][0] is snap
    assert len(factory.calls[0][1].subject_ids) == 1  # two files in a collapsed family
    assert item(w,"Independent.aex").text(2) == "\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e: \u0432\u044b\u043a\u043b."
    w.search.setText("Shake")
    assert item(w,"Shake.aex").text(2) == ui.UNKNOWN
    assert len(factory.calls)==1
    w.close()


def test_refresh_preserves_expanded_scrolled_group_for_different_visible_flags(app,tmp_path):
    root=tmp_path/"MC"
    for idx in range(90):
        p=root/"Universe"/f"Effect-{idx:03}.aex"
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(b"fixture")
    snap=inv.scan([inv.ScanRoot("mediacore",root)])
    fac=Capture()
    w=pane(app,snap,fac)
    w.tree.expandAll(); w.tree.doItemsLayout()
    bar=w.tree.verticalScrollBar();bar.setValue(bar.maximum())
    app.processEvents()
    w.request_visible_saved()
    wait_for(app,lambda: idle(w))
    expected=fac.calls[-1][1].subject_ids
    assert ui_preview.subject_id(snap.entries[0]) not in expected
    w.refresh_button.click()
    wait_for(app,lambda: not w.running and idle(w))
    assert len(fac.calls)==2
    lookup={ui_preview.subject_id(r):r.relative.name for r in snap.entries}
    current = fac.calls[-1][1].subject_ids
    # At the bottom Qt can clamp the scroll bar by one row as status labels
    # change height. The whole inner viewport segment must remain in place.
    assert set(expected[1:-1]) <= set(current)
    assert abs(int(lookup[current[0]][7:10])-int(lookup[expected[0]][7:10])) <= 1
    w.close()


def test_origin_reasons_are_bounded_and_do_not_claim_runtime(app,snap):
    class Missing(Capture):
        @contextmanager
        def __call__(self,snapshot,req):
            yield SimpleNamespace(port=None,reason="unsupported_host_build")
    f=Missing()
    w=pane(app,snap,f)
    w._activate(item(w,"Independent.aex"),1)
    wait_for(app,lambda: idle(w))
    assert "26.3.x" in w.saved_status.text() and item(w,"Independent.aex").text(2)==ui.UNKNOWN
    w.close()


def test_late_stale_after_prior_batch_exposes_no_partial_flags(app,snap):
    class Stale(Capture):
        @contextmanager
        def __call__(self,snapshot,req):
            p=MemoryPort(req,{s:(BASE,len(BASE),i+40) for i,s in enumerate(req.subject_ids)})
            orig=p.is_current
            checks=[]
            def current(*args):
                if p.opens:
                    checks.append(1)
                return orig(*args) and len(checks)<3
            p.is_current=current
            self.calls.append((snapshot,req))
            yield SimpleNamespace(port=p)
    f=Stale();w=pane(app,snap,f)
    w._activate(item(w,"Independent.aex"),1)
    wait_for(app,lambda: idle(w))
    assert f.calls and "\u0421\u043f\u0438\u0441\u043e\u043a \u043f\u043b\u0430\u0433\u0438\u043d\u043e\u0432 \u0434\u043e\u0441\u0442\u0443\u043f\u0435\u043d" in w.saved_status.text()
    assert not w._saved_observed and item(w,"Independent.aex").text(2)==ui.UNKNOWN
    w.close()



def test_switch_from_standard_to_beta_keeps_inventory_but_no_previous_flags(app,snap):
    class Edition(Capture):
        @contextmanager
        def __call__(self,snapshot,req):
            if req.host_id=="fixture-beta":
                self.calls.append((snapshot,req))
                yield SimpleNamespace(port=None,reason="unsupported_host_edition")
            else:
                with super().__call__(snapshot,req) as admission:
                    yield admission
    f=Edition();w=pane(app,snap,f)
    w._activate(item(w,"Independent.aex"),1)
    wait_for(app,lambda: idle(w))
    assert item(w,"Independent.aex").text(2)=="\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e: \u0432\u044b\u043a\u043b."
    w.set_saved_host("fixture-beta")
    assert len(f.calls)==1 and "\u0421\u043e\u0445\u0440\u0430\u043d\u0435\u043d\u043e:" not in w.detail.text()
    assert item(w,"Independent.aex").text(2)==ui.UNKNOWN
    w.request_visible_saved()
    wait_for(app,lambda: idle(w))
    assert len(w._entries)==len(snap.entries) and w.selected_count==1
    assert "\u0441\u0442\u0430\u043d\u0434\u0430\u0440\u0442\u043d\u0430\u044f \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043a\u0430 AE 2026" in w.saved_status.text()
    assert item(w,"Independent.aex").text(2)==ui.UNKNOWN and not w._saved_observed
    w.close()

