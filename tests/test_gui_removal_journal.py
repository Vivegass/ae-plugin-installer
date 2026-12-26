"""Journal of explicit removal actions; only synthetic inventory, Qt and user CEP fixture."""
from pathlib import Path
import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QDialog
from ae_plugin_installer import gui, core, ui_cep_mutation as C, native_cep_quarantine as Q
from ae_plugin_installer import user_history_store as H, inventory as I, ui_registered_products
from test_inventory_ui import app, close_fixture_windows, snap, wait_for
from test_gui_read_ports import wiring
from test_gui_inventory_context_menu import context, choose, act
from test_native_preview_ui import Factory, idle
from test_ui_cep_mutation import package, tree, click, wait

scan_fixture = I.scan


def opened(app,wiring,monkeypatch,snapshot):
    monkeypatch.setattr(core,"is_admin",lambda:False)
    w=gui.MainWindow([])
    w.resize(1440,900);w.show();p=w.inventory_pane
    w.workspace_tabs.setCurrentWidget(p);p.show_snapshot(snapshot);p.tree.expandAll();app.processEvents()
    return w,p


def row_by_name(p,name):
    return next((it,row) for it,row in p._leaves.values() if row.relative.name==name)


def log(w):
    return w.log_view.toPlainText()


@pytest.mark.parametrize("fail",[False,True])
def test_preview_is_logged_not_deletion(app,wiring,monkeypatch,fail):
    w,p=opened(app,wiring,monkeypatch,wiring.snap)
    factory=Factory();factory.fail=fail;p._native_factory=factory
    try:
        it,row=row_by_name(p,"Glow.aex")
        context(app,w,p,it,lambda m:choose(m,"Preview"))
        wait_for(app,lambda:idle(p))
        text=log(w)
        assert str(row.location) in text and "Удаление не запускалось" in text
        assert "нет проверенного способа удаления" in text
        if fail:
            assert "не удалось получить проверенный предпросмотр" in text
            assert "PRIVATE fixture diagnostic" not in text
        else: assert "Проверено: 1" in text
        assert "Успешно перемещена" not in text and row.location.exists()
        assert len(factory.requests)==1 and w._cep_actions.dialog is None
    finally:w.close()


def test_explicit_disabled_delete_click_is_logged_but_opening_menu_is_not(app,wiring,monkeypatch):
    w,p=opened(app,wiring,monkeypatch,wiring.snap)
    try:
        it,row=row_by_name(p,"Glow.aex")
        context(app,w,p,it,lambda m: None)
        assert "Удаление недоступно" not in log(w)
        def blocked(m):
            a=act(m,"Delete");assert not a.isEnabled()
            QTest.mouseClick(m,Qt.MouseButton.LeftButton,pos=m.actionGeometry(a).center())
        context(app,w,p,it,blocked)
        text=log(w)
        assert "Удаление недоступно" in text and "AEX" in text and str(row.location) in text
        assert "Операция не запускалась" in text and row.location.exists()
        assert w._cep_actions.dialog is None and w._aex_ctrl is None
    finally:w.close()


def test_cancelled_native_preview_retains_original_path(app,wiring,monkeypatch):
    w,p=opened(app,wiring,monkeypatch,wiring.snap)
    factory=Factory();factory.stall=True;p._native_factory=factory
    try:
        it,row=row_by_name(p,"Glow.aex")
        context(app,w,p,it,lambda m:choose(m,"Preview"))
        wait_for(app,factory.opened.is_set)
        other,other_row=row_by_name(p,"Independent.aex")
        p.clear_selection();p._activate(other,1)
        factory.release.set();wait_for(app,lambda:idle(p))
        text=log(w)
        assert str(row.location) in text and str(other_row.location) not in text
        assert "отменена" in text and "Проверено: 1" not in text
        assert row.location.exists() and other_row.location.exists()
    finally:factory.release.set();w.close()


def cep_open(app,package,wiring,monkeypatch):
    folder,home,key=package
    sn=scan_fixture([I.ScanRoot("cep_user",folder.parent)])
    w,p=opened(app,wiring,monkeypatch,sn)
    it,row=row_by_name(p,folder.name)
    context(app,w,p,it,lambda m:choose(m,"Delete"))
    d=w._cep_actions.dialog;assert d is not None
    wait(app,lambda:not d.busy)
    return w,p,d,folder


def test_confirmed_cep_quarantine_and_restore_logged_with_exact_path(app,package,wiring,monkeypatch):
    w,p,d,folder=cep_open(app,package,wiring,monkeypatch)
    uid=folder.stat().st_ino
    try:
        assert d.phase=="view" and folder.exists()
        assert "Предпросмотр готов" in log(w) and str(folder) in log(w)
        assert "Успешно" not in log(w)
        click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=="done")
        assert not folder.exists() and "Успешно перемещена в карантин вся папка" in log(w)
        assert log(w).count("Запись карантина: op-")==1
        d.reject();h=w.history_pane;w.workspace_tabs.setCurrentWidget(h);h.cep_history.click()
        d=w._cep_actions.dialog;wait(app,lambda:d.phase=="history")
        d.list.setCurrentRow(0);click(d.inspect_btn);wait(app,lambda:d.preview_btn.isEnabled())
        click(d.preview_btn);wait(app,lambda:d.phase=="view")
        click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=="done")
        assert folder.stat().st_ino==uid and "Успешно восстановлена вся папка" in log(w)
        assert "Восстановление CEP" in log(w) and str(folder) in log(w)
        assert not "Отменено до переноса" in log(w)
        d.reject()
    finally:w.close()


def test_cep_cancel_refusal_distinguished(app,package,wiring,monkeypatch):
    w,p,d,folder=cep_open(app,package,wiring,monkeypatch)
    try:
        assert d.phase=="view";d.reject()
        assert "Отменено до переноса" in log(w) and folder.exists()
        assert "Успешно" not in log(w)
        def refused(self,selection,control):
            raise H.Unavailable("host_open_or_unknown")
        monkeypatch.setattr(C._NativePort,"quarantine",refused)
        it,row=row_by_name(p,folder.name)
        context(app,w,p,it,lambda m:choose(m,"Delete"))
        d=w._cep_actions.dialog;wait(app,lambda:d.phase=="error")
        text=log(w)
        assert "Не выполнено: проверка не пройдена" in text and "After Effects" in text
        assert "Успешно" not in text and folder.exists() and str(folder) in text
        d.reject();assert log(w).count("Отменено до переноса")==1
    finally:w.close()


@pytest.mark.parametrize("invalid",["exception","foreign_result"])
def test_apply_without_verified_receipt_logs_unknown_not_success_or_retry(app,package,wiring,monkeypatch,invalid):
    calls=[]
    def uncertain(self,view,control):
        calls.append(view)
        if invalid=="exception":raise RuntimeError("PRIVATE apply diagnostic")
        return Q.Result("op-"+("b"*32),"restored")
    monkeypatch.setattr(C._NativePort,"apply",uncertain)
    w,p,d,folder=cep_open(app,package,wiring,monkeypatch)
    try:
        assert d.phase=="view"
        click(d.consent);click(d.apply_btn);wait(app,lambda:d.phase=="error")
        text=log(w)
        assert "Результат не подтверждён" in text and "Не повторяйте операцию" in text
        assert str(folder) in text and "PRIVATE apply diagnostic" not in text
        assert "Успешно" not in text and folder.exists() and len(calls)==1
        d.reject();assert len(calls)==1 and "Отменено до переноса" not in log(w)
    finally:w.close()


def test_location_and_windows_picker_are_not_deletion(app,wiring,monkeypatch):
    calls=[];answers=iter((True,False))
    def open_url(url):
        calls.append(url.toLocalFile());return next(answers)
    monkeypatch.setattr(gui.QDesktopServices,"openUrl",open_url)
    monkeypatch.setattr(ui_registered_products,"open_registered_product_picker",
                        lambda owner: QDialog(owner))
    w,p=opened(app,wiring,monkeypatch,wiring.snap)
    try:
        it,row=row_by_name(p,"Glow.aex")
        context(app,w,p,it,lambda m:choose(m,"Location"))
        context(app,w,p,it,lambda m:choose(m,"Location"))
        context(app,w,p,it,lambda m:choose(m,"Programs"))
        text=log(w)
        assert "Открытие расположения передано Windows" in text
        assert "Windows не приняла запрос" in text
        assert "Открыто окно выбора зарегистрированного продукта в Pi" in text
        assert text.count("Удаление не запускалось")==3
        assert len(calls)==2 and Path(calls[0])==row.location.parent and row.location.exists()
        assert "Успешно" not in text and w._registered_picker is not None
        w._registered_picker.reject()
    finally:w.close()

def test_late_footer_action_never_labels_new_selection_as_old_request(app,wiring,monkeypatch):
    w,p=opened(app,wiring,monkeypatch,wiring.snap)
    factory=Factory();p._native_factory=factory
    try:
        it,a=row_by_name(p,"Glow.aex")
        other,b=row_by_name(p,"Independent.aex")
        p._activate(it,1);p.preview_button.menu().aboutToShow.emit()
        assert p._pending_menu["artifact"][0] is not None
        p.clear_selection();p._activate(other,1)
        assert p.preview_actions["artifact"].isEnabled()
        p.preview_actions["artifact"].trigger();app.processEvents()
        text=log(w)
        assert "исходный список недоступен" in text
        assert str(a.location) not in text and str(b.location) not in text
        assert not factory.requests and a.location.exists() and b.location.exists()
        assert "Удаление не запускалось" in text
    finally:w.close()
