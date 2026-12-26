import os
from hashlib import sha256

import pytest

from ae_plugin_installer.ui_manual_aex import ManualAex
from test_aex_handoff_cli import rig, tree
from test_inventory_ui import app, wait_for

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Disposable NTFS fixture")


def ready(app, dialog):
    wait_for(app, lambda: dialog.job is None)
    return dialog.message.text()


def test_manual_dialog_roundtrip(app, rig):
    leaf, held, data, identity, _, opened, _, row = rig
    log = []
    d = ManualAex(None, row, lambda: True, lambda *args: log.append(args))
    d.show()
    try:
        ready(app, d)
        assert sha256(data).hexdigest() in d.details.toPlainText()
        assert not opened
        d.action.click()
        assert "приняла запрос" in ready(app, d) and opened == [leaf]
        d.action.click()
        assert "по-прежнему" in ready(app, d)
        leaf.rename(held)
        d.action.click()
        assert "отсутствует" in ready(app, d)
        held.rename(leaf)
        d.action.click()
        assert "снова на месте" in ready(app, d)
        assert not d.action.isVisible() and opened == [leaf]
        assert (leaf.stat().st_dev, leaf.stat().st_ino) == identity
        assert leaf.read_bytes() == data and "SHA-256" in log[-1][1]
    finally:
        d.close()


@pytest.mark.parametrize("reason", ["expired", "replaced", "cancelled"])
def test_manual_dialog_no_dispatch(app, rig, reason):
    leaf, held, data, _, _, opened, _, row = rig
    d = ManualAex(None, row, lambda: True, lambda *_: None)
    d.show()
    try:
        ready(app, d)
        assert d.action.isVisible()
        if reason == "expired":
            d.invalid.set()
        elif reason == "replaced":
            leaf.rename(held)
            leaf.write_bytes(data)
        if reason != "cancelled":
            d.action.click()
            ready(app, d)
            assert not d.action.isVisible()
        d.reject()
        assert not opened
    finally:
        d.close()
        if held.exists():
            leaf.unlink(missing_ok=True)
            held.rename(leaf)
