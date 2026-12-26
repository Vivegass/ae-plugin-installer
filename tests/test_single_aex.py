from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import struct

import pytest

from ae_plugin_installer import single_aex as a
from ae_plugin_installer.ui_single_aex import confirmed


def ledger(steps):
    parent, leaf, copy = b"P"*24, b"L"*24, b"B"*24
    scope = struct.pack("<I", 1) + b"S"*96
    original = parent + leaf + struct.pack("<Q", len(a.CONTENT)) + bytes(20) + a.DIGEST.encode()
    backup = scope[52:76] + copy + original[48:]
    rows = bytearray()
    prev = bytes(32)
    for step in steps:
        back = step >= 5
        header = struct.pack("<5I", 0x51414631, 1, step, 0x53414631, 2 if back else 1)
        nonce = b"R"*16 if back else b"Q"*16
        plan = nonce + b"Q"*16 + scope + original + sha256(a.DIGEST.encode()).digest() + bytes(8)
        body = header + plan + (bytes(140) if step == 1 else backup) + prev
        prev = sha256(body).digest()
        rows.extend(body + prev)
    return bytes(rows), scope, parent, leaf


def test_ledger_roundtrip():
    assert a._ledger(*ledger([1, 2, 3]))[0]
    assert not a._ledger(*ledger([1, 2, 3, 5, 6]))[0]


@pytest.mark.parametrize("steps", [[], [1], [1, 2], [1, 2, 3, 5], [1, 2, 3, 6], [3]])
def test_refuse_pending_or_out_of_order(steps):
    with pytest.raises(ValueError):
        a._ledger(*ledger(steps))


def test_refuse_tampering_and_scope_substitution():
    raw, scope, parent, leaf = ledger([1, 2, 3])
    for damaged in (raw[:-1], raw[:50] + b"!" + raw[51:], raw + raw):
        with pytest.raises(ValueError):
            a._ledger(damaged, scope, parent, leaf)
    with pytest.raises(ValueError):
        a._ledger(raw, scope, parent, b"X"*24)


def test_require_correlated_transition():
    start = a.Evidence(False, "ID", 5, b"a", "first", Path("copy1"))
    out = replace(start, quarantined=True, rows=8, receipt="second")
    back = replace(out, quarantined=False, rows=10)
    assert confirmed(start, out) and confirmed(out, back)
    assert not confirmed(start, start)
    assert not confirmed(out, replace(back, receipt="third"))
    assert not confirmed(out, replace(back, identity="another"))
    assert not confirmed(start, replace(out, rows=13))
