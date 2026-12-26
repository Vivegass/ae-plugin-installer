from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace

import pytest

from ae_plugin_installer import package_removal as p


def registration(package):
    subkey = ("{12345678-CAFE-4111-8555-123456789012}_is1"
              if package.name == "BorisFX Continuum AE" else package.name)
    return p.products.Registration("HKLM", None, "64", subkey, package.company,
                                   package.name, "2028.4.2", package.location, False)


@pytest.mark.parametrize("package", p.PACKAGES)
def test_exact_package_only(package):
    row = registration(package)
    assert p.match(row) is package
    assert p.match(replace(row, version="2029.1")) is package
    for fields in (dict(name="Other"), dict(publisher="Unrelated"), dict(msi=True),
                   dict(view="32"), dict(hive="HKCU"), dict(subkey="not-a-key"),
                   dict(version="0"), dict(install_location=r"C:\NotThisProgram")):
        assert p.match(replace(row, **fields)) is None


@pytest.mark.parametrize("case", ["changed", "different", "image", "data", "cancel", "busy", "success", "present"])
def test_revalidate_and_observe(monkeypatch, case):
    package = p.PACKAGES[0]
    row = registration(package)
    approval = p.Approval(row.id, package.exe, "a"*64, "b"*64, (b"file", b"dat"))
    catalog = p.products.Catalog("a"*64, (row,), True)
    calls = []
    def launch(path):
        calls.append(path)
        if case == "cancel":
            error = OSError()
            error.winerror = 1223
            raise error
        return 42
    observed = "registration_present" if case == "present" else "registration_absent"
    session = SimpleNamespace(
        prepare=lambda key: SimpleNamespace(registration=row, catalog=catalog),
        recheck=lambda offer: case != "changed",
        observe=lambda offer: SimpleNamespace(status=observed))
    monkeypatch.setattr(p.products, "ManualProductSession", lambda: session)
    fresh = replace(approval, **{case: "f"*64}) if case in ("data", "image") else approval
    monkeypatch.setattr(p, "checked", lambda package, row: nullcontext(fresh))
    monkeypatch.setattr(p, "_registration", lambda package, row: None)
    monkeypatch.setattr(p, "_idle", lambda: case!="busy")
    monkeypatch.setattr(p, "_launch", launch)
    monkeypatch.setattr(p, "_wait", lambda handle: 0)
    result = p.remove(catalog, row, replace(approval, registration_id="other") if case=="different" else approval)
    if case in ("success", "present"):
        assert result == (observed, 0)
    else:
        assert result == ({"busy":"busy", "cancel":"cancelled"}.get(case,"blocked"), None)
    assert calls == ([package.exe] if case in ("success", "present", "cancel") else [])


def test_user_writable_or_owned_uninstaller_refused():
    with pytest.raises(ValueError):
        p._protected_file("O:BAG:SYD:AI(A;CIID;DCLCRPCR;;;BU)", directory=True)
    p._protected_file("O:BAG:SYD:AI(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)")
    for sddl in ("O:BUG:SYD:(A;;FR;;;BU)", "O:BAG:SYD:(A;;FA;;;BU)", "O:BAG:SYD:(A;;0x2;;;BU)", ""):
        with pytest.raises(ValueError):
            p._protected_file(sddl)
