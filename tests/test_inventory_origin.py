"""Display-only provenance hints; synthetic filesystem and bounded metadata doubles."""
from dataclasses import replace
from pathlib import Path
import ctypes
import os
import struct
from types import SimpleNamespace

import pytest

from ae_plugin_installer import inventory as i, inventory_origin as o


HOST = o.Version("Adobe Systems Incorporated", "Adobe After Effects 2026", "AfterFX.exe", "26.3")


def entry(tmp_path, relative, *, kind="aex", scope="ae_plugins", group=(), manifest=None):
    host = tmp_path / "AE"
    root = i.ScanRoot(scope, host / "Support Files/Plug-ins", host if scope == "ae_plugins" else None)
    return i.InventoryEntry(root, Path(relative), kind, "synthetic-physical-id", "file_id",
                            group, None, manifest)


def check(hint, expected):
    assert hint.display_origin == expected
    assert hint.origin_confidence == ("unknown" if expected == "unknown" else "probable")
    assert bool(hint.origin_evidence) == (expected != "unknown")


def test_probable_adobe_requires_consistent_resource_and_host(tmp_path):
    row = entry(tmp_path, "Effects/AddGrain.aex")
    ver = o.Version("Adobe", "Adobe DVA 2026", "AddGrain.aex", "26.3.0.87")
    check(o.classify(row, exact_host=True, host=HOST, version=ver), "adobe_builtin")
    for metadata in (
        replace(ver, company="Adobe-lookalike"),
        replace(ver, product="Other product"),
        replace(ver, product="Adobe DVA 2025"),
        replace(ver, original="Elsewhere.aex"),
        replace(ver, version="26.2.0.87"),
        o.Version(),
    ):
        check(o.classify(row, exact_host=True, host=HOST, version=metadata), "unknown")
    check(o.classify(row, exact_host=False, host=HOST, version=ver), "unknown")
    check(o.classify(row, exact_host=True, host=replace(HOST, company="Unknown"), version=ver), "unknown")
    check(o.classify(row, exact_host=True, host=HOST, effects=("ADBE Add Grain",)), "unknown")


def test_physarum_adbe_prefix_is_not_adobe(tmp_path):
    row = entry(tmp_path, "physarum.aex")
    check(o.classify(row, exact_host=True, host=HOST, effects=("ADBE Phisarium",)), "third_party")
    check(o.classify(row, exact_host=True, host=HOST, effects=("ADBE Fake",)), "unknown")
    forged = o.Version("Adobe", "Adobe DVA 2026", "physarum.aex", "26.3.0.87")
    # Conflicting/missing targeted witness is not reclassified from Adobe-looking mutable metadata.
    check(o.classify(row, exact_host=True, host=HOST, version=forged), "unknown")
    other = replace(row, relative=Path("Other.aex"))
    check(o.classify(other, exact_host=True, host=HOST, effects=("ADBE Phisarium",)), "unknown")


@pytest.mark.parametrize("relative,identity,aegp", [
    ("Effects/mochaAE/MochaAE.bundle/Contents/Win64/MochaAE.aex", ("mochaAECC",), False),
    ("Effects/mochaAE/mochashape4ae_adobe.aex", ("ISL MochaShapeImporter",), False),
    ("Effects/mochaAE/MochaAEAEGP.bundle/Contents/Win64/MochaAEAEGP.aex", (), True),
    ("Effects/Keylight/KeylightPro.AEX", ("Keylight 906",), False),
    ("Effects/CycoreFXHD/BallAction.aex", ("CC Ball Action",), False),
])
def test_bundled_is_distinct_from_adobe_manufacture(tmp_path, relative, identity, aegp):
    row = entry(tmp_path, relative)
    check(o.classify(row, exact_host=True, host=HOST, effects=identity, aegp=aegp), "bundled_third_party")
    check(o.classify(row, exact_host=False, effects=identity, aegp=aegp), "unknown")
    check(o.classify(row, exact_host=True, effects=("CC Fake",)), "unknown")
    check(o.classify(row, exact_host=True), "unknown")
    moved = replace(row, relative=Path("Elsewhere") / row.relative.name)
    check(o.classify(moved, exact_host=True, effects=identity, aegp=aegp), "unknown")


def test_proexr_and_vendor_group_need_metadata(tmp_path):
    row = entry(tmp_path, "Format/OpenEXR.aex")
    check(o.classify(row, exact_host=True, version=o.Version("", "ProEXR", "ProEXR_Dialogs.rc", "2.6.7")),
          "bundled_third_party")
    check(o.classify(row, exact_host=True), "unknown")
    bcc = entry(tmp_path, "BorisFX/Continuum/Borders.aex", group=("BCC",))
    ver = o.Version("Boris FX", "Continuum", "Borders.aex", "1.0")
    check(o.classify(bcc, version=ver), "third_party")
    check(o.classify(bcc), "unknown")
    check(o.classify(bcc, version=replace(ver, company="Other")), "unknown")
    check(o.classify(bcc, version=replace(ver, original="Different.aex")), "unknown")


def test_cep_requires_exact_id_version_declared_ae_and_shared_scope(tmp_path):
    manifest = i.Manifest("com.adobe.DesignLibraries.angular.2015.1", "4.14.50", "7.0", ("AEFT", "PPRO"))
    row = entry(tmp_path, "CC_LIBRARIES_PANEL_EXTENSION_4_14_50", kind="cep", scope="cep_x64",
                manifest=manifest)
    check(o.classify(row, common_cep=True), "adobe_builtin")
    check(o.classify(row, common_cep=False), "unknown")
    for m in (None, replace(manifest, bundle_id="com.adobe.fake"),
              replace(manifest, version="4.14.51"), replace(manifest, declared_hosts=("PPRO",))):
        check(o.classify(replace(row, manifest=m), common_cep=True), "unknown")
    check(o.classify(replace(row, relative=Path("AnyAdobe")), common_cep=True), "unknown")


def test_scripts_presets_not_read(tmp_path):
    calls = []
    classifier = o.Classifier(i.Roots(()), lambda p: calls.append(p), i._identity, lambda: False,
                              version_reader=lambda p: calls.append(p))
    for relative, kind, scope in (("x.jsx", "jsx", "scripts"), ("x.jsxbin", "jsxbin", "scriptui"),
                                  ("x.js", "js", "startup"), ("x.ffx", "ffx", "presets")):
        row = entry(tmp_path, relative, kind=kind, scope=scope)
        check(classifier(row), "unknown")
    assert calls == []


def test_aegp_static_kind_and_name_are_required(monkeypatch):
    def property_(name, val):
        return struct.pack("<4s4sII", b"MIB8", name, 0, len(val)) + val + b"\x00" * (-len(val) % 4)

    def blob(kind=b"xgEA", name=b"\x0bmochaAEAEGP", duplicate=False):
        parts = [property_(b"dnik", kind), property_(b"eman", name)]
        if duplicate:
            parts.append(parts[-1])
        return b"\x01\x00\x00\x00\x00\x00" + struct.pack("<I", len(parts)) + b"".join(parts)

    def check_blob(b):
        monkeypatch.setattr(o.aes, "_pe_resources", lambda *args: [(16001, 1033, 0x8664, b)])
        return o._aegp_name(b)

    assert check_blob(blob())
    assert not check_blob(blob(kind=b"TKFe"))
    assert not check_blob(blob(name=b"\x0bmochaAEAEGX"))
    assert not check_blob(blob(duplicate=True))
    assert not check_blob(blob()[:-1])


def test_version_info_decoder_valid_and_refuses_foreign_span():
    def api(foreign=False):
        def size(path, ignored):
            return 2048

        def info(path, unused, length, buf):
            return True

        encoded = {
            r"\VarFileInfo\Translation": (struct.pack("<HH", 0x409, 0x4B0), 4),
            r"\StringFileInfo\040904b0\CompanyName": ("Adobe\0".encode("utf-16-le"), 6),
            r"\StringFileInfo\040904b0\ProductName": ("Adobe DVA 2026\0".encode("utf-16-le"), 15),
            r"\StringFileInfo\040904b0\OriginalFilename": ("Test.aex\0".encode("utf-16-le"), 9),
            r"\StringFileInfo\040904b0\FileVersion": ("26.3.0.87\0".encode("utf-16-le"), 10),
        }

        def query(buf, sub, outp, n):
            if sub not in encoded:
                return False
            val, length = encoded[sub]
            addr = ctypes.addressof(buf) + 32
            ctypes.memmove(addr, val, len(val))
            ctypes.cast(outp, ctypes.POINTER(ctypes.c_void_p))[0] = addr if not foreign else addr + 4096
            ctypes.cast(n, ctypes.POINTER(ctypes.c_uint))[0] = length
            return True
        return size, info, query

    assert o.read_version(Path("synthetic"), api()) == o.Version("Adobe", "Adobe DVA 2026", "Test.aex", "26.3.0.87")
    with pytest.raises(ValueError):
        o.read_version(Path("synthetic"), api(foreign=True))


def _synthetic_host(tmp_path):
    host = tmp_path / "AE"
    exe = host / "Support Files/AfterFX.exe"
    plugin = host / "Support Files/Plug-ins/Effects/AddGrain.aex"
    for path in (exe, plugin):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"synthetic inert metadata provider fixture")
    roots = i.collect_roots([host])
    assert roots.ae_hosts == (host,)
    # Don't scan unrelated optional missing directories; only explicitly supplied native root.
    return i.Roots(tuple(r for r in roots.roots if r.kind == "ae_plugins"), roots.ae_hosts), exe, plugin


def test_inventory_projection_leaves_physical_owner_and_completeness_unchanged(tmp_path, monkeypatch):
    roots, exe, plugin = _synthetic_host(tmp_path)
    cls = o.Classifier
    baseline = i.scan(roots)
    version = o.Version("Adobe", "Adobe DVA 2026", "AddGrain.aex", "26.3.0.87")
    monkeypatch.setattr(o, "Classifier", lambda selection, checked, identity, stopped:
                        cls(selection, checked, identity, stopped, version_reader=lambda p: HOST if p == exe else version))
    found = i.scan(roots)
    assert baseline.complete and found.complete
    assert found.resources == baseline.resources and found.root_reports == baseline.root_reports
    row, old = found.entries[0], baseline.entries[0]
    assert row.location == plugin and row.display_origin == "adobe_builtin" and row.origin_confidence == "probable"
    assert replace(row, display_origin=old.display_origin, origin_confidence=old.origin_confidence,
                   origin_evidence=old.origin_evidence) == old
    assert row.owner is None and row.product_id is None and row.native_status == "unknown"


def test_metadata_failure_and_stale_file_degrade_without_scan_failure(tmp_path, monkeypatch):
    roots, exe, plugin = _synthetic_host(tmp_path)
    cls = o.Classifier
    ver = o.Version("Adobe", "Adobe DVA 2026", "AddGrain.aex", "26.3.0.87")

    def flaky(path):
        if path == exe:
            return HOST
        raise OSError("metadata unavailable")

    monkeypatch.setattr(o, "Classifier", lambda selection, checked, identity, stopped:
                        cls(selection, checked, identity, stopped, version_reader=flaky))
    result = i.scan(roots)
    assert result.complete and result.entries[0].display_origin == "unknown"

    def stale(path):
        if path == exe:
            return HOST
        plugin.write_bytes(b"new synthetic revision with different length")
        return ver

    monkeypatch.setattr(o, "Classifier", lambda selection, checked, identity, stopped:
                        cls(selection, checked, identity, stopped, version_reader=stale))
    result = i.scan(roots)
    assert result.complete and result.entries[0].display_origin == "unknown"


def test_origin_budget_exhaustion_or_cancel_makes_no_reads(tmp_path):
    roots, exe, plugin = _synthetic_host(tmp_path)
    root = roots.roots[0]
    row = i._entry(root, plugin, i._checked(plugin), "aex")
    calls = []
    cls = o.Classifier(roots, i._checked, i._identity, lambda: False,
                       version_reader=lambda p: calls.append(p))
    cls._remaining_versions = 0
    check(cls(row), "unknown")
    assert calls == []
    cancelled = o.Classifier(roots, i._checked, i._identity, lambda: True,
                             version_reader=lambda p: calls.append(p))
    check(cancelled(row), "unknown")
    assert calls == []
