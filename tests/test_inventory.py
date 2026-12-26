"""PI-04: synthetic filesystem + explicit evidence only (no user/Adobe directories)."""
from concurrent.futures import ThreadPoolExecutor
import os
import hashlib
from pathlib import Path
import threading

import pytest

from ae_plugin_installer.inventory import (
    EffectCatalog, EffectFact, ScanRoot, collect_roots, presentation_tree, scan, submit_scan, windows_roots,
)


def put(path, data=b"fixture"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def ae(path):
    put(path / "Support Files/AfterFX.exe")
    return path


def cep(root, bundle, *, host="AEFT", version="1.2", bad=False):
    body = (f'<ExtensionManifest Version="7.0" ExtensionBundleId="example.demo" ExtensionBundleVersion="{version}">'
            f'<ExecutionEnvironment><HostList><Host Name="{host}"/></HostList>'
            '</ExecutionEnvironment></ExtensionManifest>')
    return put(root / bundle / "CSXS/manifest.xml", b"<broken" if bad else body.encode())


def trees(root):
    return {entry.location: entry for entry in root.entries}


def test_roots_scopes_categories_and_provenance(tmp_path):
    live = ae(tmp_path / "AE 2026")
    custom = ae(tmp_path / "custom")
    stale = tmp_path / "AE 2024"
    put(stale / "Support Files/Plug-ins/never.aex")
    sf = live / "Support Files"
    mc = tmp_path / "MediaCore"
    ofx = tmp_path / "OFX"
    cx = [tmp_path / k for k in ("cep32", "cep64", "cepUser")]
    a = put(sf / "Scripts/Camera Shakify.jsxbin")
    b = put(sf / "Scripts/ScriptUI Panels/Camera Shakify.jsxbin")
    c = put(sf / "Scripts/Startup/workflower.jsx")
    d = put(sf / "Scripts/ScriptUI Panels/workflower.jsx")
    preset = put(sf / "Presets/Film.ffx")
    bl = put(sf / "Plug-ins/Corridor/Example.blaceplugin")
    importer = put(mc / "Imports/codec.prm")
    native = put(custom / "Support Files/Plug-ins/example.aex")
    grouping = {
        "BorisFX/Continuum/Blur.aex": ("BCC",),
        "Sapphire Plug-ins/S_Blur.aex": ("Sapphire",),
        "Red Giant Universe/uni_Glow.aex": ("Red Giant", "Universe"),
        "Red Giant/Magic Bullet/Color.aex": ("Red Giant", "Magic Bullet"),
        "Red Giant/Trapcode/Particular.aex": ("Red Giant", "Trapcode"),
        "REVisionEffects/Twixtor.aex": ("RE:Vision",),
        "Unknown/looks_like_universe.aex": (),
        "Magic Bullet Colorista/Brightness.aex": ("Red Giant", "Magic Bullet"),
        "Twixtor7AE/Twixtor.aex": ("RE:Vision",),
    }
    for name in grouping:
        put(mc / name)
    foreign = put(ofx / "Trapcode/FX.ofx.bundle/Contents/Win64/FX.ofx")
    put(mc / "Red Giant/Trapcode/shared.dll")
    for p in cx:
        cep(p, "Demo")
    (cx[0] / "Orphan").mkdir()
    roots = collect_roots((live, live / "Support Files", custom, stale),
                          mediacore=mc, ofx=ofx, cep_x86=cx[0], cep_x64=cx[1],
                          cep_user=cx[2], user_sid="S-demo")
    snap = scan(roots)
    rows = trees(snap)
    assert set(snap.ae_hosts) == {live, custom}
    assert any(i.code == "ae_not_verified" and i.path == stale for i in snap.issues)
    assert not any(stale in p.parents for p in rows)
    assert len({rows[p].physical_id for p in (a, b, c, d)}) == 4
    assert [rows[p].root.kind for p in (a, b, c, d)] == ["scripts", "scriptui", "startup", "scriptui"]
    assert [rows[p].kind for p in (preset, bl, importer, foreign)] == ["ffx", "blaceplugin", "prm", "ofx"]
    assert rows[native].root.host == custom and rows[importer].root.shared
    assert rows[foreign].group == ("Red Giant", "Trapcode")
    for name, group in grouping.items():
        e = rows[mc / name]
        assert e.group == group
        assert bool(e.group_evidence) == bool(group)
        assert e.product_id is None and e.owner is None
        assert e.native_status == "unknown" and e.physical_presence == "present"
    assert rows[foreign].physical_id != rows[mc / "Red Giant/Trapcode/Particular.aex"].physical_id
    bundles = [rows[p / "Demo"] for p in cx]
    assert len({e.physical_id for e in bundles}) == 3
    assert [e.root.kind for e in bundles] == ["cep_x86", "cep_x64", "cep_user"]
    assert bundles[-1].root.sid == "S-demo"
    assert all(e.manifest.bundle_id == "example.demo" and e.manifest.version == "1.2"
               and e.manifest.declared_hosts == ("AEFT",) for e in bundles)
    assert rows[a].native_status == bundles[-1].native_status == "unavailable"
    assert cx[0] / "Orphan" not in rows
    assert mc / "Red Giant/Trapcode/shared.dll" not in rows


def test_physical_ids_and_scoped_effects(tmp_path):
    root = tmp_path / "MC"
    native = put(root / "one.aex")
    sibling = put(root / "other.aex")
    alias = root / "hard.aex"
    os.link(native, alias)
    spec = ScanRoot("mediacore", root)
    one = scan([spec, spec])
    entry = trees(one)[native]
    assert len(one.entries) == 3 and len(one.resources) == 2
    assert entry.physical_id == trees(one)[alias].physical_id != trees(one)[sibling].physical_id
    assert entry.native_status == "unknown" and not entry.effects and not entry.effects_complete
    assert entry.identity_kind == "file_id"
    def catalog(path=native, fid=entry.physical_id, profile="profile-A", state="disabled"):
        return EffectCatalog(path=path, physical_id=fid, host_build="AE 26.3", profile=profile,
                             source="synthetic-native", complete=True, sha256=hashlib.sha256(b"fixture").hexdigest(),
                             effects=(EffectFact("match.1", state), EffectFact("match.2", "enabled")))
    seen = scan([spec], sources=[catalog(), catalog(profile="profile-B", state="enabled"),
                                 catalog(path=sibling), catalog(fid="stale")])
    row = trees(seen)[native]
    assert row.effects_complete and len(row.effects) == 4
    assert {(e.match_name, e.state, e.profile) for e in row.effects} == {
        ("match.1", "disabled", "profile-A"), ("match.2", "enabled", "profile-A"),
        ("match.1", "enabled", "profile-B"), ("match.2", "enabled", "profile-B")}
    assert row.native_status == "per_effect" and not trees(seen)[sibling].effects
    assert not trees(seen)[alias].effects  # alias has no source for the AE location
    assert any(i.code == "unmatched_source" for i in seen.issues)
    conflict = scan([spec], sources=[catalog(), catalog(state="enabled")])
    row = trees(conflict)[native]
    assert [e.state for e in row.effects if e.match_name == "match.1"] == ["unknown"]
    assert not row.effects_complete
    assert any(i.code == "conflicting_effects" for i in conflict.issues)


def test_bad_manifest_unavailable_and_boundaries(tmp_path):
    cx = tmp_path / "cep"
    cep(cx, "bad", bad=True)
    cep(cx, "good", host="PPRO")
    put(cx / "not-a-panel/readme.txt")
    put(cx / "policy/CSXS/manifest.xml", b'<!DOCTYPE ExtensionManifest><ExtensionManifest/>')
    mc = tmp_path / "MediaCore"
    put(mc / "Color.aex")
    denied = tmp_path / "blocked"
    put(denied / "secret.aex")
    missing = tmp_path / "gone"
    with pytest.MonkeyPatch.context() as mp:
        original = os.scandir
        def controlled(path):
            if Path(path) == denied:
                raise PermissionError("fixture")
            return original(path)
        mp.setattr(os, "scandir", controlled)
        res = scan([ScanRoot("cep_x86", cx), ScanRoot("mediacore", mc),
                    ScanRoot("mediacore", denied), ScanRoot("mediacore", missing)])
    rows = trees(res)
    assert not res.complete and not res.cancelled
    assert not rows[cx / "bad"].manifest and not rows[cx / "policy"].manifest
    assert rows[cx / "good"].manifest.declared_hosts == ("PPRO",)
    assert [r.status for r in res.root_reports if r.root.path == denied] == ["unavailable"]
    assert {i.code for i in res.issues} >= {"invalid_manifest", "unavailable_root", "missing_root"}
    assert cx / "not-a-panel" not in rows and denied / "secret.aex" not in rows
    with pytest.raises(ValueError):
        ScanRoot("mediacore", Path("relative"))
    with pytest.raises(ValueError):
        ScanRoot("arbitrary", mc)


def test_does_not_follow_link(tmp_path):
    outside = tmp_path / "outside"
    put(outside / "foreign.aex")
    root = (tmp_path / "scan")
    root.mkdir()
    link = root / "redirect"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks not available")
    snap = scan([ScanRoot("mediacore", root), ScanRoot("mediacore", link)])
    assert not snap.entries and not snap.complete
    assert "reparse" in {i.code for i in snap.issues}


def test_scale_sorting_progress_and_worker_cancel(tmp_path):
    root = tmp_path / "scan"
    for i in range(2511):
        put(root / f"Group{i % 7}/item{i:04}.aex", b"")
    presets = tmp_path / "zz-presets"
    for i in range(333):
        put(presets / f"style{i}.ffx", b"")
    specs = [ScanRoot("mediacore", root), ScanRoot("presets", presets)]
    first = scan(specs)
    second = scan(specs)
    assert len(first.entries) == len(first.resources) == 2844
    preset_rows = [r for r in first.entries if r.kind == 'ffx']
    assert len(preset_rows) == 333
    assert all(not r.effects and r.native_status == 'unavailable' for r in preset_rows)
    assert first.complete and not first.cancelled
    assert first.revision != second.revision
    assert [r.location for r in first.entries] == [r.location for r in second.entries]
    entered, resume, stop = threading.Event(), threading.Event(), threading.Event()
    def progress(count):
        if count == 33:
            entered.set()
            assert resume.wait(30)
    with ThreadPoolExecutor(max_workers=1) as pool:
        job = submit_scan(pool, specs, cancelled=stop.is_set, progress=progress)
        try:
            assert entered.wait(30) and not job.done()
            stop.set()
        finally:
            resume.set()
        partial = job.result(timeout=30)
    assert partial.cancelled and not partial.complete and len(partial.entries) < 2511
    assert partial.root_reports[0].status == "cancelled"


def test_windows_adapter_and_presentation_tree(tmp_path, monkeypatch):
    from ae_plugin_installer import core
    ae26 = ae(tmp_path / "AE")
    monkeypatch.setattr(core, "find_ae_installs", lambda: pytest.fail("must validate raw candidates before IO"))
    roots = windows_roots(ae_candidates=[ae26], env={"ProgramFiles": str(tmp_path / "program"),
                               "CommonProgramFiles": str(tmp_path / "common"),
                               "CommonProgramFiles(x86)": str(tmp_path / "common32"),
                               "APPDATA": str(tmp_path / "roaming")}, user_sid="fixture-SID")
    assert roots.ae_hosts == (ae26,)
    for r in roots.roots:
        r.path.mkdir(parents=True, exist_ok=True)
    spec = {r.kind: r for r in roots.roots}
    output = {
        "mediacore": ("Red Giant/Universe/G1.aex", "Red Giant/Magic Bullet/G2.aex",
                      "Odd.aex", "Sapphire Plug-ins/G3.aex", "Twixtor7AE/x.aex"),
        "ae_plugins": ("Trapcode/A.aex", "Twixtor8AE/x.aex"),
        "ofx": ("Twixtor8OFX/x.ofx",),
    }
    for scope, names in output.items():
        for name in names:
            put(spec[scope].path / name)
    snap = scan(roots)
    view = presentation_tree(snap.entries)
    assert [e.location.name for e in view.entries] == ["Odd.aex"]
    nodes = {n.label: n for n in view.children}
    assert [n.label for n in nodes["Red Giant"].children] == ["Magic Bullet", "Trapcode", "Universe"]
    assert {e.root.kind for e in nodes["RE:Vision"].entries} == {"ae_plugins", "mediacore", "ofx"}
    assert len({e.physical_id for e in nodes["RE:Vision"].entries}) == 3
    assert all(e.owner is None for e in snap.entries)
    assert snap.complete


def test_review_stale_native_revision(tmp_path, monkeypatch):
    """The path and inode can both survive an in-place update to another binary."""
    from ae_plugin_installer import inventory as inv
    root = tmp_path / "mc"
    native = put(root / "mapped.aex", b"AAA")
    other = put(root / "not-mapped.aex", b"AAA")
    spec = ScanRoot("mediacore", root)
    file_id = trees(scan([spec]))[native].physical_id
    def cat(digest):
        return EffectCatalog(native, file_id, "26.3", "P", "fixture", True,
                             (EffectFact("OldFx", "enabled"),), sha256=digest)
    initial = cat(hashlib.sha256(b"AAA").hexdigest())
    old_time = native.stat()
    put(native, b"BBB")
    os.utime(native, ns=(old_time.st_atime_ns, old_time.st_mtime_ns))
    assert trees(scan([spec]))[native].physical_id == file_id
    opened = []
    original = Path.open
    def watched(self, *args, **kwargs):
        opened.append(self)
        assert self == native, "hash only an exactly mapped file"
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, "open", watched)
    for evidence in (initial, cat(None), cat("garbage")):
        s = scan([spec], sources=[evidence])
        row = trees(s)[native]
        assert not row.effects and not row.effects_complete and row.native_status == "unknown"
        assert any(i.code == "unverified_revision" for i in s.issues)
    assert opened == [native]
    assert not trees(scan([spec]))[other].effects


@pytest.mark.skipif(os.name != "nt", reason="Windows device path boundary")
def test_review_local_only_paths_before_external_io(tmp_path, monkeypatch):
    from ae_plugin_installer import inventory as inv, core
    monkeypatch.setattr(inv, "_windows_local_drive", lambda drive: drive.upper() == tmp_path.drive.upper(),
                        raising=False)
    bad = [r"\\mock.invalid\share\lib", r"\\?\C:\path", r"\\.\C:\path", r"Z:\project",
           str(tmp_path / "NUL"), str(tmp_path / "foo:Zone.Identifier")]
    assert tmp_path.drive.upper() != "Z:"
    for path in bad:
        with pytest.raises(ValueError):
            ScanRoot("mediacore", Path(path))
    allowed = ae(tmp_path / "custom")
    program = tmp_path / "Program Files"
    (program / "Adobe").mkdir(parents=True)
    stale = tmp_path / "AE 2024"
    def forbidden(*args, **kwargs):
        pytest.fail("unfiltered discovery may inspect the rejected candidates")
    monkeypatch.setattr(core, "find_ae_installs", forbidden)
    monkeypatch.setattr(core, "_registry_dirs", lambda *a, **k: [Path(bad[0]), Path(bad[3]), stale, allowed])
    old_lstat = Path.lstat
    def guard(path):
        assert path.drive.upper() == tmp_path.drive.upper()
        return old_lstat(path)
    monkeypatch.setattr(Path, "lstat", guard)
    # Use an explicit inert sequence to avoid any registry or external access.
    roots = windows_roots(env={"ProgramFiles":str(program), "APPDATA":bad[0],
                               "CommonProgramFiles":bad[3], "CommonProgramFiles(x86)":str(tmp_path / "cf32")},
                          registry_candidates=[Path(bad[0]),Path(bad[3]),stale,allowed])
    assert roots.ae_hosts == (allowed,)
    assert {i.code for i in roots.issues} >= {"ae_not_verified", "nonlocal_scope"}
    assert not {r.path.drive for r in roots.roots} - {tmp_path.drive}
    # Externally supplied host-root and cached native observations also use that boundary.
    with pytest.raises(ValueError):
        ScanRoot("ae_plugins", tmp_path, Path(bad[0]))


def test_review_required_cep_metadata_and_ancestry(tmp_path):
    root = tmp_path / "cep"
    valid = ('<ExtensionManifest ExtensionBundleId="demo" ExtensionBundleVersion="1.1" Version="7.0">'
             '<ExecutionEnvironment><HostList><Host Name="AEFT"/></HostList></ExecutionEnvironment>'
             '</ExtensionManifest>')
    for name, xml in {
        "good": valid,
        "empty": "<ExtensionManifest/>",
        "no_version": valid.replace(' Version="7.0"', ""),
        "no_id": valid.replace(' ExtensionBundleId="demo"', ""),
        "no_bundle_version": valid.replace(' ExtensionBundleVersion="1.1"', ""),
        "spoofed_host": valid.replace("<ExecutionEnvironment>", "<Other><ExecutionEnvironment>")
                             .replace("</ExecutionEnvironment>", "</ExecutionEnvironment></Other>"),
    }.items():
        put(root / name / "CSXS/manifest.xml", xml.encode())
    res = scan([ScanRoot("cep_x64", root)])
    assert not res.complete
    rows = trees(res)
    assert rows[root / "good"].manifest.declared_hosts == ("AEFT",)
    for name in ("empty", "no_version", "no_id", "no_bundle_version", "spoofed_host"):
        assert rows[root / name].manifest is None
        assert any(i.code == "invalid_manifest" and root / name in i.path.parents for i in res.issues)

