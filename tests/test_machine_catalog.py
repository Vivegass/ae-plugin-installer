import os
from dataclasses import replace
from pathlib import Path
from hashlib import sha256
import subprocess
import sys

import pytest

from ae_plugin_installer import inventory
from ae_plugin_installer.machine_catalog import Catalog
from ae_plugin_installer.machine_panel import capture

scan = inventory.scan


@pytest.fixture
def library(tmp_path):
    cat = Catalog(tmp_path, tmp_path, tmp_path / "bin", {"PiFile.exe": "1"*64, "PiPanel.exe": "2"*64})
    for code, name in [(3, "Vendor One/Plugin.aex"), (3, "Vendor Two/Plugin.aex"), (26, "Example.aex"),
                       (26, "OminoSuiteWin/Plugin's (sample).aex"),
                       (3, "Vendor Blur+Sharpen/Universe_Transitions_Spectralicious_Transition_AE_Fx.aex")]:
        path = cat.roots[code][1] / name
        path.parent.mkdir(parents=True)
        path.write_bytes(b"fixture")
    panel = cat.roots[2][1] / "pi.test"
    (panel / "CSXS").mkdir(parents=True)
    (panel / "CSXS/manifest.xml").write_bytes(
        b'<ExtensionManifest xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
        b'ExtensionBundleId="pi.test" ExtensionBundleVersion="1" Version="7">'
        b'<ExtensionList><Extension Id="pi.test.ui"/></ExtensionList>'
        b'<ExecutionEnvironment><HostList><Host Name="AEFT"/></HostList></ExecutionEnvironment></ExtensionManifest>')
    (panel / "index.html").write_bytes(b"fixture")
    (panel / ".debug").write_bytes(b"test panel config")
    return cat, scan([inventory.ScanRoot(*cat.roots[k]) for k in (3, 26, 2)]).entries


def test_catalog_selection(library):
    cat, rows = library
    assert len(rows) == 6
    assert len({cat.prepare(r).slot for r in rows}) == 6
    for r in rows:
        item = cat.prepare(r)
        assert item == cat.decode(item.descriptor)
        assert cat.candidate(replace(r, display_origin="adobe_builtin")) is None
        assert cat.candidate(replace(r, relative=Path("../other.aex"))) is None
        with pytest.raises(ValueError):
            cat.prepare(replace(r, physical_id="fs:1:2"))
        with pytest.raises(ValueError):
            cat.decode(item.descriptor[:121]+b"../Example.aex")
        with pytest.raises(ValueError):
            cat.decode(item.descriptor[:121]+b"Example.aex:data")
    assert cat.active() == ([], 0)


@pytest.mark.skipif(sys.platform != "win32" or not os.environ.get("PI_TEST_CATALOG"),
                    reason="explicit local x64 MSVC + NTFS exercise")
def test_catalog_native(library, tmp_path):
    from build_catalog import build
    cat, rows = library
    cat.images = build(cat.bin, test_root=tmp_path)
    items = [cat.prepare(r) for r in rows]
    created = {item.source: item.source.stat().st_birthtime_ns if sys.version_info >= (3, 12)
               else item.source.stat().st_ctime_ns for item in items}
    def run(item, action, tail=bytes(32), expected=0, command=None):
        with item.locked_worker():
            result = subprocess.run([item.worker, command or item.command(action, tail)], timeout=15)
        assert result.returncode == expected, (item.source, action, result.returncode)
    for item in items:
        assert item.inspect() == 0
        run(item, "put", expected=78, command=item.command("put")[:-len(item.relative)*2]+b"../x.aex".hex())
        assert not item.slot.exists()
        if item.panel:
            manifest = item.source / "CSXS/manifest.xml"
            original = manifest.read_bytes()
            payload = capture(item.source, item.name)[0]
            manifest.write_bytes(original.replace(b'Name="AEFT"', b'Name="PHXS"'))
            # Even a client supplying an updated digest cannot admit a foreign host.
            wrong_host = replace(item, sha256=sha256(payload.replace(b'Name="AEFT"', b'Name="PHXS"')).hexdigest())
            run(wrong_host, "put", expected=78)
            with pytest.raises(ValueError):
                cat.prepare(next(r for r in rows if r.kind == "cep"))
            manifest.write_bytes(original)
            late = item.source / "late.txt"
            late.touch()
            run(item, "put", expected=78)
            late.unlink()
        run(item, "put")
        out = item.observe()
        assert out.quarantined and out.rows == 3 and not item.source.exists()
        run(item, "restore", expected=78)
        backup = out.backup
        original_mtime = backup.stat().st_mtime_ns
        saved = backup.read_bytes()
        backup.write_bytes(b"x" * len(saved))
        with pytest.raises(ValueError):
            item.observe()
        run(item, "restore", out.tail, 78)
        backup.write_bytes(saved)
        os.utime(backup, ns=(backup.stat().st_atime_ns, original_mtime))
    reopened = Catalog(tmp_path, tmp_path, cat.bin, cat.images)
    recovered, errors = reopened.active()
    assert not errors and {x.source for x in recovered} == {x.source for x in items}
    for item in reversed(recovered):
        before = item.observe()
        if not item.panel:
            item.source.write_bytes(b"occupied")
            run(item, "restore", before.tail, 17)
            assert item.source.read_bytes() == b"occupied"
            item.source.unlink()
        run(item, "restore", before.tail)
        after = item.observe()
        stats = item.source.stat()
        assert (stats.st_birthtime_ns if sys.version_info >= (3, 12) else stats.st_ctime_ns) == created[item.source]
        assert after.rows == 5 and not after.quarantined and after.identity == before.identity
        run(item, "put", after.tail)
        run(item, "restore", item.observe().tail)
        assert item.observe().rows == 10
    assert reopened.active() == ([], 0)
