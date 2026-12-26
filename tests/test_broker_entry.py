"""W1b: the shipped entry can report status; it cannot start a mutation."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sys

import pytest

from ae_plugin_installer import broker_entry as entry
from ae_plugin_installer.broker_protocol import Deployment, ReleasePin
import build_broker as build


def file_fixture(tmp_path):
    root = tmp_path / 'bundle'
    root.mkdir()
    (root / 'pi-broker.exe').write_bytes(b'fake-exe')
    (root / 'runtime').mkdir()
    (root / 'runtime' / 'engine.dll').write_bytes(b'fake-dll')
    return root


def test_manifest_covers_entire_distribution_without_self_trusting(tmp_path):
    root = file_fixture(tmp_path)
    raw = build.manifest_bytes(root)
    assert raw == build.manifest_bytes(root)
    data = json.loads(raw)
    assert data == {'schema': 1, 'root': 'Pi/Broker', 'files': [
        ['pi-broker.exe', hashlib.sha256(b'fake-exe').hexdigest()],
        ['runtime/engine.dll', hashlib.sha256(b'fake-dll').hexdigest()]]}
    assert str(root).encode() not in raw and not (root/'manifest.json').exists()
    (root/'runtime'/'engine.dll').write_bytes(b'different')
    assert raw != build.manifest_bytes(root)


@pytest.mark.parametrize('bad', ['subprocess.pyd', 'ae_plugin_installer/gui.py',
                                  'runtime/PySide6/Qt6Core.dll', '7zip/7z.exe', 'runtime/x.exe'])
def test_build_refuses_forbidden_payload(tmp_path, bad):
    root = file_fixture(tmp_path)
    extra = root / bad
    extra.parent.mkdir(parents=True, exist_ok=True)
    extra.write_bytes(b'not wanted')
    with pytest.raises(ValueError):
        build.manifest_bytes(root)


def test_build_is_separate_no_uac_no_qt(tmp_path):
    options = build.options(tmp_path)
    assert '--onedir' in options and '--onefile' not in options and '--uac-admin' not in options
    assert {options[i+1] for i,v in enumerate(options) if v=='--exclude-module'} >= {
        'PySide6', 'ae_plugin_installer.gui', 'ae_plugin_installer.cli', 'ae_plugin_installer.core'}
    for flag in ('--distpath','--workpath','--specpath'):
        assert Path(options[options.index(flag)+1]).is_relative_to(tmp_path)
    assert options[-1].endswith('broker_entry.py')


@pytest.mark.parametrize('args', [['--target','x'], ['--manifest','x'], ['--elevate'],
                                  ['--status','--apply'], ['C:/unsafe']])
def test_cli_never_takes_a_path_or_command(args, capsys):
    assert entry.main(args)==64
    assert 'x' not in capsys.readouterr().out


def test_source_entry_unavailable_and_does_not_read_env_pin(monkeypatch, capsys):
    monkeypatch.setenv('PI_BROKER_TRUSTED', '1')
    monkeypatch.setenv('ProgramFiles', 'C:/untrusted')
    assert entry.main(['--status']) == 78
    assert capsys.readouterr().out.strip() == 'unavailable: not a packaged helper'


def test_foreign_or_missing_loader_returns_no_verification():
    dep = Deployment('onedir','Pi/Broker',(('pi-broker.exe','a'*64),),True,True,True,True)
    pin = ReleasePin('Pi/Broker', dep.files)
    assert entry.inspection_status(lambda: pin, lambda: dep) == 'unavailable: transport not implemented'
    assert entry.inspection_status(None, lambda: dep) == 'unavailable: deployment unverified'
    assert entry.inspection_status(lambda: pin, lambda: replace(dep, restricted_tree=False)) == 'unavailable: deployment unverified'
    assert entry.inspection_status(lambda: replace(pin, files=(('pi-broker.exe','b'*64),)), lambda: dep) == 'unavailable: deployment unverified'
    def fail():
        raise OSError('private data')
    assert entry.inspection_status(fail, lambda: dep) == 'unavailable: deployment unverified'


def test_redirected_or_adjacent_report_never_enables_helper(tmp_path, monkeypatch, capsys):
    root = file_fixture(tmp_path)
    (root/'broker-manifest.json').write_bytes(build.manifest_bytes(root))
    monkeypatch.setattr(sys, 'frozen', True, raising=False)
    monkeypatch.setattr(entry, '_at_installed_location', lambda: False)
    assert entry.main([])==78
    assert capsys.readouterr().out.strip() == 'unavailable: outside protected install location'
    monkeypatch.setattr(entry, '_at_installed_location', lambda: True)
    assert entry.main(['--status'])==78
    assert capsys.readouterr().out.strip() == 'unavailable: deployment unverified'


def test_acl_policy_unknown_aces_or_nonadmins_write_do_not_pass():
    assert not entry.restricted_acl(False, ((0, True, 0x1fffff),))
    assert not entry.restricted_acl(True, None)
    assert not entry.restricted_acl(True, ((0, False, 0x2),))
    assert not entry.restricted_acl(True, ((0, False, 0x10000),))
    assert not entry.restricted_acl(True, ((0, False, 0x40000000),))
    assert not entry.restricted_acl(True, ((5, False, 0x0),))
    assert entry.restricted_acl(True, ((0, True, 0x1fffff), (0, False, 0x1200a9)))


@pytest.mark.skipif(sys.platform!='win32', reason='GetSecurityInfo is Windows-only')
def test_acl_reads_actual_fixture_handle_and_rejects_closed_handle(tmp_path):
    import msvcrt
    f = tmp_path/'only-fixture.bin'
    f.write_bytes(b'known fixture')
    with f.open('rb') as stream:
        owner, entries = entry.observe_acl(msvcrt.get_osfhandle(stream.fileno()))
        assert type(owner) is bool
        assert type(entries) is tuple and len(entries) > 0
        assert all(type(kind) is int and type(privileged) is bool and type(mask) is int
                   for kind, privileged, mask in entries)
    assert f.read_bytes() == b'known fixture'
    with pytest.raises(OSError):
        entry.observe_acl(0)

