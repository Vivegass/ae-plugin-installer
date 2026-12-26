"""Build the separate status-only Pi broker. Run with the project's Windows venv:
    python build_broker.py

Creates a NEW build/broker-*/ directory. No install or elevation. The external
broker-manifest.json describes these build bytes; a trusted distributor must
authenticate and deliver it separately. The executable never reads this file.
The manifest for unchanged bytes is deterministic, not a reproducible-build claim.
"""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

HERE = Path(__file__).resolve().parent
EXCLUDES = ('PySide6', 'shiboken6', 'PIL', 'tkinter', 'multiprocessing', 'subprocess',
            'socket', '_socket', 'ssl', '_ssl', 'ae_plugin_installer.gui',
            'ae_plugin_installer.core', 'ae_plugin_installer.cli', 'ae_plugin_installer.mutations',
            'ae_plugin_installer.quarantine', 'ae_plugin_installer.win_targets')
_BAD_PARTS = {'7zip', 'pyside6', 'shiboken6', 'pil', 'tkinter', 'ae_plugin_installer'}
_BAD_EXT = {'.py', '.pyc', '.cmd', '.bat', '.ps1', '.vbs', '.js'}


def options(workspace):
    opts = ['--onedir', '--console', '--noupx', '--name', 'pi-broker', '--contents-directory', 'runtime',
            '--paths', str(HERE), '--distpath', str(workspace/'dist'), '--workpath', str(workspace/'work'),
            '--specpath', str(workspace/'spec')]
    for module in EXCLUDES:
        opts += ['--exclude-module', module]
    return opts + [str(HERE/'ae_plugin_installer'/'broker_entry.py')]


def _plain(path, directory):
    s = path.stat(follow_symlinks=False)
    if (getattr(s, 'st_file_attributes', 0) & 0x400 or stat.S_ISLNK(s.st_mode)
            or not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1)):
        raise ValueError('unsupported file in build output')
    return s


def _stamp(s):
    return s.st_dev, s.st_ino, s.st_nlink, s.st_size, s.st_mtime_ns


def manifest_bytes(bundle):
    """Hash the build tree. This routine is NOT the protected live-deployment verifier."""
    _plain(bundle, True)
    files = {}
    total = 0
    def propagate(exc):
        raise exc
    for where, dirs, names in os.walk(bundle, followlinks=False, onerror=propagate):
        base = Path(where)
        _plain(base, True)
        for directory in dirs:
            _plain(base/directory, True)
        for name in names:
            path = base/name
            rel = path.relative_to(bundle).as_posix()
            lower = rel.lower()
            if (lower in files or _BAD_PARTS.intersection(lower.split('/'))
                    or name.lower() == 'subprocess.pyd' or path.suffix.lower() in _BAD_EXT
                    or (path.suffix.lower() == '.exe' and lower != 'pi-broker.exe')):
                raise ValueError('duplicate or unexpected broker payload')
            before = _plain(path, False)
            total += before.st_size
            if len(files) >= 4096 or total > 512*1024*1024:
                raise ValueError('oversized broker bundle')
            digest = hashlib.sha256()
            with path.open('rb') as stream:
                if _stamp(os.fstat(stream.fileno())) != _stamp(before):
                    raise ValueError('build output changed')
                for block in iter(lambda: stream.read(1024*1024), b''):
                    digest.update(block)
                if _stamp(os.fstat(stream.fileno())) != _stamp(before):
                    raise ValueError('build output changed')
            files[lower] = [rel, digest.hexdigest()]
    if 'pi-broker.exe' not in files:
        raise ValueError('missing broker executable')
    data = {'schema': 1, 'root': 'Pi/Broker', 'files': [files[key] for key in sorted(files)]}
    return (json.dumps(data, ensure_ascii=True, separators=(',', ':'), sort_keys=True)+'\n').encode('ascii')


def main():
    if sys.platform != 'win32' or sys.argv[1:]:
        raise SystemExit('usage on Windows: python build_broker.py')
    output = HERE/'build'
    output.mkdir(exist_ok=True)
    workspace = Path(tempfile.mkdtemp(prefix='broker-', dir=output))
    (workspace/'spec').mkdir()
    os.environ['PYINSTALLER_CONFIG_DIR'] = str(workspace/'cache')
    # Imported only by the development build command, not by the packaged helper.
    import PyInstaller.__main__
    PyInstaller.__main__.run(options(workspace))
    bundle = workspace/'dist'/'pi-broker'
    report = workspace/'broker-manifest.json'
    with report.open('xb') as f:
        f.write(manifest_bytes(bundle))
    print(bundle)
    print(report)


if __name__ == '__main__':
    main()

