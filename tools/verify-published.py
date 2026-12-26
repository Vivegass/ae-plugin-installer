"""Read-only post-release test: compare GitHub metadata and downloaded bytes with the local EXE."""
from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ae_plugin_installer import __version__, updates


def main():
    exe = ROOT / "dist" / f"v{__version__}" / updates.ASSET
    expected = updates.Release(__version__, exe.stat().st_size, sha256(exe.read_bytes()).hexdigest())
    # Simulate the version comparison of an older client without replacing a running app.
    updates.__version__ = "1.0.2"
    release = updates.check()
    if release != expected:
        raise SystemExit(f"Latest GitHub release does not match local v{__version__}: {release!r}")
    with TemporaryDirectory() as folder:
        downloaded = updates.download(release, Path(folder), lambda: False, lambda _: None)
        if downloaded.read_bytes() != exe.read_bytes():
            raise SystemExit("Downloaded file differs from the release build")
    print(f"GitHub v{__version__}: {expected.size} bytes, SHA-256 {expected.digest}")


if __name__ == "__main__":
    main()
