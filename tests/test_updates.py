import hashlib
import io
import os
from urllib.request import Request

import pytest

from ae_plugin_installer import updates as u


DATA = b"MZ" + b"example" * 50000


def release(version="2.0.0"):
    return u.Release(version, len(DATA), hashlib.sha256(DATA).hexdigest())


def latest(version="2.0.0"):
    item = release(version)
    return {"draft": False, "prerelease": False, "tag_name": "v"+version, "assets": [{
        "state": "uploaded", "name": u.ASSET, "size": item.size,
        "digest": "sha256:"+item.digest, "browser_download_url": item.url}]}


def test_numeric_versions():
    assert u.parse_release(latest("1.10.0"), "1.9.9") == release("1.10.0")
    assert u.parse_release(latest("1.0.3"), "1.0.3") is None
    assert u.parse_release(latest("1.0.2"), "1.0.3") is None


@pytest.mark.parametrize("change", [
    {"draft": True}, {"prerelease": True}, {"tag_name": "v2.0.0-rc1"},
    {"tag_name": "v2.0.0/../x"}, {"assets": []}, {"assets": latest()["assets"]*2},
])
def test_unusable_release(change):
    with pytest.raises(u.UpdateError):
        u.parse_release(latest() | change, "1.0.3")


@pytest.mark.parametrize("change", [
    {"name": "other.exe"}, {"digest": None}, {"size": True}, {"size": u.MAX_SIZE + 1},
    {"browser_download_url": "https://github.com/other/other.exe"}, {"state": "new"},
])
def test_unusable_asset(change):
    data = latest()
    data["assets"][0].update(change)
    with pytest.raises(u.UpdateError):
        u.parse_release(data, "1.0.3")


@pytest.mark.parametrize("url", ["http://release-assets.githubusercontent.com/file",
                                 "https://release-assets.githubusercontent.com.example.org/file",
                                 "https://github.com@localhost/file", "file:///C:/other"])
def test_redirect_policy(url):
    with pytest.raises(u.UpdateError):
        u._GitHubRedirect().redirect_request(Request(release().url), None, 302, "", {}, url)


@pytest.mark.parametrize("data", [DATA[:-1], DATA+b"!", b"MZ"+b"x"*(len(DATA)-2), b"Not an executable"],
                         ids=["short", "oversize", "digest", "not-exe"])
def test_bad_download_removed(tmp_path, monkeypatch, data):
    monkeypatch.setattr(u, "_open", lambda url: io.BytesIO(data))
    with pytest.raises(u.UpdateError):
        u.download(release(), tmp_path, lambda: False, lambda n: None)
    assert not list(tmp_path.iterdir())


def test_cancel_removes_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(u, "_open", lambda url: io.BytesIO(DATA))
    progress = []
    with pytest.raises(u.Cancelled):
        u.download(release(), tmp_path, lambda: bool(progress), progress.append)
    assert progress and not list(tmp_path.iterdir())


@pytest.mark.skipif(os.name != "nt", reason="Windows rename semantics")
@pytest.mark.parametrize("result", ["ok", "launch_failed", "changed"])
def test_switch(tmp_path, monkeypatch, result):
    monkeypatch.setattr(u, "_open", lambda url: io.BytesIO(DATA))
    exe = tmp_path / "Программа с пробелами.exe"
    exe.write_bytes(b"old")
    previous = u.identity(exe)
    progress = []
    staged = u.download(release(), tmp_path, lambda: False, progress.append)
    assert progress[-1] == 100
    calls = []

    def launch(path, digest):
        assert path == exe and path.read_bytes() == DATA and digest == release().digest
        calls.append(path)
        if result == "launch_failed":
            raise OSError("launch")

    monkeypatch.setattr(u, "_launch", launch)
    if result == "changed":
        exe.write_bytes(b"other version")
        with pytest.raises(u.UpdateError):
            u.switch(exe, previous, staged, release())
        assert not calls and exe.read_bytes() == b"other version"
    elif result == "launch_failed":
        with pytest.raises(OSError):
            u.switch(exe, previous, staged, release())
        assert calls == [exe] and exe.read_bytes() == b"old"
    else:
        backup = u.switch(exe, previous, staged, release())
        assert calls == [exe] and backup.read_bytes() == b"old"
        assert exe.read_bytes() == DATA and not staged.exists()
