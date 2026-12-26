"""Private x64 builds, one explicitly reviewed file per installation.

The default exercise uses a new inert NTFS file and never requests elevation.
Machine builds require explicit independent pins; they never install themselves.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
BUILD = HERE / "build"
VC = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def identity(path):
    st = path.stat()
    return f"{st.st_dev:x}:{st.st_ino:x}"


def ids(path):
    return ",".join(map(str, path.stat().st_ino.to_bytes(16, "little")))


def payload(source, panel):
    if panel:
        from ae_plugin_installer.machine_panel import capture
        return capture(source, source.name)[0]
    return source.read_bytes()


def compile_one(root, source, app, *, test, panel=False):
    parts = source.parent.relative_to(root).parts
    if not all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_ .-]{0,34}", s)
               and not s.endswith((" ", ".")) for s in (*parts, source.name)):
        raise ValueError("unsupported component")
    if not panel and (source.suffix.lower() != ".aex" or not 0 < source.stat().st_size <= 64 << 20):
        raise ValueError("unsupported artifact")
    work = app.parent
    header = work / "pi_single_profile.hpp"
    preamble = "#define PI_PRIVATE_TEST\n" if test else ""
    if panel:
        preamble += "#define PI_PANEL\n"
        if not test and root.name == "Program Files (x86)":
            preamble += "#define PI_PANEL_X86\n"
    data = payload(source, panel)
    anchor = f'constexpr wchar_t test_root[]=LR"pi({root})pi";' if test else ""
    names = ",".join('L"'+part+'"' for part in parts)
    header.write_text(preamble+f"""#include <array>
namespace pi_single {{
{anchor}
constexpr wchar_t folder[]=L"{app.name}";
constexpr wchar_t basename[]=L"{source.name}";
constexpr const wchar_t* parts[]={{{names}}};
constexpr unsigned long long volume={source.stat().st_dev}ULL, bytes={len(data)}ULL;
constexpr std::array<unsigned char,16> file_id={{{ids(source)}}}, parent_id={{{ids(source.parent)}}};
constexpr char sha[]="{hashlib.sha256(data).hexdigest()}";
}}
""", encoding="utf-8")
    exe = app / "PiAex.exe"
    command = work / "compile.cmd"
    command.write_text(f'''@echo off
call "{VC}" >nul
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /EHsc /utf-8 /MT /O2 /guard:cf /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /I. "{HERE / 'native/single_artifact.cpp'}" /Fe:"{exe}" /link /DEPENDENTLOADFLAG:0x800 /DYNAMICBASE /NXCOMPAT
''', encoding="ascii")
    subprocess.run(["cmd.exe", "/d", "/c", "compile.cmd"], cwd=work, check=True)
    return exe


def package_private(exe, profile):
    work = exe.parent.parent
    (work / "worker.rc").write_text('101 RCDATA "PiAexPrivate\\\\PiAex.exe"\n', encoding="ascii")
    (work / "setup.cmd").write_text(f'''@echo off
call "{VC}" >nul
if errorlevel 1 exit /b 1
rc /nologo worker.rc
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /EHsc /utf-8 /MT /O2 /guard:cf /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /DPI_PRIVATE_SETUP /I. "{HERE / 'native/single_artifact.cpp'}" worker.res /Fe:PiAexSetup.exe /link /DEPENDENTLOADFLAG:0x800 /DYNAMICBASE /NXCOMPAT
''', encoding="ascii")
    subprocess.run(["cmd.exe", "/d", "/c", "setup.cmd"], cwd=work, check=True)
    path = work / "pi-approved-aex.json"
    path.write_text(json.dumps(vars(profile), indent=2), encoding="utf-8")
    print("Private profile:", path)
    print("Setup (not executed):", work / "PiAexSetup.exe", sha(work / "PiAexSetup.exe"))


def exercise(panel=False):
    with tempfile.TemporaryDirectory(dir=BUILD, prefix="ntfs-") as dirname:
        root = Path(dirname)
        app = root / "PiQA"
        app.mkdir()
        (app / "backup").mkdir()
        (app / "quarantine").mkdir()
        log = app / "operations.bin"
        log.touch()
        folder = root / "Test Host" / "Plug-ins"
        folder.mkdir(parents=True)
        if panel:
            file = folder / "pi.test"
            (file / "CSXS").mkdir(parents=True)
            (file / "empty").mkdir()
            (file / "index.html").write_bytes(b"test")
            (file / "CSXS/manifest.xml").write_bytes(
                b'<ExtensionManifest ExtensionBundleId="pi.test" ExtensionBundleVersion="1" Version="7">'
                b'<ExtensionList><Extension Id="pi.test.ui"/>'
                b'</ExtensionList><ExecutionEnvironment><HostList><Host Name="AEFT"/></HostList>'
                b'</ExecutionEnvironment></ExtensionManifest>')
        else:
            file = folder / "Pi Test.aex"
            file.write_bytes(b"Pi inert artifact\r\n"*50000)
        def digest(path):
            if panel:
                from ae_plugin_installer.machine_panel import capture
                return hashlib.sha256(capture(path, file.name)[0]).hexdigest()
            return sha(path)
        neighbor = folder / "Neighbor.aex"
        neighbor.write_bytes(payload(file, panel))
        before = (identity(file), digest(file))
        untouched = (identity(neighbor), sha(neighbor))
        exe = compile_one(root, file, app, test=True, panel=panel)
        from unittest.mock import patch
        from ae_plugin_installer import private_aex as api
        from ae_plugin_installer.single_aex import key
        scope = "cep_x64" if panel else "mediacore"
        profile = api.Profile(scope, file.name, before[0], identity(folder), before[1],
                              len(payload(file, panel)), sha(exe))
        (app / "scope.bin").write_bytes(
            b"\x01\0\0\0" + key(app, folder=True) + key(app / "quarantine", folder=True)
            + key(app / "backup", folder=True) + key(log))

        def observe():
            with patch.object(api, "ROOT", app), patch.object(api, "EXECUTOR", exe), \
                    patch.dict(api.SOURCES, {scope: folder}):
                return profile.observe()

        def run(action, expected=0):
            code = subprocess.run([exe, action]).returncode
            print(action, code, flush=True)
            if code != expected or (identity(neighbor), sha(neighbor)) != untouched:
                raise RuntimeError(f"failed {action}, expected {expected}")

        run("inspect")
        assert observe().rows == 0
        run("status", 10)
        if panel:
            (file / "late.txt").touch()
            run("put", 78)
            assert not log.stat().st_size
            (file / "late.txt").unlink()
        run("put")
        run("status", 11)
        receipt = observe()
        assert receipt.quarantined and receipt.rows == 3 and bool(receipt.members) == panel
        out, = (app / "quarantine").iterdir()
        backup, = (app / "backup").iterdir()
        assert not file.exists() and (identity(out), digest(out)) == before
        assert sha(backup) == before[1] and identity(backup) != before[0]
        old = log.read_bytes()
        run("put", 78)
        if panel:
            file.mkdir()
        else:
            file.write_bytes(b"occupied")
        run("restore", 17)
        assert log.read_bytes() == old
        if panel:
            file.rmdir()
        else:
            assert file.read_bytes() == b"occupied"
            file.unlink()
        run("restore")
        restored = observe()
        assert not restored.quarantined and restored.rows == 5 and restored.receipt == receipt.receipt
        run("status", 10)
        run("restore", 78)
        assert (identity(file), digest(file)) == before and not out.exists()
        assert log.stat().st_size * 3 == len(old) * 5
        print(json.dumps({"before_out_back": before, "neighbor": untouched, "rows": 5}))
        # A Windows scanner can briefly hold the finished test image open.
        for attempt in range(10):
            try:
                exe.unlink()
                break
            except PermissionError:
                if attempt == 9:
                    raise
                time.sleep(.15)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--approved", type=Path, help="Local per-machine approval JSON")
    args = parser.parse_args()
    BUILD.mkdir(exist_ok=True)
    if not args.approved:
        exercise()
        return exercise(panel=True)
    approval = json.loads(args.approved.read_text(encoding="utf-8-sig"))
    from ae_plugin_installer.private_aex import BASE, Profile, SOURCES
    panel = Profile(**approval, size=1, image="0"*64).panel
    root = Path(r"C:\Program Files (x86)") if approval["scope"] == "cep_x86" else BASE
    folder = SOURCES[approval["scope"]]
    source = folder / approval["name"]
    if (source.parent != folder or source.name != approval["name"]
            or source.resolve(strict=True) != source or (not panel and source.stat().st_nlink != 1)
            or approval["id"] != identity(source) or approval["parent"] != identity(source.parent)
            or approval["sha256"] != hashlib.sha256(payload(source, panel)).hexdigest()):
        raise ValueError("approval does not match the live file")
    app = Path(tempfile.mkdtemp(dir=BUILD, prefix="private-")) / "PiAexPrivate"
    app.mkdir()
    exe = compile_one(root, source, app, test=False, panel=panel)
    print(exe, sha(exe))
    result = subprocess.run([exe, "inspect"]).returncode
    print("read-only inspection:", result)
    if (result not in (0, 32) or approval["id"] != identity(source)
            or approval["parent"] != identity(folder) or approval["sha256"] != hashlib.sha256(payload(source, panel)).hexdigest()):
        raise ValueError("native admission failed or source changed")
    package_private(exe, Profile(**approval, size=len(payload(source, panel)), image=sha(exe)))


if __name__ == "__main__":
    main()
