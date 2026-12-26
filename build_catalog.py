"""Build reusable x64 quarantine workers. Tests are bound to a temporary root."""
from pathlib import Path
import subprocess
from hashlib import sha256

from build_single import HERE, VC, BUILD


def build(work, *, test_root=None):
    work.mkdir(parents=True, exist_ok=True)
    if test_root:
        (work / "catalog_test_root.hpp").write_text(
            f'namespace pi_single {{ constexpr wchar_t test_root[]=LR"pi({test_root})pi"; }}',
            encoding="utf-8")
    args = "/DPI_CATALOG" + (" /DPI_PRIVATE_TEST" if test_root else "")
    command = work / "workers.cmd"
    command.write_text(f'''@echo off
call "{VC}" >nul
if errorlevel 1 exit /b 1
set FLAGS=/nologo /std:c++17 /EHsc /utf-8 /MT /O2 /guard:cf /DUNICODE /D_UNICODE /D_WIN32_WINNT=0x0A00 /I. {args}
cl %FLAGS% "{HERE / 'native/single_artifact.cpp'}" /Fe:PiFile.exe /link /DEPENDENTLOADFLAG:0x800 /DYNAMICBASE /NXCOMPAT
if errorlevel 1 exit /b 1
cl %FLAGS% /DPI_PANEL "{HERE / 'native/single_artifact.cpp'}" /Fe:PiPanel.exe /link /DEPENDENTLOADFLAG:0x800 /DYNAMICBASE /NXCOMPAT
''', encoding="ascii")
    subprocess.run(["cmd.exe", "/d", "/c", command.name], cwd=work, check=True)
    images = {name: sha256((work / name).read_bytes()).hexdigest()
              for name in ("PiFile.exe", "PiPanel.exe")}
    if not test_root:
        (work / "pi_worker_hashes.py").write_text(f"IMAGES = {images!r}\n", encoding="ascii")
    return images


if __name__ == "__main__":
    print(build(BUILD / "catalog-workers"))
