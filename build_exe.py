r"""
Сборка «AE Plugin Installer.exe» (один файл, без консоли).

    .venv\Scripts\python.exe build_exe.py

Нужны зависимости из группы build: pip install -e ".[build]"
Готовый exe — в папке dist\.
"""

import sys
from pathlib import Path

from PIL import Image
from PySide6.QtGui import QGuiApplication

import PyInstaller.__main__

HERE = Path(__file__).resolve().parent
BUILD = HERE / "build"


def make_ico(path: Path):
    """Иконка exe из того же рисунка, что и логотип в окне; каждый размер рисуется отдельно,
    чтобы буквы на 16–32 px оставались чёткими."""
    from ae_plugin_installer.gui import make_logo_pixmap
    sizes = (256, 128, 64, 48, 32, 24, 16)
    images = []
    for s in sizes:
        png = path.with_name(f"app_icon_{s}.png")
        make_logo_pixmap(s).save(str(png), "PNG")
        images.append(Image.open(png))
    images[0].save(path, sizes=[(s, s) for s in sizes], append_images=images[1:])


def bundled_7zip_args():
    """7-Zip с машины сборки кладётся внутрь exe — тогда rar/7z открываются и там,
    где ни 7-Zip, ни WinRAR не установлены. Лицензия 7-Zip (LGPL + ограничение unRAR)
    это разрешает при условии, что её текст идёт вместе с программой."""
    from ae_plugin_installer.core import find_extractors
    seven = next((e for e in find_extractors() if e.kind == "7z"), None)
    if not seven:
        print("! 7-Zip не найден — exe соберётся без встроенного распаковщика")
        return []
    d = Path(seven.exe).parent
    files = [d / "7z.exe", d / "7z.dll", d / "License.txt"]
    missing = [f.name for f in files if not f.is_file()]
    if missing:
        print(f"! в {d} нет {', '.join(missing)} — exe соберётся без встроенного 7-Zip")
        return []
    print(f"Встраиваю 7-Zip из {d}")
    return ["--add-binary", f"{files[0]};7zip", "--add-binary", f"{files[1]};7zip",
            "--add-data", f"{files[2]};7zip"]


def main():
    from ae_plugin_installer import __version__
    release = "--release" in sys.argv
    if release and sys.argv[1:] != ["--release"]:
        raise SystemExit("--release requires the standard catalog and no other options")
    extra = []
    dest = HERE / "dist"
    name = "AE Plugin Installer"
    if "--aex-profile" not in sys.argv and "--without-catalog" not in sys.argv:
        from build_catalog import build
        folder = BUILD / "catalog-workers"
        images = build(folder)
        if "--catalog" in sys.argv:
            name = f"Pi-{__version__}-TEST-Removal"
        extra = ["--paths", str(folder), "--hidden-import", "pi_worker_hashes"]
        for worker in images:
            extra += ["--add-data", f"{folder / worker};workers"]
    elif "--aex-profile" in sys.argv:
        import json
        from hashlib import sha256
        from ae_plugin_installer.private_aex import Profile
        profile_path = Path(sys.argv[sys.argv.index("--aex-profile")+1]).resolve(strict=True)
        if profile_path.name != "pi-approved-aex.json":
            raise ValueError("expected private profile from build_single.py")
        profile = Profile(**json.loads(profile_path.read_text(encoding="utf-8")))
        image = profile_path.parent / "PiAexPrivate" / "PiAex.exe"
        if sha256(image.read_bytes()).hexdigest() != profile.image:
            raise ValueError("private worker hash mismatch")
        name = "Pi-Private-AEX"
        extra = ["--add-data", f"{profile_path};."]
    BUILD.mkdir(exist_ok=True)
    seven = bundled_7zip_args()
    if release:
        if not seven or sys.maxsize <= 2**32:
            raise SystemExit("Release requires x64 Python and 7-Zip with its license")
        name = "AE.Plugin.Installer"
        dest /= "v" + __version__
        info = BUILD / "version.txt"
        v = tuple(map(int, __version__.split("."))) + (0,)
        info.write_text(f"""VSVersionInfo(
 ffi=FixedFileInfo(filevers={v}, prodvers={v}, mask=63, flags=0, OS=0x40004, fileType=1, subtype=0, date=(0,0)),
 kids=[StringFileInfo([StringTable('040904b0', [
 StringStruct('ProductName','AE Plugin Installer'),
 StringStruct('FileDescription','AE Plugin Installer'),
 StringStruct('OriginalFilename','{name}.exe'),
 StringStruct('FileVersion','{__version__}'),
 StringStruct('ProductVersion','{__version__}')])]),
 VarFileInfo([VarStruct('Translation',[1033,1200])])])""", encoding="utf-8")
        extra += ["--version-file", str(info)]
        from PyInstaller.utils.win32.versioninfo import load_version_info_from_text_file
        load_version_info_from_text_file(str(info))
    app = QGuiApplication(sys.argv[:1])  # QPixmap требует экземпляр приложения
    ico = BUILD / "app_icon.ico"
    make_ico(ico)
    del app
    PyInstaller.__main__.run([
        *seven,
        str(HERE / "ae_plugin_installer" / "__main__.py"),
        "--name", name,
        *extra,
        "--onefile", "--windowed", "--noconfirm", "--clean",
        "--paths", str(HERE),
        "--icon", str(ico),
        "--distpath", str(dest),
        "--workpath", str(BUILD / "pyinstaller"),
        "--specpath", str(BUILD),
        "--exclude-module", "tkinter",
        "--exclude-module", "PySide6.QtNetwork",
        "--exclude-module", "PySide6.QtQml",
        "--exclude-module", "PySide6.QtQuick",
    ])
    if release:
        from hashlib import sha256
        from PyInstaller.archive.readers import CArchiveReader
        from ae_plugin_installer.updates import ASSET, MAX_SIZE
        exe = dest / ASSET
        archive = CArchiveReader(str(exe))
        for worker, expected in images.items():
            if sha256(archive.extract("workers\\" + worker)).hexdigest() != expected:
                raise ValueError("Worker mismatch")
        for file in ("7z.exe", "7z.dll", "License.txt"):
            if not archive.extract("7zip\\" + file):
                raise ValueError("Missing embedded 7-Zip file")
        if not 0 < exe.stat().st_size <= MAX_SIZE:
            raise ValueError("Invalid release size")
        (dest / "SHA256SUMS.txt").write_text(
            f"{sha256(exe.read_bytes()).hexdigest()}  {ASSET}\n", encoding="ascii")


if __name__ == "__main__":
    main()
