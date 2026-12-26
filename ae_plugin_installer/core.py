r"""
Ядро: распаковка архива, поиск и разбор инструкции, план установки и его выполнение.

Модуль не печатает и ничего не спрашивает сам: всё, что видит пользователь, идёт
через объект ui (см. cli.ConsoleUI и gui.RemoteUI) с методами
step / ok / info / warn / error / ask / manual / remaining.
"""

import ctypes
import datetime
import os
import re
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass, field, replace
from enum import Enum
from xml.etree import ElementTree
from pathlib import Path

ARCHIVE_EXT = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".cab"}
JUNK_EXT = {".html", ".htm", ".url", ".pdf", ".txt", ".nfo", ".md", ".lnk", ".dmg", ".pkg", ".diz", ".rtf"}
PLUGIN_EXT = {".aex", ".prm", ".jsx", ".jsxbin", ".ffx", ".zxp", ".blaceplugin"}
INSTALLER_EXT = {".exe", ".msi"}
MAC_DIRS = {"mac", "macos", "osx", "mac os", "mac os x", "__macosx"}
PLATFORM_DIRS = MAC_DIRS | {"win", "windows", "win64", "x64", "pc"}

MEDIACORE = r"C:\Program Files\Adobe\Common\Plug-ins\7.0\MediaCore"
CEP_EXT = r"C:\Program Files (x86)\Common Files\Adobe\CEP\extensions"
# общая папка OFX-плагинов: DaVinci Resolve, Vegas, Nuke, Fusion и др.
OFX_DIR = str(Path(os.environ.get("CommonProgramFiles", r"C:\Program Files\Common Files")) / "OFX" / "Plugins")
OFX_FOLDER_NAMES = {"ofx", "openfx", "resolve", "davinci", "davinci resolve", "vegas", "nuke", "fusion"}
OFX_TEXT_RE = re.compile(r"[\\/]OFX[\\/]|openfx|\.ofx\.bundle", re.I)
HOSTS = ("ae", "ofx")

SPAM_RE = re.compile(
    r"https?://|t\.me/|telegram|cgperec|cgplugin|subscribe|подпис|бесплатн|donate|usdt|website|сайт:|={5,}|_{5,}|\ufffd{3,}"
    r"|^\s*[\w.-]+\.(?:ru|com|net|org|io|me|cc|su)/?\s*$",  # строка-подпись вида «poshock.ru»
    re.I)
STEP_RE = re.compile(r"^\s*(?:step|шаг)?\s*(\d{1,2})\s*[.)\]:]+(?=\s|$)", re.I)
VERB_RE = re.compile(
    r"cop(?:y|ie)|move|paste|place|put|drag|install|extract|unzip|run|launch|execute|double.?click|"
    # основы с учётом чередований: «запуст-ите» / «запуск-аем», «установ-ите» / «устанавл-иваем»
    r"скопир|копир|перемест|вставь|помест|перетащ|установ|устанавл|ставим|распак|запуст|запуск", re.I)
LABEL_RE = re.compile(r"^\s*(win(?:dows)?|pc|mac(?:\s*os)?(?:\s*x)?|osx)\s*[:\-–]\s*", re.I)
# обратная кавычка — граница пути: инструкции бывают в Markdown, `C:\...\MediaCore`
ABS_RE = re.compile(r"(?:%[A-Za-z_]+%|(?<![A-Za-z])[A-Za-z]:)[\\/][^\r\n<>|*?\"`]*")
AE_REL_RE = re.compile(r"Adobe After Effects|Support Files[\\/]|Program Files", re.I)
PATH_CUT_RE = re.compile(
    r"(?<!Adobe)\s+(?:and|then|or|if|after|и|затем|или|если|после)\s+|[,;\"«»“”`]|\.\s|\s{2,}|\t", re.I)
UNINSTALL_RE = re.compile(r"unin|unist|удал", re.I)

# у собранного exe __file__ лежит во временной папке — журнал пишем рядом с самим exe;
# при запуске из исходников — в корень проекта
APP_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
LOG_FILE = APP_DIR / "install_log.txt"
# у GUI нет консоли — без этого флага каждый вызов 7z/reg/tasklist мигает чёрным окном
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


# ---------------------------------------------------------------- data

@dataclass
class Dest:
    kind: str            # "abs" — абсолютный путь, "ae" — путь относительно папки After Effects
    path: str
    guessed: bool = False

    def resolve(self, ae_roots):
        if self.kind == "abs":
            return [Path(self.path)]
        return [root / self.path for root in ae_roots]


@dataclass
class Action:
    kind: str            # copy | run | reg | zxp
    item: Path
    dest: Dest | None = None


@dataclass
class Step:
    num: int | None      # None — текст без номера (вступление или вся инструкция целиком)
    text: str
    actions: list = field(default_factory=list)
    host: str = "ae"     # "ae" — After Effects/Premiere, "ofx" — OFX-версия (Resolve, Vegas, Nuke…)
    source: Path | None = None  # инструкция, из которой взят шаг


@dataclass
class Plan:
    archive: Path
    root: Path
    instruction: Path | None   # первая из использованных инструкций
    steps: list
    warnings: list = field(default_factory=list)
    instructions: list = field(default_factory=list)  # все использованные инструкции

    @property
    def actions(self):
        return [a for s in self.steps for a in s.actions]

    @property
    def hosts(self):
        """Для каких программ в плане есть действия."""
        return {s.host for s in self.steps if s.actions}

    def only(self, hosts):
        """План только с шагами для выбранных программ (например, без OFX-части)."""
        return replace(self, steps=[s for s in self.steps if s.host in hosts])

    def to_dict(self):
        return {
            "archive": str(self.archive), "root": str(self.root),
            "instruction": str(self.instruction) if self.instruction else None,
            "instructions": [str(p) for p in self.instructions],
            "warnings": self.warnings,
            "steps": [{"num": s.num, "text": s.text, "host": s.host,
                       "source": str(s.source) if s.source else None,
                       "actions": [{"kind": a.kind, "item": str(a.item),
                                    "dest": vars(a.dest) if a.dest else None} for a in s.actions]}
                      for s in self.steps],
        }

    @classmethod
    def from_dict(cls, d):
        steps = [Step(s["num"], s["text"],
                      [Action(a["kind"], Path(a["item"]), Dest(**a["dest"]) if a["dest"] else None)
                       for a in s["actions"]],
                      s.get("host", "ae"), Path(s["source"]) if s.get("source") else None)
                 for s in d["steps"]]
        return cls(Path(d["archive"]), Path(d["root"]),
                   Path(d["instruction"]) if d["instruction"] else None, steps, d["warnings"],
                   [Path(p) for p in d.get("instructions", [])])


# ---------------------------------------------------------------- archives

def is_archive(p: Path):
    name = p.name.lower()
    m = re.search(r"\.part(\d+)\.rar$", name)
    if m and int(m.group(1)) > 1:
        return False
    return p.suffix.lower() in ARCHIVE_EXT


class PasswordRequired(RuntimeError):
    pass


PASSWORD_RE = re.compile(r"password|passphrase|encrypted|парол", re.I)
PYTHON_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz"}


@dataclass
class Extractor:
    """Внешний распаковщик. kind: 7z | unrar | winrar | tar."""
    name: str
    kind: str
    exe: str

    def handles(self, archive: Path):
        return archive.suffix.lower() == ".rar" if self.kind == "unrar" else True

    def command(self, archive: Path, dest: Path, password):
        if self.kind == "7z":
            return [self.exe, "x", "-y", "-bso0", "-bsp0", f"-o{dest}", "-xr!*.dmg", "-xr!*.pkg",
                    f"-p{password or ''}", str(archive)]
        if self.kind in ("unrar", "winrar"):
            # -p- — не спрашивать пароль; -inul у WinRAR.exe — без окон с ошибками
            quiet = ["-idq"] if self.kind == "unrar" else ["-ibck", "-inul"]
            return [self.exe, "x", "-y", "-o+", *quiet, f"-p{password}" if password else "-p-",
                    "-x*.dmg", "-x*.pkg", str(archive), str(dest) + "\\"]
        return [self.exe, "-xf", str(archive), "-C", str(dest), "--exclude", "*.dmg", "--exclude", "*.pkg"]

    def run(self, archive: Path, dest: Path, password=None):
        r = subprocess.run(self.command(archive, dest, password), capture_output=True, text=True,
                           errors="replace", stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
        msg = (r.stderr or r.stdout).strip()
        # у UnRAR/WinRAR код 11 — неверный или не указанный пароль
        if r.returncode != 0 and (PASSWORD_RE.search(msg) or (self.kind in ("unrar", "winrar") and r.returncode == 11)):
            if self.kind == "tar":  # tar пароли не поддерживает вовсе — спрашивать пароль бессмысленно
                raise RuntimeError("архивы с паролем не поддерживает — установите 7-Zip или WinRAR")
            raise PasswordRequired(msg)
        if r.returncode not in (0, 1):
            raise RuntimeError(msg.splitlines()[-1] if msg else f"код выхода {r.returncode}")


def _registry_dirs(key, values, *, subkeys=False):
    try:
        import winreg
    except ImportError:
        return []

    def read_values(k):
        for value in values:
            try:
                raw, _ = winreg.QueryValueEx(k, value)
            except OSError:
                continue
            if isinstance(raw, str) and (path := raw.strip().strip('"')):
                found.append(Path(os.path.expandvars(path)))

    found = []
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for view in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(hive, key, 0, winreg.KEY_READ | view) as k:
                    read_values(k)
                    if not subkeys:
                        continue
                    for i in range(winreg.QueryInfoKey(k)[0]):
                        try:
                            name = winreg.EnumKey(k, i)
                            with winreg.OpenKey(k, name, 0, winreg.KEY_READ | view) as child:
                                read_values(child)
                        except OSError:
                            pass
            except OSError:
                pass
    return [p.parent if p.suffix.lower() == ".exe" else p for p in found]


def _first_existing(paths):
    for p in paths:
        if p and Path(p).is_file():
            return str(p)
    return None


def find_extractors():
    """Доступные распаковщики в порядке предпочтения."""
    pf = [Path(os.environ.get(v, d)) for v, d in (("ProgramFiles", r"C:\Program Files"),
                                                   ("ProgramFiles(x86)", r"C:\Program Files (x86)"))]
    result = []
    seven = _first_existing([shutil.which("7z"), shutil.which("7za")]
                            + [d / "7z.exe" for d in _registry_dirs(r"SOFTWARE\7-Zip", ("Path64", "Path"))]
                            + [d / "7-Zip" / "7z.exe" for d in pf])
    if seven:
        result.append(Extractor("7-Zip", "7z", seven))
    # 7-Zip, вшитый в собранный exe (см. build_exe.py)
    bundled = Path(getattr(sys, "_MEIPASS", "")) / "7zip" / "7z.exe"
    if getattr(sys, "frozen", False) and bundled.is_file():
        result.append(Extractor("7-Zip (встроенный)", "7z", str(bundled)))
    winrar_dirs = _registry_dirs(r"SOFTWARE\WinRAR", ("exe64", "exe32")) + [d / "WinRAR" for d in pf]
    unrar = _first_existing([d / "UnRAR.exe" for d in winrar_dirs])
    if unrar:
        result.append(Extractor("WinRAR (UnRAR)", "unrar", unrar))
    winrar = _first_existing([d / "WinRAR.exe" for d in winrar_dirs])
    if winrar:
        result.append(Extractor("WinRAR", "winrar", winrar))
    # tar.exe из Windows 10/11 (libarchive): zip, tar, rar, 7z — без паролей.
    # Путь явный: в PATH может оказаться tar из Git, который rar не знает
    tar = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "tar.exe"
    if tar.is_file():
        result.append(Extractor("tar (Windows)", "tar", str(tar)))
    return result


def extractor_summary():
    names = [e.name for e in find_extractors() if e.kind != "unrar"]
    return ", ".join(names) if names else "только zip и tar (встроенный Python)"


def _extract_python(archive: Path, dest: Path, password=None):
    if archive.suffix.lower() == ".zip":
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if not info.flag_bits & 0x800:  # имя не в UTF-8 — обычно cp866 из Windows
                    try:
                        info.filename = info.filename.encode("cp437").decode("cp866")
                    except UnicodeError:
                        pass
                try:
                    z.extract(info, dest, pwd=password.encode() if password else None)
                except RuntimeError as e:  # zipfile сообщает о шифровании через RuntimeError
                    raise PasswordRequired(str(e))
        return
    shutil.unpack_archive(str(archive), str(dest))


def _reset_dir(d: Path):
    if d.exists():
        shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True, exist_ok=True)


def extract(archive: Path, dest: Path, password=None, extractors=None):
    """Распаковывает архив первым сработавшим распаковщиком. Возвращает его название."""
    errors = []
    tools = [e for e in (find_extractors() if extractors is None else extractors) if e.handles(archive)]
    attempts = [(e.name, e.run) for e in tools]
    if archive.suffix.lower() in PYTHON_EXT:
        attempts.append(("Python", _extract_python))
    for name, run in attempts:
        _reset_dir(dest)  # после неудачной попытки могли остаться обрывки
        try:
            run(archive, dest, password)
        except PasswordRequired:
            raise RuntimeError("архив защищён паролем — нужен пароль" if not password
                               else "неверный пароль от архива")
        except (RuntimeError, OSError, zipfile.BadZipFile, shutil.ReadError, ValueError, NotImplementedError) as e:
            errors.append(f"{name}: {e}")
            continue
        if any(dest.iterdir()):
            return name
        errors.append(f"{name}: ничего не распаковано (формат не поддерживается, архив с паролем или повреждён)")
    if not attempts:
        raise RuntimeError("нет распаковщика для этого формата — установите 7-Zip или WinRAR")
    raise RuntimeError("; ".join(errors))


def extract_nested(root: Path, password=None):
    """Распаковывает вложенные архивы рядом с ними (один уровень)."""
    for p in list(root.rglob("*")):
        if p.is_file() and is_archive(p) and not is_mac(p.relative_to(root)):
            target = p.with_name(p.stem)
            if not target.exists():
                try:
                    extract(p, target, password)
                except RuntimeError:
                    pass


# ---------------------------------------------------------------- analysis

def is_mac(rel: Path):
    return any(part.lower() in MAC_DIRS for part in rel.parts)


def read_text(p: Path):
    b = p.read_bytes()
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return b.decode("utf-16", "replace").replace("\r", "")
    if b[:3] == b"\xef\xbb\xbf":
        b = b[3:]
    lines = []
    for raw in b.split(b"\n"):
        try:
            lines.append(raw.decode("utf-8"))
        except UnicodeDecodeError:
            lines.append(raw.decode("cp1251", "replace"))
    return "\n".join(lines).replace("\r", "")


def find_instructions(root: Path):
    """Похожие на инструкцию файлы, лучшие первыми."""
    return [p for _, p in instruction_candidates(root)]


def instruction_candidates(root: Path):
    """[(оценка, путь)] по убыванию оценки; при равенстве — лежащие ближе к корню."""
    good = re.compile(r"install|установ|инсталл|инструк|readme|read|how|setup|guide|manual", re.I)
    bad = re.compile(r"licen|лиценз|notice|changelog|eula|credits|third", re.I)
    # txt внутри самого плагина (CEP-панели, встроенные библиотеки) — не инструкция по установке
    bundles = {m.parent.parent for m in root.rglob("manifest.xml") if m.parent.name.lower() == "csxs"}
    found = []
    for p in root.rglob("*"):
        if not p.is_file() or p.suffix.lower() not in (".txt", ".md", ".nfo"):
            continue
        rel = p.relative_to(root)
        if is_mac(rel) or bad.search(p.stem):
            continue
        if any(b in p.parents for b in bundles) or any(
                d.lower() in ("site-packages", "node_modules") or d.lower().endswith(".dist-info")
                for d in rel.parts[:-1]):
            continue
        score = 3 if good.search(p.stem) else 0
        if p.suffix.lower() == ".md" and not score:
            continue
        text = read_text(p)
        if ABS_RE.search(text) or AE_REL_RE.search(text) or VERB_RE.search(text):
            score += 2
        # .nfo часто лишь подпись релиза — берём его, только если txt-инструкции нет
        if score and p.suffix.lower() == ".nfo":
            score -= 1
        if score:
            found.append((score, -len(rel.parts), p))
    found.sort(key=lambda t: (t[0], t[1]), reverse=True)
    return [(score, p) for score, _, p in found]


def choose_instructions(root: Path):
    """Все равноценные лучшие инструкции (например, Win\\AE\\Install.txt и Win\\OFX\\Install.txt),
    без повторов по тексту. Возвращает (выбранные, остальные найденные)."""
    cands = instruction_candidates(root)
    if not cands:
        return [], []
    best = cands[0][0]
    chosen, seen = [], set()
    for score, p in cands:
        text = read_text(p).strip()
        if score == best and text not in seen:
            seen.add(text)
            chosen.append(p)
    chosen.sort(key=lambda p: (instruction_host(p, root) == "ofx", len(p.parts), str(p).lower()))
    return chosen, [p for _, p in cands if p not in chosen]


def instruction_host(instr: Path, root: Path):
    """'ofx', если инструкция для OFX-версии плагина (лежит в папке OFX/Resolve/…
    или ведёт в ...\\OFX\\...), иначе 'ae'."""
    if any(part.lower() in OFX_FOLDER_NAMES for part in instr.relative_to(root).parts[:-1]):
        return "ofx"
    return "ofx" if OFX_TEXT_RE.search(read_text(instr)) else "ae"


def collect_items(root: Path):
    items = []
    for p in root.rglob("*"):
        rel = p.relative_to(root)
        if is_mac(rel) or len(p.name) < 3:
            continue
        if p.is_file() and p.suffix.lower() in JUNK_EXT:
            continue
        if p.is_dir() and p.name.lower() in PLATFORM_DIRS:
            continue
        items.append(p)
    return items


def split_steps(text: str):
    lines = [l.rstrip() for l in text.split("\n") if not SPAM_RE.search(l)]
    steps, cur, num, expected = [], [], None, 1  # num=None — вступление до первого номера
    started = False
    for line in lines:
        m = STEP_RE.match(line)
        # нумерация бывает и с нуля: «0. install Maxon App»
        if m and (int(m.group(1)) == expected or (not started and int(m.group(1)) == 0)):
            n = int(m.group(1))
            steps.append((num, cur))
            cur, num, expected, started = [line], n, n + 1, True
        else:
            cur.append(line)
    steps.append((num, cur))
    result = []
    for n, ls in steps:
        t = "\n".join(ls).strip()
        if t:
            result.append(Step(n, t))
    return result


def clean_path(raw: str):
    s = PATH_CUT_RE.split(raw, 1)[0]
    # хвосты разметки и кавычек: **C:\...\MediaCore**, 'C:\...', «...»
    s = s.rstrip(" .:\\/`'\"*«»“”’")
    return s


def make_dest(p: str):
    parts = [c for c in re.split(r"[\\/]+", p) if c]
    for i, c in enumerate(parts):
        if c.lower().startswith("adobe after effects"):
            rest = [x for x in parts[i + 1:] if x not in (".", "..")]
            if not rest or rest[0].lower() != "support files":
                rest = ["Support Files"] + rest
            return Dest("ae", "\\".join(rest))
    if re.match(r"^[A-Za-z]:", p) or p.startswith("%"):
        if len(parts) < 2:
            return None
        return Dest("abs", os.path.expandvars(p).replace("/", "\\"))
    low = p.lower()
    if low.startswith("support files"):
        return Dest("ae", "\\".join(parts))
    if "program files" in low:
        return Dest("abs", "C:\\" + "\\".join(re.split(r"[\\/]+", p[low.index("program files"):])))
    return None


def find_paths(text: str):
    """Ищет пути назначения (Windows) в тексте шага. Возвращает [(start, end, Dest)]."""
    res, off = [], 0
    for line in text.split("\n"):
        line_start, off = off, off + len(line) + 1
        body, base = line, line_start
        m = LABEL_RE.match(line)
        if m:
            if m.group(1).lower().startswith(("mac", "osx")):
                continue
            body, base = line[m.end():], line_start + m.end()
        if re.search(r"/Applications|/Library|~/|^\s*Applications[\\/]", body):
            continue
        m = ABS_RE.search(body)
        if m:
            raw = m.group(0)
        else:
            m = AE_REL_RE.search(body)
            if not m or not re.search(r"[\\/]", body[m.start():]):
                continue
            raw = body[m.start():]
        cleaned = clean_path(raw)
        dest = make_dest(cleaned)
        if dest:
            res.append((base + m.start(), base + m.start() + len(cleaned), dest))
    return res


def find_mentions(text: str, items, masks):
    chars = list(text.lower())
    for s, e in masks:
        chars[s:e] = " " * (e - s)
    low = "".join(chars)
    hits = {}

    def scan(name, item):
        pat = r"(?<![\w.\\/-])" + re.escape(name.lower()) + r"(?![\w-]|\.\w)"
        m = re.search(pat, low)
        if m and (item not in hits or m.start() < hits[item]):
            hits[item] = m.start()

    for it in items:
        scan(it.name, it)
    if not hits:  # "copy the ScaleUp plug-in" — имя без расширения
        for it in items:
            if it.is_file() and it.suffix.lower() in PLUGIN_EXT | INSTALLER_EXT and len(it.stem) >= 4:
                scan(it.stem, it)
    # одноимённые — берём самый неглубокий; вложенные в найденную папку — выкидываем
    by_name = {}
    for it in hits:
        key = it.name.lower()
        if key not in by_name or len(it.parts) < len(by_name[key].parts):
            by_name[key] = it
    chosen = set(by_name.values())
    chosen = {it for it in chosen if not any(o != it and o in it.parents for o in chosen)}
    return sorted(((hits[it], it) for it in chosen), key=lambda t: t[0])


def is_cep_folder(p: Path):
    return p.is_dir() and (p / "CSXS" / "manifest.xml").exists()


def is_ofx_item(p: Path):
    """OFX-плагин: папка *.ofx.bundle или файл *.ofx."""
    name = p.name.lower()
    return name.endswith(".ofx.bundle") or (p.is_file() and name.endswith(".ofx"))


def item_host(p: Path):
    return "ofx" if is_ofx_item(p) else "ae"


def default_dest(item: Path):
    ext = item.suffix.lower() if item.is_file() else ""
    if is_ofx_item(item):
        return Dest("abs", OFX_DIR, guessed=True)
    if is_cep_folder(item) or ext == ".zxp":
        return Dest("abs", CEP_EXT, guessed=True)
    if ext in (".jsx", ".jsxbin"):
        return Dest("ae", r"Support Files\Scripts\ScriptUI Panels", guessed=True)
    if ext == ".ffx":
        return Dest("ae", r"Support Files\Presets", guessed=True)
    if ext in (".aex", ".prm", ".blaceplugin") or (item.is_dir() and any(item.rglob("*.aex"))):
        return Dest("abs", MEDIACORE, guessed=True)
    return None


def action_kind(item: Path):
    ext = item.suffix.lower() if item.is_file() else ""
    if ext in INSTALLER_EXT:
        return "run"
    if ext == ".reg":
        return "reg"
    if ext == ".zxp":
        return "zxp"
    return "copy"


def auto_payload(root: Path, items):
    bundles = [it for it in items if is_cep_folder(it) or (it.is_dir() and is_ofx_item(it))]
    files = [it for it in items if it.is_file() and (it.suffix.lower() in PLUGIN_EXT or is_ofx_item(it))
             and not any(b in it.parents for b in bundles)]
    return bundles + files


def analyze(archive: Path, root: Path):
    """Строит план установки для уже распакованного в root архива."""
    chosen, others = choose_instructions(root)
    items = collect_items(root)
    if archive == root and (is_cep_folder(root) or is_ofx_item(root)):
        items.insert(0, root)
    plan = Plan(archive, root, chosen[0] if chosen else None, [], instructions=chosen)
    if others:
        plan.warnings.append("есть и другие текстовые файлы, они не используются: "
                             + ", ".join(str(p.relative_to(root)) for p in others))
    used = set()

    for instr in chosen:
        plan.steps += _instruction_steps(instr, root, items, used, plan)

    if not plan.actions:
        payload = auto_payload(root, items)
        if plan.instruction:
            plan.warnings.append("в инструкции не нашлось понятных действий — ставлю по типу файлов")
        else:
            plan.warnings.append("инструкция не найдена — ставлю по типу файлов")
        for host in HOSTS:
            step = Step(None, "", host=host)
            for it in payload:
                d = default_dest(it)
                if d and item_host(it) == host:
                    step.actions.append(Action(action_kind(it), it, d))
            if step.actions:
                plan.steps.append(step)
        # без инструкции установщик сами не запускаем — только сообщаем, что он есть
        for it in unmentioned_installers(items, payload):
            plan.warnings.append(f"найден установщик «{it.relative_to(root)}» — инструкции к нему нет; "
                                 "если это установщик плагина, запустите его вручную («Открыть папку»)")
    return plan


def _instruction_steps(instr: Path, root: Path, items, used, plan):
    """Шаги одной инструкции. Файлы ищутся сначала рядом с ней (Win\\AE\\… для AE-инструкции,
    Win\\OFX\\… для OFX), а если там не нашлось — во всём архиве."""
    host = instruction_host(instr, root)
    scope = [it for it in items if instr.parent in it.parents]
    steps = split_steps(read_text(instr))
    numbered = any(s.num is not None for s in steps)
    for step in steps:
        step.host, step.source = host, instr
        paths = find_paths(step.text)
        masks = [(s, e) for s, e, _ in paths]
        mentions = find_mentions(step.text, scope, masks)
        if not mentions and len(scope) != len(items):
            mentions = find_mentions(step.text, items, masks)
        has_verb = bool(VERB_RE.search(step.text))
        for pos, it in mentions:
            kind = action_kind(it)
            if kind == "run":
                if not has_verb or UNINSTALL_RE.search(it.name):
                    continue
                step.actions.append(Action("run", it))
            elif kind == "reg":
                step.actions.append(Action("reg", it))
            else:
                after = [d for s, _, d in paths if s > pos]
                before = [d for s, _, d in paths if s < pos]
                dest = after[0] if after else (before[-1] if before else None)
                if dest is None:
                    # «run install-as-admin on Mac» — это не для Windows
                    if not has_verb or it in used or "mac" in step.text[pos:pos + len(it.name) + 12].lower():
                        continue
                    dest = default_dest(it)
                    if dest is None:
                        plan.warnings.append(f"не понял, куда копировать «{it.name}» — пропускаю")
                        continue
                step.actions.append(Action(kind, it, dest))
            used.add(it)
        # «скопируйте плагин в C:\...» без имени файла — берём сам плагин (из папки этой инструкции)
        if not mentions and paths and has_verb:
            for it in auto_payload(root, scope or items):
                if it not in used:
                    step.actions.append(Action(action_kind(it), it, paths[0][2]))
                    used.add(it)
    if numbered:  # вводный текст до «1.» без действий — просто заголовок
        steps = [s for s in steps if s.num is not None or s.actions]
    return steps


def unmentioned_installers(items, payload, limit=5):
    """.exe/.msi из архива, кроме деинсталляторов и файлов внутри самих плагинов (CEP-панели и т.п.)."""
    bundles = [p for p in payload if p.is_dir()]
    found = [it for it in items
             if it.is_file() and it.suffix.lower() in INSTALLER_EXT and not UNINSTALL_RE.search(it.name)
             and not any(b in it.parents for b in bundles)]
    found.sort(key=lambda p: (len(p.parts), p.name.lower()))  # сначала лежащие ближе к корню
    return found[:limit]


def action_verb(a: Action):
    if a.kind == "run":
        return "запустить установщик"
    if a.kind == "reg":
        return "импортировать в реестр"
    if a.kind == "zxp":
        return "распаковать ZXP"
    return "скопировать папку" if a.item.is_dir() else "скопировать"


def action_targets(a: Action, ae_roots):
    """Куда попадёт copy/zxp: [(папка, файл_уже_есть, папка_не_похожа_на_Adobe, папки_ещё_нет)].
    «Папки ещё нет» показывается в плане: так видно и опечатку в пути из инструкции."""
    if not a.dest:
        return []
    return [(t, a.kind == "copy" and (t / a.item.name).exists(),
             a.dest.kind == "abs" and not any(k in str(t).lower() for k in ("adobe", "ofx")),
             not t.exists())
            for t in a.dest.resolve(ae_roots)]


def ofx_hosts_installed():
    """Есть ли на компьютере OFX-программы (по общей папке OFX-плагинов)."""
    return Path(OFX_DIR).is_dir()


def remaining_manual(plan: Plan):
    """Ручные шаги после последнего автоматического."""
    tail = []
    for step in reversed(plan.steps):
        if step.actions:
            break
        if step.text:
            tail.insert(0, step.text)
    return tail


# ---------------------------------------------------------------- environment

def ae_install_root(folder: Path) -> Path | None:
    """Принимает папку установки After Effects или её подпапку Support Files."""
    try:
        if (folder / "Support Files" / "AfterFX.exe").is_file():
            return folder
        if folder.name.lower() == "support files" and (folder / "AfterFX.exe").is_file():
            return folder.parent
    except OSError:
        return None
    return None


def find_ae_installs():
    base = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Adobe"
    folders = list(base.glob("Adobe After Effects*"))
    folders += _registry_dirs(r"SOFTWARE\Adobe\After Effects", ("InstallPath",), subkeys=True)
    folders += _registry_dirs(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\AfterFX.exe", ("", "Path"))
    roots = {root for folder in folders if folder.is_absolute() and (root := ae_install_root(folder))}
    return sorted(roots, key=lambda p: (p.name.casefold(), str(p).casefold()))


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def ae_running():
    r = subprocess.run(["tasklist", "/FI", "IMAGENAME eq AfterFX.exe", "/NH"],
                       capture_output=True, text=True, errors="replace", creationflags=NO_WINDOW)
    return "afterfx.exe" in r.stdout.lower()


def sandboxed(p: Path, sandbox):
    """В режиме песочницы C:\\X\\Y превращается в <sandbox>\\C\\X\\Y."""
    if not sandbox:
        return p
    drive = p.drive.rstrip(":") or "_"
    return Path(sandbox) / drive / Path(*p.parts[1:])


def set_log_file(path: Path):
    global LOG_FILE
    LOG_FILE = Path(path)
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)


def log(line):
    try:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S}  {line}\n")
    except OSError:
        pass


# ---------------------------------------------------------------- execution

class Outcome(str, Enum):
    PLANNED = "planned"
    PREPARED = "prepared"
    APPLIED = "applied"
    NO_CHANGE = "no_change"
    SKIPPED = "skipped"
    FAILED = "failed"
    CANCELLED = "cancelled"
    REBOOT_PENDING = "reboot_pending"
    NEEDS_REVIEW = "needs_review"


@dataclass(frozen=True)
class StepResult:
    step: int                     # zero-based plan step and action, not instruction numbering
    action: int | None
    kind: str
    status: Outcome
    reason: str
    target: str | None = None     # only where the action had a known filesystem target
    code: int | None = None

    @property
    def requires_continuation(self) -> bool:
        return (self.status in (Outcome.FAILED, Outcome.CANCELLED)
                or (self.status == Outcome.NEEDS_REVIEW and self.reason == "unpack_interrupted"))


@dataclass(frozen=True)
class RunResult:
    steps: tuple[StepResult, ...] = ()
    stopped: bool = False
    sandbox: bool = False

    @property
    def status(self) -> str:
        states = {s.status for s in self.steps}
        verified = {Outcome.APPLIED, Outcome.NO_CHANGE}
        if Outcome.APPLIED in states and states - verified:
            return "partial"
        for state in (Outcome.FAILED, Outcome.CANCELLED, Outcome.REBOOT_PENDING,
                      Outcome.NEEDS_REVIEW, Outcome.SKIPPED, Outcome.PREPARED, Outcome.PLANNED,
                      Outcome.APPLIED, Outcome.NO_CHANGE):
            if state in states:
                return state.value
        return Outcome.NO_CHANGE.value

    @property
    def succeeded(self) -> bool:
        return bool(self.steps) and all(s.status in (Outcome.APPLIED, Outcome.NO_CHANGE) for s in self.steps)

    def to_dict(self) -> dict:
        return {"status": self.status, "steps": [{**vars(s), "status": s.status.value} for s in self.steps],
                "stopped": self.stopped, "sandbox": self.sandbox}

    @classmethod
    def from_dict(cls, data) -> "RunResult":
        def invalid():
            raise ValueError("Некорректная структура результата установки")
        if (not isinstance(data, dict) or set(data) != {"status", "steps", "stopped", "sandbox"}
                or type(data["stopped"]) is not bool or type(data["sandbox"]) is not bool
                or not isinstance(data["steps"], list) or not isinstance(data["status"], str)):
            invalid()
        steps = []
        for row in data["steps"]:
            if (not isinstance(row, dict) or set(row) != {"step", "action", "kind", "status", "reason", "target", "code"}
                    or type(row["step"]) is not int or not isinstance(row["kind"], str)
                    or not isinstance(row["reason"], str) or not isinstance(row["status"], str)
                    or row["action"] is not None and type(row["action"]) is not int
                    or row["target"] is not None and not isinstance(row["target"], str)
                    or row["code"] is not None and type(row["code"]) is not int):
                invalid()
            steps.append(StepResult(**{**row, "status": Outcome(row["status"])}))
        result = cls(tuple(steps), data["stopped"], data["sandbox"])
        if data["status"] != result.status:
            invalid()
        return result

    @classmethod
    def from_worker_dict(cls, data, plan: Plan, roots, sandbox) -> "RunResult":
        result = cls.from_dict(data)
        def check(condition):
            if not condition:
                raise ValueError("Итог worker не соответствует плану установки")
        check(result.sandbox == bool(sandbox))
        fallback = StepResult(-1, None, "worker", Outcome.NEEDS_REVIEW, "worker_exception")
        if result.steps == (fallback,):
            check(result.stopped)
            return result

        missing = not roots and any(a.dest and a.dest.kind == "ae" for a in plan.actions)
        pos = 0
        stopped_rest = last_blocking = False
        for i, step in enumerate(plan.steps):
            actions = step.actions or ([None] if step.text else [])
            for j, action in enumerate(actions):
                kind = action.kind if action else "manual"
                action_idx = j if action else None
                check(pos < len(result.steps))
                first = result.steps[pos]
                ident = (i, action_idx, kind)
                check((first.step, first.action, first.kind) == ident)
                if missing:
                    absent = action and action.dest and action.dest.kind == "ae"
                    expected = (Outcome.FAILED, "no_ae_target") if absent else (Outcome.SKIPPED, "blocked_no_ae_target")
                    check((first.status, first.reason) == expected and first.target is None and first.code is None)
                    pos += 1
                    continue
                if first.reason == "stopped_before_action":
                    check(result.stopped and (last_blocking or stopped_rest) and
                          first == StepResult(*ident, Outcome.SKIPPED, "stopped_before_action"))
                    pos += 1
                    stopped_rest = True
                    continue
                check(not stopped_rest)
                if kind in ("copy", "zxp") and action.dest:
                    dests = [sandboxed(d, sandbox) for d in action.dest.resolve(roots)]
                else:
                    dests = []
                last_blocking = False
                for dest in dests or [None]:
                    check(pos < len(result.steps))
                    s = result.steps[pos]
                    pos += 1
                    check((s.step, s.action, s.kind) == ident)
                    last_blocking |= s.requires_continuation
                    if s.reason == "invalid_action":
                        check(not dests and kind not in ("run","reg","manual") and
                              s == StepResult(*ident, Outcome.FAILED, "invalid_action"))
                    elif kind == "manual":
                        later = any(next_step.actions for next_step in plan.steps[i+1:])
                        check(s == StepResult(*ident, Outcome.NEEDS_REVIEW,
                                              "manual_acknowledged" if later else "manual_outstanding"))
                    elif kind in ("run","reg"):
                        if sandbox:
                            check(s == StepResult(*ident, Outcome.SKIPPED, "sandbox_external"))
                        elif s.reason == "process_start_failed":
                            check(s == StepResult(*ident, Outcome.FAILED, "process_start_failed"))
                        else:
                            check(s.target is None and type(s.code) is int)
                            state, reason = _process_status(kind == "run" and action.item.suffix.lower() == ".msi", s.code)
                            check((s.status, s.reason) == (state, reason))
                    else:
                        check(s.code is None and dest is not None and s.target)
                        target = Path(s.target)
                        if kind == "copy":
                            check(target == dest / action.item.name)
                        elif kind == "zxp":
                            check(target == dest or target.parent == dest and _bundle_component(target.name))
                        else:
                            check(False)
                        if s.status == Outcome.APPLIED:
                            check(target != dest and s.reason == ("copied_to_sandbox" if sandbox else "copied"))
                        elif s.status == Outcome.NEEDS_REVIEW:
                            check(kind == "zxp" and target != dest and s.reason == "unpack_interrupted")
                        else:
                            check(s.status == Outcome.FAILED and (s.reason in ("access_denied","destination_error")
                                  or kind=="zxp" and target==dest and s.reason=="invalid_zxp_manifest"))
        check(pos == len(result.steps) and (not result.stopped or missing or stopped_rest or last_blocking))
        check(not missing or result.stopped)
        return result


def _process_status(is_msi, code):
    if is_msi and code in (3010, 1641):
        return Outcome.REBOOT_PENDING, "msi_reboot"
    if is_msi and code == 1602:
        return Outcome.CANCELLED, "msi_cancelled"
    if code != 0:
        return Outcome.FAILED, "process_failed"
    return Outcome.NEEDS_REVIEW, "external_unverified"


RESULT_LABEL = {"applied": "Установлен", "no_change": "Без изменений",
                "partial": "Частично выполнено", "failed": "Ошибка", "skipped": "Пропущено",
                "cancelled": "Отменено", "reboot_pending": "Ожидает перезагрузки",
                "needs_review": "Требуется проверка", "planned": "План", "prepared": "Подготовлено"}


def describe_result(result: RunResult) -> str:
    if result.sandbox and result.status == "applied":
        return "Скопировано в песочницу"
    label = RESULT_LABEL[result.status]
    return f"{label} (песочница)" if result.sandbox else label


class InvalidZxp(ValueError):
    pass


def _bundle_component(name):
    # CEP bundle identity is a single portable component, never a filesystem path.
    return (isinstance(name, str) and len(name) <= 160 and not Path(name).is_reserved()
            and re.fullmatch(r"[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*", name) is not None)


def _zxp_target(z, destination):
    manifest_name = "CSXS/manifest.xml"
    matches = [info for info in z.infolist() if info.filename == manifest_name]
    if len(matches) != 1 or not 0 < matches[0].file_size <= 1024 * 1024:
        raise InvalidZxp("Манифест CEP отсутствует или недопустим")
    try:
        manifest = ElementTree.fromstring(z.read(matches[0]))
    except (ElementTree.ParseError, UnicodeError, LookupError) as error:
        raise InvalidZxp("Не удалось прочитать XML-манифест CEP") from error
    bundle = manifest.get("ExtensionBundleId")
    if (manifest.tag.rsplit("}", 1)[-1] != "ExtensionManifest" or not _bundle_component(bundle)
            or not manifest.get("Version") or not manifest.get("ExtensionBundleVersion")
            or not any(_bundle_component(ext.get("Id"))
                       for ext in manifest.findall("./{*}ExtensionList/{*}Extension"))):
        raise InvalidZxp("Неполный манифест или недопустимый ID пакета CEP")
    target = destination / bundle
    allowed = destination.resolve()
    if target.resolve() != allowed / bundle:
        raise InvalidZxp("Назначение пакета CEP не соответствует корневому каталогу")
    return target


def run_action_result(a: Action, plan: Plan, ui, ae_roots, sandbox=None, *, step=0, action=0, receipt_fixture=None):
    """Report each destination independently. User continuation is the caller's decision."""
    if receipt_fixture is not None:
        from .mutations import checked
        return checked(receipt_fixture, sandbox).apply_action(plan, a, step, action)
    name = a.item.name if a.item == plan.root else a.item.relative_to(plan.root)

    def result(status, reason, target=None, code=None):
        return StepResult(step, action, a.kind, status, reason, str(target) if target else None, code)

    if a.kind in ("run", "reg") and sandbox:
        ui.info(f"[sandbox] пропущено: {a.kind} {name}")
        return (result(Outcome.SKIPPED, "sandbox_external"),)
    if a.kind in ("run", "reg"):
        try:
            if a.kind == "run":
                ui.warn(f"Запускаю установщик {a.item.name} — жду завершения…")
                msi = a.item.suffix.lower() == ".msi"
                cmd = ["msiexec", "/i", str(a.item)] if msi else [str(a.item)]
                r = subprocess.run(cmd, cwd=a.item.parent)
                log(f"{plan.archive.name}: запуск {a.item.name} (код {r.returncode})")
            else:
                r = subprocess.run(["reg", "import", str(a.item)], capture_output=True, text=True,
                                   errors="replace", creationflags=NO_WINDOW)
                log(f"{plan.archive.name}: reg import {a.item.name} (код {r.returncode})")
        except OSError as e:
            ui.error(f"{name}: {e}")
            return (result(Outcome.FAILED, "process_start_failed"),)
        state, reason = _process_status(a.kind == "run" and a.item.suffix.lower() == ".msi", r.returncode)
        if state == Outcome.FAILED:
            ui.error(f"{name}: процесс завершился с кодом {r.returncode}")
        elif state == Outcome.REBOOT_PENDING:
            ui.warn(f"MSI требует перезагрузку (код {r.returncode})")
        elif state == Outcome.CANCELLED:
            ui.warn("Установка отменена в окне MSI")
        else:
            ui.info(f"{name}: процесс завершился. Фактические изменения не проверены.")
        return (result(state, reason, code=r.returncode),)

    targets = a.dest.resolve(ae_roots) if a.dest and a.kind in ("copy", "zxp") else []
    if not targets:
        reason = "no_ae_target" if a.dest and a.dest.kind == "ae" else "invalid_action"
        ui.error("Нет выбранной папки After Effects" if reason == "no_ae_target" else "Нет цели для действия")
        return (result(Outcome.FAILED, reason),)
    results = []
    for d in targets:
        d = sandboxed(d, sandbox)
        target = None if a.kind == "zxp" else d / a.item.name
        started_unpacking = False
        try:
            if a.kind == "zxp":
                with zipfile.ZipFile(a.item) as z:
                    target = _zxp_target(z, d)
                    # Verify the identity before creating even the destination directory.
                    d.mkdir(parents=True, exist_ok=True)
                    started_unpacking = True
                    z.extractall(target)
            else:
                d.mkdir(parents=True, exist_ok=True)
                if a.item.is_dir():
                    shutil.copytree(a.item, target, dirs_exist_ok=True)
                else:
                    shutil.copy2(a.item, target)
        except InvalidZxp as e:
            ui.error(f"{name}: {e}")
            results.append(result(Outcome.FAILED, "invalid_zxp_manifest", d))
        except (OSError, RuntimeError, zipfile.BadZipFile, UnicodeError, ValueError) as e:
            ui.error(f"{name}: {e}")
            # An interrupted extraction may have produced some files; never claim either success or absence.
            if started_unpacking:
                results.append(result(Outcome.NEEDS_REVIEW, "unpack_interrupted", target))
            else:
                results.append(result(Outcome.FAILED, "access_denied" if isinstance(e, PermissionError)
                                      else "destination_error", target or d))
        else:
            ui.ok(f"{name} → {target}")
            log(f"{plan.archive.name}: {name} -> {target}")
            results.append(result(Outcome.APPLIED, "copied_to_sandbox" if sandbox else "copied", target))
    return tuple(results)


def run_action(a: Action, plan: Plan, ui, ae_roots, sandbox=None):
    """Compatibility bool for callers interested only in fully applied actions."""
    return RunResult(run_action_result(a, plan, ui, ae_roots, sandbox)).succeeded


def execute_result(plan: Plan, ui, ae_roots, sandbox=None, *, receipt_fixture=None) -> RunResult:
    if receipt_fixture is not None:
        from .mutations import checked
        return checked(receipt_fixture, sandbox).execute(plan, ui, ae_roots)
    results = []
    if not ae_roots and any(a.dest and a.dest.kind == "ae" for a in plan.actions):
        ui.error("Выбранная версия After Effects не найдена. Установка не начата.")
        for i, step in enumerate(plan.steps):
            for j, a in enumerate(step.actions):
                missing = a.dest is not None and a.dest.kind == "ae"
                results.append(StepResult(i, j, a.kind, Outcome.FAILED if missing else Outcome.SKIPPED,
                                          "no_ae_target" if missing else "blocked_no_ae_target"))
            if step.text and not step.actions:
                results.append(StepResult(i, None, "manual", Outcome.SKIPPED, "blocked_no_ae_target"))
        return RunResult(tuple(results), True, bool(sandbox))
    stopped = False
    for i, step in enumerate(plan.steps):
        if stopped:
            for j, a in enumerate(step.actions):
                results.append(StepResult(i, j, a.kind, Outcome.SKIPPED, "stopped_before_action"))
            if step.text and not step.actions:
                results.append(StepResult(i, None, "manual", Outcome.SKIPPED, "stopped_before_action"))
            continue
        if step.text:
            ui.step(step.text)
        if not step.actions and step.text:
            later = any(s.actions for s in plan.steps[i + 1:])
            if later:
                ui.manual(step.text)
            results.append(StepResult(i, None, "manual", Outcome.NEEDS_REVIEW,
                                      "manual_acknowledged" if later else "manual_outstanding"))
        for j, a in enumerate(step.actions):
            if stopped:
                results.append(StepResult(i, j, a.kind, Outcome.SKIPPED, "stopped_before_action"))
                continue
            handled = run_action_result(a, plan, ui, ae_roots, sandbox, step=i, action=j)
            results.extend(handled)
            if any(s.requires_continuation for s in handled):
                stopped = not ui.ask("Шаг не выполнен. Продолжить установку?", default=False)
    if not stopped:
        tail = remaining_manual(plan)
        if tail:
            ui.remaining(tail)
    return RunResult(tuple(results), stopped, bool(sandbox))


def execute(plan: Plan, ui, ae_roots, sandbox=None):
    """Compatibility API. New callers should retain the complete execute_result."""
    return execute_result(plan, ui, ae_roots, sandbox).succeeded
