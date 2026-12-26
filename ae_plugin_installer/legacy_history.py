"""PI-05: historical text observations only; no receipt, owner, action or live DB.

Explicit fixture/local files only. Revalidate the completed prefix on append,
parse only the suffix; bounds are deliberate and never silently truncate.
No file named in a log is ever looked up or opened. A match means only that
the current inventory snapshot lists that exact spelling, not the same bytes.
"""
from __future__ import annotations

from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import hashlib
import hmac
import io
import os
from pathlib import Path, PureWindowsPath
import re
import sqlite3
import stat

from . import inventory
from .inventory import InventorySnapshot, _TYPES
from .receipts import Scope


class LegacyError(ValueError):
    """Safe diagnostic, never containing row text or user paths."""


class SourceSlot(str, Enum):
    SOURCE = "beside_source"
    EXE = "beside_exe"


@dataclass(frozen=True)
class ImportSummary:
    added: int
    generation: int
    pending_tail: bool
    diagnostic: str | None = None


@dataclass(frozen=True)
class InventoryLink:
    revision: str
    index: int  # display link, valid ONLY for this snapshot


@dataclass(frozen=True)
class HistoryRow:
    source: SourceSlot
    generation: int
    line_no: int
    time_local: str | None
    status: str
    target_token: str | None
    link: InventoryLink | None
    possible_copy: bool


_APP = 0x50494C48
_MAX_BYTES = 4 * 1024 * 1024
_MAX_ROWS = 16384
_MAX_LINE = 8192
_FILE_EXTS = {ext for exts in _TYPES.values() for ext in exts}
_SPECIAL = re.compile(r'(?:CON|NUL|AUX|PRN|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])(?:\..*)?', re.I)
_STAMP = re.compile(r'([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})  (.+)')
# App also accepts a dropped directory as archive; the relative member and target
# must still match the old writer's shape. Never interpret launcher/registry text.
_OPAQUE = re.compile(r'(?:reg(?:\s|$)|запуск(?:\s|$)|run(?:\s|$)|start(?:\s|$)|cmd(?:\.exe)?(?:\s|$)|powershell(?:\.exe)?(?:\s|$))', re.I)
_SCHEME = (
    "CREATE TABLE meta(scope TEXT NOT NULL,sid TEXT,key BLOB NOT NULL)",
    "CREATE TABLE generations(slot TEXT NOT NULL,g INTEGER NOT NULL,identity BLOB NOT NULL,"
    "end INTEGER NOT NULL,signature BLOB NOT NULL,last_line INTEGER NOT NULL,PRIMARY KEY(slot,g))",
    "CREATE TABLE observations(slot TEXT NOT NULL,g INTEGER NOT NULL,n INTEGER NOT NULL,"
    "stamp TEXT,reason TEXT NOT NULL,token BLOB,signature BLOB NOT NULL,"
    "PRIMARY KEY(slot,g,n),FOREIGN KEY(slot,g) REFERENCES generations(slot,g))",
    "CREATE INDEX possible_copies ON observations(signature)",
    "CREATE TABLE targets(token BLOB PRIMARY KEY,ext TEXT NOT NULL)",
    "CREATE TABLE ancestors(token BLOB NOT NULL REFERENCES targets,root BLOB NOT NULL,"
    "scripts_excluded INTEGER NOT NULL,PRIMARY KEY(token,root))",
)


def _opaque(k, tag, data):
    return hmac.digest(k, tag + b"\0" + data, "sha256")


def _safe_name(part):
    return (0 < len(part) <= 255 and part not in {".",".."}
            and part[-1] not in " ." and not _SPECIAL.fullmatch(part)
            and all(ord(c) >= 32 and ord(c) != 127 and c not in '<>:"/\\|?*' for c in part))


def _parts(text):
    """Lexical only; do not normalize '..', devices, shares or case away."""
    if len(text) > 4096:
        return None
    text = text.replace("/", "\\")
    if not re.match(r"^[A-Za-z]:\\", text):
        return None
    parts = text[3:].split("\\")
    if not (1 <= len(parts) <= 32 and all(_safe_name(x) for x in parts)):
        return None
    return [text[:2], *parts]


def _path_token(key, parts):
    return _opaque(key,b"path", "\\".join(parts).encode("utf-8"))


def _parse(raw):
    if len(raw) > _MAX_LINE:
        return None,"line_too_long",None
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        return None,"invalid_encoding",None
    m = _STAMP.fullmatch(text)
    if not m:
        return None,"malformed",None
    stamp, body = m.groups()
    try:
        datetime.strptime(stamp,"%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None,"invalid_time",None
    archive, sep, rest = body.partition(": ")
    if not sep or not _safe_name(archive):
        return None,"malformed",None
    if _OPAQUE.match(rest):
        return stamp,"opaque",None
    if rest.count(" -> ") != 1:
        return stamp,"unrecognized",None
    member, dest = rest.split(" -> ")
    parts = _parts(dest)
    rel = member.replace("/", "\\").split("\\")
    if not parts or len(rel)>32 or not all(_safe_name(x) for x in rel):
        return stamp,"invalid_copy_path",None
    if rel[-1] != parts[-1] and not (rel[-1].casefold().endswith(".zxp")
                                     and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}",parts[-1])):
        return stamp,"unrecognized",None
    return stamp,"copy_reported",parts


def _plain(path, *, directory=False):
    # Only called for caller-selected source/sidecar, never for a destination in TXT.
    try:
        st = path.lstat()
    except OSError:
        raise LegacyError("fixture path unavailable") from None
    if (stat.S_ISLNK(st.st_mode) or getattr(st,"st_file_attributes",0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))):
        raise LegacyError("expected ordinary local fixture path")
    return st


def _parent_chain(p):
    try:
        inventory._absolute(p)  # checks QueryDosDevice locally, BEFORE any filesystem probe
    except (ValueError,OSError):
        raise LegacyError("unverified local fixture path") from None
    if os.name == "nt" and _parts(str(p)) is None:
        raise LegacyError("invalid fixture path")
    for parent in reversed(p.parents):
        _plain(parent,directory=True)


def _file_id(st):
    if not stat.S_ISREG(st.st_mode) or not st.st_dev or not st.st_ino:
        raise LegacyError("unverified ordinary-file identity")
    return st.st_dev, st.st_ino


class LegacyHistory:
    @classmethod
    def open_fixture(cls, path, scope):
        if not isinstance(scope,Scope):
            raise TypeError("expected Scope")
        p = Path(path)
        if p.suffix.casefold() != ".sqlite":
            raise LegacyError("dedicated .sqlite fixture database required")
        _parent_chain(p)
        # Keep the file identity pinned while SQLite has the database open.
        # The Windows CRT guard denies delete sharing; before/after identity
        # checks additionally reject substitution through an ancestor.
        try:
            try:
                p.lstat()  # do not follow a final link, even for an existence test
            except FileNotFoundError:
                try:
                    with p.open("xb"):
                        pass
                except FileExistsError:
                    pass
            expected = _plain(p)
            if expected.st_nlink != 1:
                raise LegacyError("sidecar cannot be a shared file")
            guard = p.open("rb")
        except OSError:
            raise LegacyError("cannot open local sidecar guard") from None
        try:
            pinned = _file_id(os.fstat(guard.fileno()))
            if _file_id(expected) != pinned:
                raise LegacyError("sidecar identity changed")
            conn = sqlite3.connect(p,isolation_level=None,timeout=.2)
        except BaseException:
            guard.close()
            raise
        try:
            store = cls()
            store._db, store.scope, store._guard, store._identity = conn, scope, guard, pinned
            if _file_id(_plain(p)) != pinned:
                raise LegacyError("sidecar identity changed during open")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA trusted_schema=OFF")
            with store._transaction():
                app = conn.execute("PRAGMA application_id").fetchone()[0]
                version = conn.execute("PRAGMA user_version").fetchone()[0]
                if app == version == 0 and not conn.execute("SELECT 1 FROM sqlite_master").fetchone():
                    for sql in _SCHEME:
                        conn.execute(sql)
                    conn.execute("INSERT INTO meta VALUES(?,?,?)",(scope.kind,scope.sid,os.urandom(32)))
                    conn.execute(f"PRAGMA application_id={_APP}")
                    conn.execute("PRAGMA user_version=1")
                elif (app,version) != (_APP,1):
                    raise LegacyError("foreign or unsupported historical database")
                meta = conn.execute("SELECT scope,sid,key FROM meta").fetchall()
                if (len(meta)!=1 or meta[0][:2]!=(scope.kind,scope.sid)
                        or type(meta[0][2]) is not bytes or len(meta[0][2])!=32):
                    raise LegacyError("historical scope mismatch")
                store._key = meta[0][2]
            return store
        except sqlite3.DatabaseError:
            conn.close()
            guard.close()
            raise LegacyError("invalid or unavailable historical database") from None
        except BaseException:
            conn.close()
            guard.close()
            raise

    def __enter__(self): return self
    def __exit__(self,*exc): self.close()
    def close(self):
        try:
            self._db.close()
        finally:
            self._guard.close()

    @contextmanager
    def _transaction(self):
        c = self._db
        c.execute("BEGIN IMMEDIATE")
        try:
            yield
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise

    def import_from(self, root, slot):
        """Explicit pair of configured, known legacy locations. No traversal/discovery."""
        slot = SourceSlot(slot)
        base = Path(root)
        p = base / ("dist/install_log.txt" if slot is SourceSlot.EXE else "install_log.txt")
        _parent_chain(p)
        known = _plain(p)
        try:
            f = p.open("rb")
        except OSError:
            raise LegacyError("legacy source unavailable") from None
        with f:
            handle = os.fstat(f.fileno())
            if not known.st_ino or (known.st_dev,known.st_ino)!=(handle.st_dev,handle.st_ino):
                raise LegacyError("legacy source replaced")
            return self.import_log(slot,f)

    def _cursor(self,slot):
        return self._db.execute("SELECT g,identity,end,signature,last_line FROM generations "
                                "WHERE slot=? ORDER BY g DESC LIMIT 1",(slot.value,)).fetchone()

    def import_log(self,slot,stream):
        """Import a caller-selected, already opened read-only binary regular file."""
        slot = SourceSlot(slot)
        if type(stream) is io.BytesIO:
            # Explicit inert fixture bytes, never alias a file even if the
            # caller copied its content. One synthetic lineage per slot.
            cursor = self._cursor(slot)
            with stream.getbuffer() as view:
                if view.nbytes > _MAX_BYTES:
                    raise LegacyError("unsupported historical fixture size")
                raw = bytes(view)
            identity = _opaque(self._key,b"synthetic",slot.value.encode())
        else:
            if (type(stream) not in (io.BufferedReader,io.FileIO)
                    or (type(stream) is io.BufferedReader and type(stream.raw) is not io.FileIO)
                    or not isinstance(stream.name,(str,Path))):
                raise LegacyError("named read-only binary local file required")
            path = Path(stream.name)
            _parent_chain(path)
            known = _file_id(_plain(path))
            before = os.fstat(stream.fileno())
            source_file = _file_id(before)
            if known!=source_file or source_file==self._identity:
                raise LegacyError("source must be distinct from the database and remain at its local path")
            if stream.writable() or not stream.seekable() or before.st_size>_MAX_BYTES:
                raise LegacyError("unsupported historical stream or size")
            cursor = self._cursor(slot)
            stream.seek(0)
            raw = stream.read(_MAX_BYTES+1)
            after = os.fstat(stream.fileno())
            if len(raw)!=before.st_size or (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):
                raise LegacyError("legacy source changed while reading")
            identity = _opaque(self._key,b"file",f"{before.st_dev}:{before.st_ino}:{getattr(before, 'st_birthtime_ns', 0)}".encode())
        end = raw.rfind(b"\n")+1
        # Hash the existing prefix once, then extend the same HMAC over new rows.
        mac = hmac.new(self._key,b"prefix\0",hashlib.sha256)
        g, at, n = 1,0,0
        same = False
        if cursor:
            g,old_id,old_end,old_sig,old_n = cursor
            if identity != old_id:
                # A previously retired physical file/fixture is not a fresh
                # rotation. Even a new tail on it cannot reactivate a stale
                # writer. Report ambiguity rather than dropping evidence on
                # the floor or silently manufacturing a new installation.
                retired = self._db.execute("SELECT g,end,signature FROM generations WHERE "
                                           "slot=? AND identity=? ORDER BY g DESC LIMIT 1",
                                           (slot.value,identity)).fetchone()
                if retired is not None:
                    prior_g,prior_end,prior_sig = retired
                    prefix = mac.copy()
                    prefix.update(raw[:prior_end])
                    exact_prefix = end >= prior_end and hmac.compare_digest(prefix.digest(),prior_sig)
                    reason = ("stale_source" if exact_prefix and end == prior_end
                              else "retired_source_changed")
                    return ImportSummary(0,prior_g,end!=len(raw),reason)
            if identity==old_id and end>=old_end:
                mac.update(raw[:old_end])
                if hmac.compare_digest(mac.digest(),old_sig):
                    same,at,n = True,old_end,old_n
            if not same:
                g += 1
                mac = hmac.new(self._key,b"prefix\0",hashlib.sha256)
        if n + raw.count(b"\n",at,end)>_MAX_ROWS:
            raise LegacyError("historical source exceeds line budget")
        with self._transaction():
            if self._cursor(slot)!=cursor:
                raise LegacyError("historical source advanced; retry")
            if not same:
                self._db.execute("INSERT INTO generations VALUES(?,?,?,?,?,?)",
                                 (slot.value,g,identity,0,mac.digest(),0))
            added = 0
            while at<end:
                stop = raw.index(b"\n",at,end)+1
                row = raw[at:stop]
                text = row[:-1].removesuffix(b"\r")
                if at==0:
                    text = text.removeprefix(b"\xef\xbb\xbf")
                stamp, reason, parts = _parse(text)
                token = self._record_target(parts) if parts is not None else None
                mac.update(row)
                n += 1
                self._db.execute("INSERT INTO observations VALUES(?,?,?,?,?,?,?)",
                                 (slot.value,g,n,stamp,reason,token,mac.digest()))
                at = stop
                added += 1
            self._db.execute("UPDATE generations SET end=?,signature=?,last_line=? WHERE slot=? AND g=?",
                             (end,mac.digest(),n,slot.value,g))
        return ImportSummary(added,g,end!=len(raw))

    def _record_target(self,parts):
        token = _path_token(self._key,parts)
        ext = PureWindowsPath(parts[-1]).suffix.lower()
        inserted = self._db.execute("INSERT OR IGNORE INTO targets VALUES(?,?)",
                                    (token,ext if ext in _FILE_EXTS else "")).rowcount
        if inserted:
            # No original paths, filenames or archives in this database. Each
            # ancestor fingerprint is only a lookup key for trusted scan roots.
            self._db.executemany("INSERT INTO ancestors VALUES(?,?,?)",
                                 ((token,_path_token(self._key,parts[:i]),
                                   int(parts[i].casefold() in {"scriptui panels","startup"} and i<len(parts)-1))
                                  for i in range(2,len(parts))))
        return token

    def history(self,snapshot):
        if not isinstance(snapshot,InventorySnapshot):
            raise TypeError("expected InventorySnapshot")
        def allowed(root):
            return (root.sid is None and root.kind!="cep_user"
                    or self.scope.kind=="user" and self.scope.sid==root.sid)
        locations, roots = defaultdict(list), defaultdict(list)
        for i,e in enumerate(snapshot.entries):
            if allowed(e.root) and e.physical_presence=="present":
                parts = _parts(str(e.location))
                if parts:
                    locations[_path_token(self._key,parts)].append(i)
        for report in snapshot.root_reports:
            parts = _parts(str(report.root.path))
            if allowed(report.root) and parts:
                roots[_path_token(self._key,parts)].append(report)
        coverage = defaultdict(set)
        for token,rootkey,excluded,ext in self._db.execute(
                "SELECT a.token,a.root,a.scripts_excluded,t.ext FROM ancestors a JOIN targets t ON t.token=a.token"):
            for report in roots.get(rootkey,()):
                if ext in _TYPES.get(report.root.kind,()) and not (excluded and report.root.kind=="scripts"):
                    coverage[token].add(report.status)
        out = []
        for slot,g,n,stamp,reason,token,dup in self._db.execute(
                "SELECT slot,g,n,stamp,reason,token, signature IN (SELECT signature FROM observations "
                "GROUP BY signature HAVING COUNT(*)>1) FROM observations ORDER BY rowid"):
            link = None
            if reason=="copy_reported":
                ids = locations.get(token,())
                if len(ids)==1:
                    reason = "matched_by_path"
                    link = InventoryLink(snapshot.revision,ids[0])
                elif ids:
                    reason = "ambiguous"
                elif not coverage[token]:
                    reason = "not_covered"
                elif snapshot.cancelled or coverage[token]!={"scanned"}:
                    reason = "unknown_partial"
                else:
                    reason = "not_observed"
            out.append(HistoryRow(SourceSlot(slot),g,n,stamp,reason,
                                  token.hex() if token else None,link,bool(dup)))
        return tuple(out)

