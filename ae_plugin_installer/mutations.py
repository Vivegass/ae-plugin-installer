"""PI-03 fixture-only adapter. This is NOT a Windows filesystem/privilege gate.

Only the fixture allocator makes workspaces. Logical destination names are never opened
or written as OS paths. The private volume stores regular immutable files on disk and
publishes their logical names with a transaction comparing parent and object generations.
The simulated namespace lets tests interrupt publication without racing a live directory.
No CLI flag, worker packet, environment variable or database can enable this adapter.
"""
from contextlib import contextmanager, closing
from dataclasses import asdict, dataclass
from pathlib import Path, PureWindowsPath
import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import tempfile
import uuid
import zipfile

from . import core
from .receipts import BackupBinding, BackupRef, Busy, Conflict, FileProof, FileTarget, ReceiptError, ReceiptStore, Scope

_MAX_LEAF = 16 * 1024 * 1024
_MAX_TOTAL = 64 * 1024 * 1024
_MAX_ENTRIES = 2048
_SID = "S-1-5-21-42"
_TOKEN = object()


class BackupIntegrity(Conflict):
    """Physical copy, source generation or original receipt no longer agrees."""


class FixtureCrash(BaseException):
    """Test-only process interruption; never turned into an ordinary result."""


def _require(ok, reason):
    if not ok:
        raise Conflict(reason)


def _uid():
    return uuid.uuid4().hex


def _node(path, *, directory=False):
    info = path.lstat()
    _require(not stat.S_ISLNK(info.st_mode) and not (getattr(info, "st_file_attributes", 0)
             & stat.FILE_ATTRIBUTE_REPARSE_POINT), "non-plain fixture object")
    _require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
             "unsupported fixture object type or link count")
    return info


def _file_id(f):
    if os.name != "nt":
        s = os.fstat(f.fileno())
        _require(bool(s.st_ino), "file identity unavailable")
        return f"{s.st_dev:x}:{s.st_ino:x}"
    # Read the identity of the opened fixture artifact, not an absolute path/mtime.
    import ctypes
    import msvcrt
    from ctypes import wintypes
    class FileIdInfo(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_uint64), ("id", ctypes.c_ubyte * 16)]
    info = FileIdInfo()
    get = ctypes.WinDLL("kernel32", use_last_error=True).GetFileInformationByHandleEx
    get.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    get.restype = wintypes.BOOL
    if not get(msvcrt.get_osfhandle(f.fileno()), 18, ctypes.byref(info), ctypes.sizeof(info)):
        raise OSError(ctypes.get_last_error(), "fixture file identity unavailable")
    _require(any(info.id), "empty physical identity")
    return f"{info.volume:x}:{bytes(info.id).hex()}"


def _relative(name):
    # Validation only. FileTarget's case hint is diagnostic, never implicit ownership.
    t = FileTarget("fixture", name)
    parts = t.relative.split("/")
    _require(all(not PureWindowsPath(p).is_reserved() for p in parts) and len(parts) <= 48,
             "invalid logical component")
    return t.relative


def _read_plain(path):
    before = _node(path)
    _require(before.st_size <= _MAX_LEAF, "oversized fixture leaf")
    with path.open("rb") as f:
        identity = _file_id(f)
        data = f.read(_MAX_LEAF + 1)
    after = _node(path)
    _require(len(data) == before.st_size == after.st_size and os.path.samestat(before, after)
             and before.st_mtime_ns == after.st_mtime_ns, "fixture object changed during read")
    return data, FileProof(hashlib.sha256(data).hexdigest(), len(data), identity)


@dataclass(frozen=True)
class Leaf:
    target: FileTarget
    data: bytes


@dataclass(frozen=True)
class State:
    chain: tuple
    oid: str | None
    proof: FileProof | None


class FixtureWorkspace:
    def __init__(self):
        self._temp = tempfile.TemporaryDirectory(prefix="pi03-volume-")
        self._base = Path(self._temp.name)
        self.sources = self._base / "sources"
        self._vault = self._base / "objects"
        self._labels = self._base / "virtual-roots"
        for d in (self.sources, self._vault, self._labels):
            d.mkdir()
        self._grants = {}
        # Separate from both data stores: a single uncommitted writer transaction
        # fences the executor against recovery until BOTH publication and finalization
        # finish. SQLite's OS file locks are released by close and by process death.
        with closing(sqlite3.connect(self._base/"fixture-session-lock.sqlite3")) as fence:
            fence.execute("CREATE TABLE fixture_fence(marker INTEGER)")
            fence.commit()
        with self._volume() as c:
            c.executescript("""
            CREATE TABLE nodes(root TEXT, rel TEXT, hint TEXT UNIQUE, oid TEXT NOT NULL,
                               directory INTEGER NOT NULL, PRIMARY KEY(root,rel));
            CREATE TABLE backup_objects(oid TEXT PRIMARY KEY, digest TEXT NOT NULL, size INTEGER NOT NULL,
                                        identity TEXT NOT NULL, run_id TEXT NOT NULL, step_id TEXT NOT NULL,
                                        resource_key TEXT NOT NULL, source_identity TEXT NOT NULL);
            CREATE TABLE intents(step_id TEXT PRIMARY KEY, run_id TEXT, root TEXT, rel TEXT,
                                 chain TEXT NOT NULL, original_oid TEXT, expected_oid TEXT, postchain TEXT);
            """)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._temp.cleanup()

    @contextmanager
    def _volume(self):
        with closing(sqlite3.connect(self._base/"fixture-volume.sqlite3", isolation_level=None)) as c:
            c.execute("PRAGMA synchronous=FULL")
            yield c

    def _claim_session(self):
        lock = self._base / "fixture-session-lock.sqlite3"
        _node(lock)
        fence = sqlite3.connect(lock.as_uri()+"?mode=rw", uri=True, isolation_level=None, timeout=0)
        try:
            fence.execute("BEGIN IMMEDIATE")
            fence.execute("SELECT marker FROM fixture_fence LIMIT 0")
        except sqlite3.OperationalError as exc:
            fence.close()
            if (getattr(exc, "sqlite_errorcode", None) in (getattr(sqlite3,"SQLITE_LOCKED",6),getattr(sqlite3,"SQLITE_BUSY",5))
                    or "database is locked" in str(exc).lower()):
                raise Busy("active fixture executor or reconciliation; no steps changed") from exc
            raise
        except BaseException:
            fence.close()
            raise
        return fence

    def _ledger(self):
        return ReceiptStore.open_fixture(self._base/"fixture-receipts.sqlite3", Scope("user", _SID))

    def root(self, root_id):
        FileTarget(root_id, "validate")
        _relative(root_id)
        _require(not PureWindowsPath(root_id).is_reserved(), "invalid fixture root")
        p = self._labels / root_id
        for k,v in self._grants.items():
            _require(k == root_id or v != p, "ambiguous root alias")
        self._grants[root_id] = p
        with self._volume() as c:
            c.execute("INSERT OR IGNORE INTO nodes VALUES(?,?,?,?,1)",(root_id,"",root_id+":",_uid()))
        return p

    def _grant(self, directory):
        matches = [(k, directory.relative_to(p)) for k,p in self._grants.items() if directory.is_relative_to(p)]
        _require(len(matches)==1, "no unique fixture destination grant")
        k, rel = matches[0]
        return k, "" if not rel.parts else _relative(rel.as_posix()) + "/"

    def _put(self, data):
        _require(isinstance(data,bytes) and len(data)<=_MAX_LEAF, "invalid fixture payload")
        _node(self._vault, directory=True)
        _require(shutil.disk_usage(self._vault).free >= len(data) + 4096, "not enough fixture space")
        oid = _uid()
        with (self._vault/oid).open("xb") as out:
            out.write(data); out.flush(); os.fsync(out.fileno())
        reread, proof = self._object(oid)
        _require(reread==data, "fixture object read-back failed")
        return oid, proof

    def _object(self, oid):
        _require(isinstance(oid,str) and re.fullmatch(r"[a-f0-9]{32}",oid), "invalid fixture object identifier")
        _node(self._vault, directory=True)
        return _read_plain(self._vault/oid)

    def _state(self, c, t):
        _require(t.root_id in self._grants, "unknown fixture root")
        relative = _relative(t.relative)
        parts = relative.split("/")
        chain=[]
        for i in range(len(parts)+1):
            name = "/".join(parts[:i])
            hint = FileTarget(t.root_id,name).case_hint if name else t.root_id+":"
            row = c.execute("SELECT root,rel,oid,directory FROM nodes WHERE hint=?",(hint,)).fetchone()
            if row:
                _require(row[:2]==(t.root_id,name), "ambiguous existing fixture name")
            if i < len(parts):
                _require(not row or row[3], "non-directory ancestor")
                chain.append(row[2] if row else None)
            else:
                _require(not row or not row[3], "target is a directory")
                oid = row[2] if row else None
        _require(chain[0] is not None, "missing root binding")
        if oid:
            _require(c.execute("SELECT COUNT(*) FROM nodes WHERE directory=0 AND oid=?",(oid,)).fetchone()[0]==1,
                     "fixture file has multiple logical names")
        return State(tuple(chain), oid, self._object(oid)[1] if oid else None)

    def _publish(self,t,old,oid,*,step=None):
        with self._volume() as c:
            c.execute("BEGIN IMMEDIATE")
            now = self._state(c,t)
            _require(now==old, "fixture generation changed")
            _require(self._object(oid)[1] is not None, "missing staged fixture artifact")
            for i in range(1,len(old.chain)):
                if old.chain[i] is None:
                    name="/".join(t.relative.split("/")[:i])
                    c.execute("INSERT INTO nodes VALUES(?,?,?,?,1)",(t.root_id,name,FileTarget(t.root_id,name).case_hint,_uid()))
            c.execute("INSERT INTO nodes VALUES(?,?,?,?,0) ON CONFLICT(root,rel) DO UPDATE SET oid=excluded.oid",
                      (t.root_id,t.relative,t.case_hint,oid))
            if step is not None:
                updated=c.execute("UPDATE intents SET postchain=? WHERE step_id=? AND root=? AND rel=? AND expected_oid=? AND postchain IS NULL",
                                  (json.dumps(self._state(c,t).chain),step,t.root_id,t.relative,oid)).rowcount
                _require(updated==1,"missing fixture publication witness")
            c.commit()

    def seed(self,t,data):
        oid,_=self._put(data)
        with self._volume() as c:
            before=self._state(c,t)
        self._publish(t,before,oid)

    def read(self,t):
        with self._volume() as c:
            state=self._state(c,t)
        return self._object(state.oid)[0] if state.oid else None

    def rotate_parent(self,t):
        """Simulate an external parent-generation conflict inside this private volume."""
        par=t.relative.rpartition("/")[0]
        with self._volume() as c:
            _require(c.execute("UPDATE nodes SET oid=? WHERE root=? AND rel=? AND directory=1",
                               (_uid(),t.root_id,par)).rowcount==1, "unknown parent")

    def backup(self,oid):
        data, proof=self._object(oid)
        with self._volume() as c:
            expected=c.execute("SELECT digest,size,identity FROM backup_objects WHERE oid=?",(oid,)).fetchone()
        _require(expected==(proof.sha256,proof.size,proof.identity),"backup generation mismatch")
        return data

    def resource(self,t):
        with self._ledger() as db: return db.resource(t)

    def pending(self):
        with self._ledger() as db: return db.pending()

    def orphan_backups(self):
        with self._ledger() as db: return db.orphan_backups()

    def session(self,run_id,instance_id,*,hook=None):
        return FixtureSession(_TOKEN,self,run_id,instance_id,hook)

def _names(index, root, name, directory):
    """Reject ambiguous parent spelling, repeated files and file/directory conflicts."""
    parts = _relative(name).split("/")
    for i in range(1, len(parts)+1):
        t=FileTarget(root,"/".join(parts[:i]))
        isdir = directory or i < len(parts)
        prev = index.get(t.case_hint)
        _require(prev is None or (isdir and prev == (t.relative,True)), "ambiguous manifest name")
        index[t.case_hint] = (t.relative,isdir)
        _require(len(index)<=_MAX_ENTRIES, "fixture manifest has too many entries")


def _input_check(w, path):
    _require(isinstance(path,Path) and path.is_absolute() and path.is_relative_to(w.sources), "ungranted source")
    rel = path.relative_to(w.sources)
    _node(w.sources,directory=True)
    if rel.parts:
        _relative(rel.as_posix())
    for i in range(1,len(rel.parts)):
        _node(w.sources.joinpath(*rel.parts[:i]),directory=True)


def _members(w, a):
    _input_check(w,a.item)
    index={}; entries=[]; total=0; count=0
    def add(name,directory,data=None):
        nonlocal total,count
        count+=1
        _require(count<=_MAX_ENTRIES, "too many fixture members")
        _names(index,"input",name,directory)
        if not directory:
            total+=len(data)
            _require(total<=_MAX_TOTAL, "fixture input exceeds batch limit")
            entries.append((name,data))
    if a.kind=="copy":
        def visit(p,name):
            info=p.lstat()
            if stat.S_ISDIR(info.st_mode):
                _node(p,directory=True); add(name,True)
                for child in sorted(p.iterdir(),key=lambda q:q.name):
                    visit(child,name+"/"+child.name)
            else:
                add(name,False,_read_plain(p)[0])
        visit(a.item,a.item.name)
    else:
        import io
        data,_=_read_plain(a.item)
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos=z.infolist()
            _require(len(infos)<=_MAX_ENTRIES and sum(i.file_size for i in infos)<=_MAX_TOTAL,
                     "ZXP exceeds fixture limits")
            explicit=set()
            for i in infos:
                member=i.filename.removesuffix("/")
                _require(member not in explicit,"duplicate ZXP member")
                explicit.add(member)
                mode=stat.S_IFMT(i.external_attr >> 16)
                _require(i.orig_filename==i.filename and "\\" not in i.filename and
                         mode in (0,stat.S_IFDIR,stat.S_IFREG) and (mode==0 or (mode==stat.S_IFDIR)==i.is_dir())
                         and not i.flag_bits&1 and not i.external_attr & stat.FILE_ATTRIBUTE_REPARSE_POINT
                         and 0<=i.file_size<=_MAX_LEAF, "unsupported ZXP member")
                _names(index,"zip",i.filename.removesuffix("/"),i.is_dir())
            bundle=core._zxp_target(z,w._labels).name
            for i in infos:
                name=bundle+"/"+i.filename.removesuffix("/")
                if i.is_dir(): add(name,True)
                else:
                    with z.open(i) as src: chunk=src.read(i.file_size+1)
                    _require(len(chunk)==i.file_size,"truncated ZXP member")
                    add(name,False,chunk)
    return entries


class FixtureSession:
    def __init__(self,token,w,rid,instance,hook):
        if token is not _TOKEN or type(w) is not FixtureWorkspace:
            raise TypeError("use a local FixtureWorkspace")
        self.w,self.rid,self.instance=w,rid,instance
        self.hook=hook or (lambda phase,target:None)
        self.db=self.plan=None
        self.used=False

    def __enter__(self):
        _require(not self.used and self.db is None,"session is single-use")
        self._fence=self.w._claim_session()
        try:
            self.db=self.w._ledger()
            self.fresh=self.db.begin_run(self.rid,self.instance,self.instance,"install",_SID)
        except BaseException:
            try:
                if self.db is not None: self.db.close()
            finally:
                self.db=None
                self._fence.close()
            raise
        return self

    def __exit__(self,*exc):
        self.used=True; self.plan=None
        try: self.db.close()
        finally:
            self.db=None
            self._fence.close()  # last: the other session may now reconcile

    def _manifest(self,plan,roots):
        bound={}; names={}; count=total=0
        _input_check(self.w,plan.root)
        for i,s in enumerate(plan.steps):
            for j,a in enumerate(s.actions):
                if a.kind not in ("copy","zxp"):
                    _require(a.kind in ("run","reg"),"unsupported fixture action")
                    continue
                _require(a.dest is not None and a.dest.kind in ("ae","abs"),"invalid destination")
                if a.dest.kind=="ae":
                    _relative(a.dest.path)
                    _require(all(r in self.w._grants.values() for r in roots), "unregistered or overlapping root")
                targets=a.dest.resolve(roots)
                _require(bool(targets),"no authorized fixture root")
                grants=[self.w._grant(d) for d in targets]
                _require(len(set(grants))==len(grants),"overlapping destination aliases")
                _require(a.item.is_relative_to(plan.root),"source is outside plan root")
                rows=_members(self.w,a)
                leaves=[]
                for root,prefix in grants:
                    for rel,data in rows:
                        name=prefix+rel
                        _names(names,root,name,False)
                        leaves.append(Leaf(FileTarget(root,name),data))
                        count+=1; total+=len(data)
                        _require(count<=_MAX_ENTRIES and total<=_MAX_TOTAL,"fixture plan too large")
                bound[i,j]=tuple(leaves)
        return bound

    def _step_id(self,i,j,t):
        raw=json.dumps([self.rid,i,j,t.root_id,t.relative],ensure_ascii=False,separators=(",",":")).encode()
        return hashlib.sha256(raw).hexdigest()

    def _register_intent(self,step,target,before,oid):
        with self.w._volume() as c:
            c.execute("INSERT INTO intents(step_id,run_id,root,rel,chain,original_oid,expected_oid) VALUES(?,?,?,?,?,?,?)",
                      (step,self.rid,target.root_id,target.relative,json.dumps(before.chain),before.oid,oid))

    def _bound_backup(self,t,original,oid,*,run=None,step=None):
        """Reverify archive-independent bytes, physical ID and precise historic binding.

        Fixture-only PI-02 coupling: _require_before_backup is a read-only validator.
        A future native service needs a public validated-backup API, not this adapter.
        """
        try:
            with self.w._volume() as c:
                meta=c.execute("SELECT digest,size,identity,run_id,step_id,resource_key,source_identity "
                               "FROM backup_objects WHERE oid=?",(oid,)).fetchone()
            _require(original is not None and meta and meta[5:]==(t.key,original.identity),
                     "backup is not bound to this exact original file")
            physical=self.w._object(oid)[1]
            _require(meta[:3]==(physical.sha256,physical.size,physical.identity)
                     and meta[:2]==(original.sha256,original.size),"backup object is unreadable or damaged")
            rid,sid=meta[3:5]
            if run is not None:
                _require((rid,sid)==(run,step),"backup is not bound to this exact pending step")
            else:
                history=self.db.history()
                _require(any(e["event_type"]=="prepare" and e["subject"]==sid
                             and e["data"]=={"run_id":rid,"operation":"replace"} for e in history)
                         and any(e["event_type"]=="finalize" and e["subject"]==sid
                                 and e["data"]["status"]=="applied" for e in history)
                         and any(e["event_type"]=="finish" and e["subject"]==rid for e in history),
                         "baseline lacks an applied original replacement")
            self.db._require_before_backup({"id":rid}, {"id":sid,"key":t.key,"operation":"replace",
                                                        "before":asdict(original),"backup_id":oid})
        except (OSError,ValueError,TypeError,KeyError,ReceiptError,sqlite3.Error) as exc:
            raise BackupIntegrity("original backup is not independently verified") from exc

    def _baseline(self,t,resource):
        if resource and resource["baseline"] is not None:
            self._bound_backup(t,resource["baseline"],resource["baseline_backup_id"])
        elif resource and resource["baseline_backup_id"] is not None:
            raise BackupIntegrity("unexpected copy for absent baseline")

    def _settle(self,step,t,revision):
        """Observe again for every revision. This routine cannot publish or copy a payload."""
        row=next((r for r in self.db.pending() if r["id"]==step and r["run_id"]==self.rid),None)
        _require(row and row["revision"]==revision,"stale or unknown pending receipt")
        spec=json.loads(row["specification"])
        ok_before=FileProof(**spec["before"]) if spec["before"] is not None else None
        ok_after=FileProof(**spec["expected"]) if spec["expected"] is not None else None
        observed=None; outcome="needs_review"
        try:
            with self.w._volume() as c:
                stored=c.execute("SELECT root,rel,chain,original_oid,expected_oid,postchain FROM intents "
                                 "WHERE step_id=? AND run_id=?",(step,self.rid)).fetchone()
                if stored and stored[:2]==(t.root_id,t.relative):
                    state=self.w._state(c,t)
                    observed=state.proof
                    old_chain=tuple(json.loads(stored[2]))
                    self._baseline(t,self.db.resource(t))
                    if spec["operation"]=="replace":
                        self._bound_backup(t,ok_before,spec["backup_id"],run=self.rid,step=step)
                    if stored[5] and state.chain==tuple(json.loads(stored[5])) and state.oid==stored[4] and observed==ok_after:
                        outcome="applied"
                    elif state.chain==old_chain and state.oid==stored[3] and observed==ok_before and stored[5] is None:
                        outcome="no_change" if spec["operation"]=="observe" else "failed"
        except (OSError,ValueError,ReceiptError,sqlite3.Error): pass
        self.db.finalize_step(step,_uid(),outcome,observed,expected_revision=revision)
        return core.Outcome(outcome)

    def _leaf(self,i,j,leaf):
        t=leaf.target; w=self.w; step=self._step_id(i,j,t)
        prepared=False
        try:
            with w._volume() as c: before=w._state(c,t)
            res=self.db.resource(t)
            if res:
                _require(res["current"]==before.proof,"managed object no longer matches")
                self._baseline(t,res)
            self.hook("before_stage",t)
            digest=hashlib.sha256(leaf.data).hexdigest()
            same=before.proof and (before.proof.sha256,before.proof.size)==(digest,len(leaf.data))
            if same:
                op="observe"; oid,expect=before.oid,before.proof
            else:
                op="replace" if before.oid else "create"
                _require(not res or res["owners"]==(self.instance,),"resource has another owner")
                oid,expect=w._put(leaf.data)
            backup=None
            if op=="replace":
                saved,proof=w._object(before.oid)
                _require(proof==before.proof,"original object changed")
                backup,copied=w._put(saved)
                self.hook("before_backup_verify",t)
                _require(w._object(backup)[1]==copied and (copied.sha256,copied.size)==(proof.sha256,proof.size),
                         "unverified backup")
                with w._volume() as c:
                    c.execute("INSERT INTO backup_objects VALUES(?,?,?,?,?,?,?,?)",
                              (backup,copied.sha256,copied.size,copied.identity,self.rid,step,t.key,proof.identity))
                self.db.register_backup(BackupRef(backup,copied.sha256,copied.size,True),
                    binding=BackupBinding(self.rid,step,t,op,proof))
                self.hook("after_backup_register",t)
            self._register_intent(step,t,before,oid)
            fresh=self.db.prepare_step(self.rid,step,t,op,before.proof,expect,backup_id=backup,
                                       ownership="none" if same else "claim")
            _require(fresh,"durable prepare already exists; reconcile instead")
            prepared=True
            self.hook("after_prepare",t)
            if not same:
                self.hook("before_publish",t)
                self._baseline(t,res)
                if backup:
                    self._bound_backup(t,before.proof,backup,run=self.rid,step=step)
                _require(w._object(oid)[1]==expect,"staging generation changed")
                w._publish(t,before,oid,step=step)
                self.hook("after_publish",t)
            state=self._settle(step,t,0)
            return state,{"applied":"leaf_applied","no_change":"identical_observed",
                          "needs_review":"leaf_needs_review","failed":"leaf_not_applied"}[state.value]
        except (OSError,ValueError,ReceiptError,sqlite3.Error) as exc:
            if not prepared:
                if isinstance(exc,BackupIntegrity):
                    return core.Outcome.NEEDS_REVIEW,"original_backup_unusable"
                return core.Outcome.FAILED,"prepare_blocked"
            # Recover only by observing. Never perform a second mutation after an error.
            try: state=self._settle(step,t,0)
            except (OSError,ValueError,ReceiptError,sqlite3.Error): state=core.Outcome.NEEDS_REVIEW
            return state,"leaf_reconciled" if state!=core.Outcome.NEEDS_REVIEW else "leaf_needs_review"

    def apply_action(self,plan,a,i,j):
        _require(self.db is not None and self.plan is plan and plan.steps[i].actions[j] is a and
                 (i,j) not in self.visited,"unbound or repeated fixture action")
        self.visited.add((i,j))
        if a.kind in ("run","reg"):
            return (core.StepResult(i,j,a.kind,core.Outcome.SKIPPED,"fixture_external"),)
        results=[]
        for leaf in self.bound[i,j]:
            if any(s.status in (core.Outcome.FAILED,core.Outcome.NEEDS_REVIEW) for s in results):
                state,reason=core.Outcome.SKIPPED,"fixture_stopped"
            else:
                state,reason=self._leaf(i,j,leaf)
            results.append(core.StepResult(i,j,a.kind,state,reason,leaf.target.key))
        return tuple(results) or (core.StepResult(i,j,a.kind,core.Outcome.NO_CHANGE,"empty_directory"),)

    def execute(self,plan,ui,roots):
        _require(self.db is not None and not self.used and self.fresh,"session is not fresh; reconcile instead")
        self.used=True; result=[]; stopped=False; self.visited=set()
        try:
            self.bound=self._manifest(plan,roots); self.plan=plan
        except (OSError,ValueError,RuntimeError,zipfile.BadZipFile,sqlite3.Error):
            result.append(core.StepResult(-1,None,"fixture",core.Outcome.FAILED,"invalid_manifest"))
            stopped=True
        else:
            for i,s in enumerate(plan.steps):
                if not s.actions and s.text:
                    result.append(core.StepResult(i,None,"manual",core.Outcome.SKIPPED,"fixture_manual"))
                for j,a in enumerate(s.actions):
                    if stopped:
                        result.append(core.StepResult(i,j,a.kind,core.Outcome.SKIPPED,"fixture_stopped"))
                    else:
                        sub=core.run_action_result(a,plan,ui,roots,step=i,action=j,receipt_fixture=self)
                        result.extend(sub)
                        if any(x.status in (core.Outcome.FAILED,core.Outcome.NEEDS_REVIEW) for x in sub):
                            stopped=True
        finally: self.plan=None
        return self._finish(core.RunResult(tuple(result),stopped,True))

    def _finish(self,report):
        self.db.record_report(self.rid,self.rid,report.to_dict())
        if not any(r["run_id"]==self.rid for r in self.db.pending()):
            self.db.finish_run(self.rid)
        return report

    def reconcile(self):
        _require(self.db is not None and not self.fresh and not self.used,"reopen the interrupted run")
        self.used=True
        result=[]
        for r in self.db.pending():
            if r["run_id"]!=self.rid: continue
            spec=json.loads(r["specification"])
            t=FileTarget(spec["root_id"],spec["relative"])
            try: state=self._settle(r["id"],t,r["revision"])
            except (ReceiptError,OSError,ValueError,sqlite3.Error):
                # A competing reconciliation won. No stale acknowledgement and no republish.
                state=core.Outcome.NEEDS_REVIEW
            result.append(core.StepResult(-1,None,"fixture",state,"reconciled_leaf",t.key))
        # The rest of the plan might not have started when the process died.
        # Never infer that the entire package was installed from the recovered leaves.
        finished = any(e["event_type"]=="finish" and e["subject"]==self.rid for e in self.db.history())
        if not finished and not any(r["run_id"]==self.rid for r in self.db.pending()):
            skipped=core.StepResult(-1,None,"fixture",core.Outcome.SKIPPED,"unconfirmed_remainder")
            report=core.RunResult(tuple(result)+(skipped,),True,True)
            self.db.record_report(self.rid,_uid(),report.to_dict())
            self.db.finish_run(self.rid)
        return tuple(result)


def checked(session,sandbox):
    if type(session) is not FixtureSession or session.db is None or sandbox is not None:
        raise TypeError("expected an in-process fixture session, never a sandbox path or worker value")
    return session
