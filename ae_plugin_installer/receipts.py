"""PI-02 fixture ledger. No plugin, registry, native profile or ACL mutations.

SQLite persists observations supplied by a caller; it does not verify Windows
objects or confer authority. A production worker must authenticate the root,
scope, file identity and backup itself (PI-06/07). No live opening API is wired.
"""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3


class ReceiptError(RuntimeError):
    pass


class Busy(ReceiptError):
    pass


class Conflict(ReceiptError):
    pass


class ForeignStore(ReceiptError):
    pass


class UnsupportedSchema(ReceiptError):
    pass


_APPLICATION_ID = 0x50495243
_SCHEMA_VERSION = 3
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SID = re.compile(r"S-1-(?:[0-9]+-)*[0-9]+\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_PENDING = ("prepared", "needs_review", "reboot_pending")
_TERMINAL = ("applied", "no_change", "skipped", "failed", "cancelled")
_TYPES = ("create", "replace", "remove", "restore", "observe", "link", "unlink")
_INTENTS = ("install", "remove", "restore")
_UNOBSERVED = object()


def _id(value):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError("expected a short opaque identifier")
    return value


def _sid(value):
    if not isinstance(value, str) or len(value) > 128 or not _SID.fullmatch(value):
        raise ValueError("expected a SID")
    return value


def _digest(value, size):
    if not isinstance(value, str) or not _SHA.fullmatch(value):
        raise ValueError("expected lowercase SHA-256")
    if type(size) is not int or not 0 <= size < 2**63:
        raise ValueError("invalid file size")


@dataclass(frozen=True)
class Scope:
    kind: str
    sid: str | None = None

    def __post_init__(self):
        if self.kind == "user":
            _sid(self.sid)
        elif self.kind != "machine" or self.sid is not None:
            raise ValueError("invalid scope")


@dataclass(frozen=True)
class FileTarget:
    root_id: str
    relative: str

    def __post_init__(self):
        _id(self.root_id)
        if not isinstance(self.relative, str) or not 0 < len(self.relative) <= 1024:
            raise ValueError("invalid relative path")
        relative = self.relative.replace("\\", "/")
        invalid = frozenset(':*?"<>|')
        if any(not part or part in (".", "..") or part[-1] in " ."
               or any(c in invalid or ord(c) < 32 for c in part)
               for part in relative.split("/")):
            raise ValueError("target must be scope-relative")
        object.__setattr__(self, "relative", relative)

    @property
    def key(self):
        # Exact normalized spelling is part of the evidence. Never use a case hint as identity.
        return self.root_id + ":" + self.relative

    @property
    def case_hint(self):
        # Single-character mappings only: avoids expansions such as sharp-s to SS.
        # This conservative diagnostic is not a proof of the volume's path semantics.
        def simple(c):
            lower = c.lower()
            lower = lower if len(lower) == 1 else c
            upper = lower.upper()
            return upper if len(upper) == 1 else lower
        return self.root_id + ":" + "".join(simple(c) for c in self.relative)


@dataclass(frozen=True)
class FileProof:
    sha256: str
    size: int
    identity: str | None

    def __post_init__(self):
        _digest(self.sha256, self.size)
        if self.identity is not None and (not isinstance(self.identity, str)
                or not 0 < len(self.identity) <= 128
                or any(ord(c) < 32 for c in self.identity)):
            raise ValueError("invalid physical identity")


@dataclass(frozen=True)
class BackupRef:
    id: str
    sha256: str
    size: int
    verified: bool

    def __post_init__(self):
        _id(self.id)
        _digest(self.sha256, self.size)
        if type(self.verified) is not bool:
            raise ValueError("verified must be a boolean")


@dataclass(frozen=True)
class BackupBinding:
    """Tie an observed copy to an exact pre-mutation step and source generation."""
    run_id: str
    step_id: str
    target: FileTarget
    operation: str
    source: FileProof

    def __post_init__(self):
        _id(self.run_id)
        _id(self.step_id)
        if (not isinstance(self.target, FileTarget) or self.operation not in ("replace", "remove", "restore")
                or not isinstance(self.source, FileProof) or self.source.identity is None):
            raise ValueError("backup binding requires exact target, operation and proved source generation")


_MIGRATIONS = {
    1: (
        """CREATE TABLE store_meta (
           singleton INTEGER PRIMARY KEY CHECK(singleton=1),
           scope TEXT NOT NULL CHECK(scope IN ('user','machine')),
           sid TEXT, CHECK((scope='user')=(sid IS NOT NULL)))""",
        "CREATE TABLE instances (id TEXT PRIMARY KEY NOT NULL, label TEXT NOT NULL)",
        """CREATE TABLE runs (
           id TEXT PRIMARY KEY NOT NULL,
           instance_id TEXT NOT NULL REFERENCES instances(id),
           intent TEXT NOT NULL CHECK(intent IN ('install','remove','restore')),
           actor_sid TEXT NOT NULL, final_status TEXT)""",
        """CREATE TABLE write_slot (
           singleton INTEGER PRIMARY KEY CHECK(singleton=1),
           run_id TEXT NOT NULL UNIQUE REFERENCES runs(id))""",
        """CREATE TABLE backups (
           id TEXT PRIMARY KEY NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL CHECK(size>=0),
           verified INTEGER NOT NULL CHECK(verified IN (0,1)))""",
        """CREATE TABLE steps (
           id TEXT PRIMARY KEY NOT NULL, run_id TEXT NOT NULL REFERENCES runs(id),
           resource_key TEXT NOT NULL, operation TEXT NOT NULL,
           ownership TEXT NOT NULL CHECK(ownership IN ('none','claim','release')),
           status TEXT NOT NULL CHECK(status IN ('prepared','applied','no_change','skipped',
              'failed','cancelled','needs_review','reboot_pending')),
           specification TEXT NOT NULL, observation TEXT,
           backup_id TEXT REFERENCES backups(id), restore_id TEXT REFERENCES backups(id))""",
        """CREATE UNIQUE INDEX one_pending_resource ON steps(resource_key)
           WHERE status IN ('prepared','needs_review','reboot_pending')""",
        "CREATE INDEX steps_by_run ON steps(run_id)",
        """CREATE TABLE resources (
           key TEXT PRIMARY KEY NOT NULL, baseline TEXT NOT NULL, current TEXT NOT NULL,
           baseline_backup_id TEXT REFERENCES backups(id))""",
        """CREATE TABLE owners (
           resource_key TEXT NOT NULL REFERENCES resources(key), instance_id TEXT NOT NULL
           REFERENCES instances(id), step_id TEXT NOT NULL REFERENCES steps(id),
           PRIMARY KEY(resource_key,instance_id))""",
        """CREATE TABLE events (
           sequence INTEGER PRIMARY KEY, event_type TEXT NOT NULL, subject TEXT NOT NULL,
           request_id TEXT NOT NULL, data TEXT NOT NULL, utc TEXT NOT NULL,
           UNIQUE(event_type,subject,request_id))""",
        """CREATE TRIGGER events_no_update BEFORE UPDATE ON events
           BEGIN SELECT RAISE(ABORT,'events are append-only'); END""",
        """CREATE TRIGGER events_no_delete BEFORE DELETE ON events
           BEGIN SELECT RAISE(ABORT,'events are append-only'); END""",
    ),
    2: (
        """CREATE TABLE reports (
           id TEXT PRIMARY KEY NOT NULL, run_id TEXT NOT NULL REFERENCES runs(id),
           sandbox INTEGER NOT NULL CHECK(sandbox IN (0,1)),
           stopped INTEGER NOT NULL CHECK(stopped IN (0,1)), payload TEXT NOT NULL)""",
        """CREATE TABLE report_steps (
           report_id TEXT NOT NULL REFERENCES reports(id), ordinal INTEGER NOT NULL,
           step INTEGER NOT NULL, action INTEGER, kind TEXT NOT NULL, status TEXT NOT NULL,
           reason TEXT NOT NULL, code INTEGER, PRIMARY KEY(report_id,ordinal))""",
    ),
    3: (
        "ALTER TABLE steps ADD COLUMN revision INTEGER NOT NULL DEFAULT 0 CHECK(revision>=0)",
        """CREATE TABLE backup_bindings (
           backup_id TEXT PRIMARY KEY NOT NULL REFERENCES backups(id),
           run_id TEXT NOT NULL REFERENCES runs(id), step_id TEXT NOT NULL,
           resource_key TEXT NOT NULL, operation TEXT NOT NULL
             CHECK(operation IN ('replace','remove','restore')), source TEXT NOT NULL)""",
    ),
}


def _json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _snapshot(value, *, identity_required=False):
    if value is None:
        return None
    if not isinstance(value, FileProof) or (identity_required and value.identity is None):
        raise Conflict("present file requires confirmed state")
    return asdict(value)


def _matches(expected, observed):
    if expected is None or observed is None:
        return expected is observed
    return (observed["sha256"], observed["size"]) == (expected["sha256"], expected["size"]) and (
        expected["identity"] is None or observed["identity"] == expected["identity"])


def _same_content(a, b):
    return a is not None and b is not None and (a["sha256"], a["size"]) == (b["sha256"], b["size"])


class ReceiptStore:
    """An explicitly located fixture store. Paths and scopes do not grant privilege."""
    def __init__(self, connection, scope):
        self._db = connection
        self.scope = scope

    @classmethod
    def open_fixture(cls, path, scope, *, timeout=0.2):
        if not isinstance(scope, Scope):
            raise TypeError("expected Scope")
        p = Path(path)
        if p.is_symlink() or not p.is_absolute():
            raise ValueError("expected an absolute, non-symlink fixture database path")
        c = sqlite3.connect(p, isolation_level=None, timeout=timeout)
        c.row_factory = sqlite3.Row
        store = cls(c, scope)
        try:
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA recursive_triggers=ON")
            c.execute("PRAGMA synchronous=FULL")
            store._initialize()
        except BaseException:
            c.close()
            raise
        return store

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._db.close()

    @contextmanager
    def _write(self):
        c = self._db
        try:
            c.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            busy_codes = (getattr(sqlite3, "SQLITE_BUSY", 5), getattr(sqlite3, "SQLITE_LOCKED", 6))
            if getattr(exc, "sqlite_errorcode", None) in busy_codes or (
                    "database is locked" in str(exc).lower()):
                raise Busy("receipt store writer busy") from exc
            raise
        try:
            yield
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise

    def _initialize(self):
        c = self._db
        with self._write():
            application_id = c.execute("PRAGMA application_id").fetchone()[0]
            version = c.execute("PRAGMA user_version").fetchone()[0]
            new = application_id == 0 and version == 0 and not c.execute(
                "SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            if not new:
                if application_id != _APPLICATION_ID:
                    raise ForeignStore("not a Pi receipt store")
                if not 1 <= version <= _SCHEMA_VERSION:
                    raise UnsupportedSchema("unsupported receipt schema")
                try:
                    meta = c.execute("SELECT scope,sid FROM store_meta WHERE singleton=1").fetchone()
                except sqlite3.DatabaseError as exc:
                    raise ForeignStore("missing or invalid scope metadata") from exc
                if meta is None or tuple(meta) != (self.scope.kind, self.scope.sid):
                    raise ForeignStore("scope or SID mismatch")
            if c.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                raise Conflict("fixture store requires local DELETE journaling")
            # v1/v2 were unreleased fixtures with lossy path keys. Do not silently
            # invent exact identity or backup authority for their historical targets.
            if 1 <= version < 3 and c.execute("SELECT 1 FROM steps LIMIT 1").fetchone():
                raise UnsupportedSchema("old fixture contains lossy path identities; preserve it for audit")
            for v in range(version + 1, _SCHEMA_VERSION + 1):
                for statement in _MIGRATIONS[v]:
                    c.execute(statement)
                if v == 1:
                    c.execute("INSERT INTO store_meta VALUES (1,?,?)", (self.scope.kind, self.scope.sid))
                    c.execute(f"PRAGMA application_id={_APPLICATION_ID}")
                c.execute(f"PRAGMA user_version={v}")
            self._check_projection()

    def _check_projection(self):
        c = self._db
        if c.execute("PRAGMA foreign_key_check").fetchone() or c.execute(
            """SELECT 1 FROM owners o JOIN steps s ON s.id=o.step_id JOIN runs r ON r.id=s.run_id
               WHERE s.status <> 'applied' OR s.ownership <> 'claim'
                OR s.resource_key <> o.resource_key OR r.instance_id <> o.instance_id LIMIT 1"""
        ).fetchone() or c.execute(
            """SELECT 1 FROM resources r WHERE NOT EXISTS
               (SELECT 1 FROM owners o WHERE o.resource_key=r.key) LIMIT 1"""
        ).fetchone() or c.execute(
            """SELECT 1 FROM runs r LEFT JOIN write_slot w ON r.id=w.run_id
               WHERE (r.final_status IS NULL) <> (w.run_id IS NOT NULL) LIMIT 1"""
        ).fetchone() or c.execute(
            """SELECT 1 FROM steps s JOIN runs r ON r.id=s.run_id
               WHERE s.status IN ('prepared','needs_review','reboot_pending')
                 AND r.final_status IS NOT NULL LIMIT 1"""
        ).fetchone():
            raise Conflict("malformed ownership or run projection")
        states = {}
        for row in c.execute("SELECT key,current,baseline,baseline_backup_id FROM resources"):
            try:
                current = FileProof(**json.loads(row["current"]))
                raw_baseline = json.loads(row["baseline"])
                baseline = FileProof(**raw_baseline) if raw_baseline is not None else None
            except (TypeError, ValueError) as exc:
                raise Conflict("malformed managed file proof") from exc
            states[row["key"]] = _snapshot(current, identity_required=True)
            if baseline is not None:
                self._require_backup(row["baseline_backup_id"], _snapshot(baseline, identity_required=True))
            elif row["baseline_backup_id"] is not None:
                raise Conflict("absent baseline cannot refer to a backup")
        for row in c.execute(
            "SELECT o.resource_key,s.observation FROM owners o JOIN steps s ON s.id=o.step_id"
        ):
            try:
                observation = json.loads(row["observation"])
            except (TypeError, ValueError) as exc:
                raise Conflict("malformed owner evidence") from exc
            if states[row["resource_key"]] != observation:
                raise Conflict("owner evidence does not match managed state")
        if self.scope.sid is not None and self._row(
                "SELECT 1 FROM runs WHERE actor_sid<>? LIMIT 1", self.scope.sid):
            raise Conflict("run belongs to a different profile")

    def _row(self, sql, *params):
        return self._db.execute(sql, params).fetchone()

    def _event_replayed(self, event, subject, request, data):
        row = self._row("SELECT data FROM events WHERE event_type=? AND subject=? AND request_id=?",
                        event, subject, request)
        if row is None:
            return False
        if row["data"] != _json(data):
            raise Conflict("idempotency key reused with different evidence")
        return True

    def _event(self, event, subject, request, data):
        self._db.execute("INSERT INTO events(event_type,subject,request_id,data,utc) VALUES (?,?,?,?,?)",
                         (event, subject, request, _json(data), datetime.now(timezone.utc).isoformat()))

    def _active_run(self, run_id):
        run = self._row("SELECT r.* FROM runs r JOIN write_slot w ON r.id=w.run_id WHERE r.id=?", run_id)
        if run is None or run["final_status"] is not None:
            raise Conflict("run is not active")
        return run

    def begin_run(self, run_id, instance_id, label, intent, actor_sid):
        """Return True only for a newly allocated run, not for an idempotent replay."""
        _id(run_id)
        _id(instance_id)
        _sid(actor_sid)
        if not isinstance(label, str) or not label or len(label) > 300 or any(ord(c) < 32 for c in label):
            raise ValueError("invalid display label")
        if intent not in _INTENTS:
            raise ValueError("invalid run intent")
        if self.scope.sid is not None and self.scope.sid != actor_sid:
            raise Conflict("actor SID differs from profile")
        data = {"instance_id": instance_id, "intent": intent, "actor_sid": actor_sid}
        with self._write():
            if self._event_replayed("begin", run_id, "start", data):
                row = self._row("SELECT label FROM instances WHERE id=?", instance_id)
                if row is None or row["label"] != label:
                    raise Conflict("instance label differs on replay")
                return False
            if self._row("SELECT 1 FROM write_slot"):
                raise Busy("a run already owns this scope")
            instance = self._row("SELECT label FROM instances WHERE id=?", instance_id)
            if instance is not None and instance["label"] != label:
                raise Conflict("instance label differs")
            if instance is None:
                self._db.execute("INSERT INTO instances VALUES (?,?)", (instance_id, label))
            self._db.execute("INSERT INTO runs VALUES (?,?,?,?,NULL)", (run_id, instance_id, intent, actor_sid))
            self._db.execute("INSERT INTO write_slot VALUES (1,?)", (run_id,))
            self._event("begin", run_id, "start", data)
        return True

    def register_backup(self, ref, *, binding=None):
        if not isinstance(ref, BackupRef) or (binding is not None and not isinstance(binding, BackupBinding)):
            raise TypeError("expected BackupRef and optional BackupBinding")
        bound = None
        if binding is not None:
            if (ref.sha256, ref.size) != (binding.source.sha256, binding.source.size):
                raise Conflict("copy evidence differs from bound source")
            bound = (binding.run_id, binding.step_id, binding.target.key, binding.operation,
                     _json(_snapshot(binding.source, identity_required=True)))
        with self._write():
            old = self._row("SELECT sha256,size,verified FROM backups WHERE id=?", ref.id)
            values = (ref.sha256, ref.size, int(ref.verified))
            if old is not None:
                prior = self._row("""SELECT run_id,step_id,resource_key,operation,source
                                     FROM backup_bindings WHERE backup_id=?""", ref.id)
                if tuple(old) != values or (tuple(prior) if prior else None) != bound:
                    raise Conflict("backup identifier already bound to different evidence")
                return
            if binding is not None:
                self._active_run(binding.run_id)
            self._db.execute("INSERT INTO backups VALUES (?,?,?,?)", (ref.id, *values))
            if bound is not None:
                self._db.execute("INSERT INTO backup_bindings VALUES (?,?,?,?,?,?)", (ref.id, *bound))
            self._event("backup", ref.id, "register", {"verified": ref.verified, "bound": bound is not None})

    def _require_backup(self, backup_id, state):
        if backup_id is None or state is None:
            raise Conflict("missing required backup evidence")
        backup = self._row("SELECT sha256,size,verified FROM backups WHERE id=?", backup_id)
        if backup is None or tuple(backup) != (state["sha256"], state["size"], 1):
            raise Conflict("backup is missing, unverified or not of the required state")

    def _require_before_backup(self, run, spec):
        self._require_backup(spec["backup_id"], spec["before"])
        row = self._row("""SELECT run_id,step_id,resource_key,operation,source
                           FROM backup_bindings WHERE backup_id=?""", spec["backup_id"])
        if row is None or tuple(row) != (run["id"], spec["id"], spec["key"], spec["operation"],
                                         _json(spec["before"])):
            raise Conflict("before-state backup is not bound to this target, step and generation")

    def _require_restore_origin(self, run, spec):
        self._require_backup(spec["restore_id"], spec["expected"])
        managed_release = spec["ownership"] == "release"
        prior = self._row(
            """SELECT b.*,s.specification,s.rowid AS step_order
               FROM backup_bindings b JOIN steps s ON s.id=b.step_id AND s.run_id=b.run_id
                  AND s.backup_id=b.backup_id AND s.resource_key=b.resource_key AND s.operation=b.operation
               JOIN runs r ON r.id=s.run_id
               WHERE b.backup_id=? AND b.resource_key=? AND (r.instance_id=? OR ?)
                 AND s.status='applied' AND r.final_status IS NOT NULL
                 AND (b.operation='replace' OR (NOT ? AND b.operation='remove'))""",
            spec["restore_id"], spec["key"], run["instance_id"], managed_release, managed_release)
        if prior is None or _json(json.loads(prior["specification"])["before"]) != prior["source"]:
            raise Conflict("restore needs proven historical copy evidence for this target")
        if managed_release:
            # The last legitimate owner need not have installed it originally.
            # The active resource is the continuity proof through links/unlinks.
            resource = self._row("SELECT baseline,baseline_backup_id,current FROM resources WHERE key=?",
                                 spec["key"])
            if (resource is None or self._owners(spec["key"]) != (run["instance_id"],)
                    or resource["baseline_backup_id"] != prior["backup_id"]
                    or resource["baseline"] != prior["source"]
                    or resource["current"] != _json(spec["before"])):
                raise Conflict("managed restore does not match the active owner's continuous baseline")
        elif self._row(
            """SELECT 1 FROM steps WHERE resource_key=? AND rowid>?
               AND operation IN ('create','replace','remove','restore') AND status='applied' LIMIT 1""",
            spec["key"], prior["step_order"]):
            raise Conflict("restore source is superseded by a newer target generation")

    def _check_path_collision(self, spec, observed=None):
        key = spec["key"]
        target = FileTarget(spec["root_id"], spec["relative"])
        proof = observed or spec["before"] or spec["expected"]
        identity = proof["identity"] if proof else None
        candidates = self._db.execute(
            """SELECT key AS resource_key,current AS state,0 AS pending FROM resources
               UNION ALL SELECT resource_key,specification,1 FROM steps
                 WHERE status IN ('prepared','needs_review','reboot_pending')""")
        for row in candidates:
            if row["resource_key"] == key:
                continue
            root_id, _, relative = row["resource_key"].partition(":")
            candidate = json.loads(row["state"])
            if row["pending"]:
                candidate = candidate["before"] or candidate["expected"]
            other_identity = candidate["identity"] if candidate else None
            if identity is not None and identity == other_identity:
                raise Conflict("physical alias requires explicit resolution to a verified target")
            # Physical identity spans roots in this scoped store; case hints do not.
            if root_id == target.root_id and target.case_hint == FileTarget(root_id, relative).case_hint:
                raise Conflict("ambiguous Windows case collision; targets were not merged")

    def _owners(self, key):
        return tuple(row[0] for row in self._db.execute(
            "SELECT instance_id FROM owners WHERE resource_key=? ORDER BY instance_id", (key,)))

    def _check_step(self, run, spec):
        op, ownership = spec["operation"], spec["ownership"]
        before, expected = spec["before"], spec["expected"]
        instance, intent, key = run["instance_id"], run["intent"], spec["key"]
        self._check_path_collision(spec)
        resource = self._row("SELECT * FROM resources WHERE key=?", key)
        owners = self._owners(key)
        if resource is not None and not _matches(json.loads(resource["current"]), before):
            raise Conflict("managed resource state changed")
        if resource is not None and not owners:
            raise Conflict("managed resource has no active owner")

        if op in ("create", "replace"):
            if intent != "install" or ownership != "claim" or expected is None or (
                    op == "create") != (before is None) or _same_content(before, expected):
                raise Conflict("invalid install effect")
            if owners and owners != (instance,):
                raise Conflict("installed target is controlled by a different or shared owner")
        elif op == "link":
            if intent != "install" or ownership != "claim" or not owners or instance in owners:
                raise Conflict("explicit dependency requires a proven existing resource")
        elif op == "unlink":
            if intent != "remove" or ownership != "release" or instance not in owners or len(owners) < 2:
                raise Conflict("unlink is only a shared ownership release")
        elif op == "observe":
            if ownership != "none":
                raise Conflict("observations cannot claim or release ownership")
        elif op == "remove":
            if intent != "remove" or before is None or expected is not None or ownership == "claim":
                raise Conflict("invalid remove effect")
            if ownership == "release" and (owners != (instance,) or resource["baseline"] != "null"):
                raise Conflict("managed replacement needs restore instead of remove")
            if ownership == "none" and owners:
                raise Conflict("discovered removal cannot bypass a managed owner")
        elif op == "restore":
            if expected is None or ownership == "claim" or intent not in ("remove", "restore"):
                raise Conflict("invalid restore effect")
            if ownership == "release":
                if intent != "remove" or owners != (instance,) or (
                        spec["restore_id"] != resource["baseline_backup_id"]) or not _same_content(
                            json.loads(resource["baseline"]), expected):
                    raise Conflict("managed removal must use its exact original backup")
            elif intent != "restore" or owners or before is not None:
                raise Conflict("untracked restore only into an empty unowned target")

        if op in ("link", "unlink", "observe") and before != expected:
            raise Conflict("non-mutating effects must keep exact state")
        if op in ("replace", "remove", "restore") and before is not None:
            self._require_before_backup(run, spec)
        elif spec["backup_id"] is not None:
            raise Conflict("unexpected before-state backup")
        if op == "restore":
            self._require_restore_origin(run, spec)
        elif spec["restore_id"] is not None:
            raise Conflict("restore backup is not applicable")

    def prepare_step(self, run_id, step_id, target, operation, before, expected, *,
                     backup_id=None, restore_id=None, ownership="none"):
        """Return True for a fresh prepare. False means reconcile, never re-execute."""
        _id(run_id)
        _id(step_id)
        if not isinstance(target, FileTarget) or operation not in _TYPES or ownership not in (
                "none", "claim", "release"):
            raise ValueError("invalid preparation request")
        for ref in (backup_id, restore_id):
            if ref is not None:
                _id(ref)
        spec = {"id": step_id, "key": target.key, "root_id": target.root_id, "relative": target.relative,
                "operation": operation, "before": _snapshot(before, identity_required=True),
                "expected": _snapshot(expected), "backup_id": backup_id,
                "restore_id": restore_id, "ownership": ownership}
        serialized = _json(spec)
        with self._write():
            old = self._row("SELECT run_id,specification FROM steps WHERE id=?", step_id)
            if old is not None:
                if tuple(old) != (run_id, serialized):
                    raise Conflict("step identifier already bound to different evidence")
                return False
            run = self._active_run(run_id)
            if self._row("""SELECT 1 FROM steps WHERE resource_key=?
                            AND status IN ('prepared','needs_review','reboot_pending')""", target.key):
                raise Conflict("target has an unfinished step")
            self._check_step(run, spec)
            self._db.execute("""INSERT INTO steps (id,run_id,resource_key,operation,ownership,status,
                                 specification,observation,backup_id,restore_id)
                                 VALUES (?,?,?,?,?,'prepared',?,NULL,?,?)""",
                             (step_id, run_id, target.key, operation, ownership, serialized,
                              backup_id, restore_id))
            self._event("prepare", step_id, "start", {"run_id": run_id, "operation": operation})
        return True

    def _apply_ownership(self, run, step, spec, observed):
        c = self._db
        key, instance, op = spec["key"], run["instance_id"], spec["operation"]
        if spec["ownership"] == "claim":
            resource = self._row("SELECT 1 FROM resources WHERE key=?", key)
            if resource is None:
                c.execute("INSERT INTO resources VALUES (?,?,?,?)",
                          (key, _json(spec["before"]), _json(observed), spec["backup_id"]))
            elif op != "link":
                c.execute("UPDATE resources SET current=? WHERE key=?", (_json(observed), key))
            c.execute("""INSERT INTO owners VALUES (?,?,?)
                         ON CONFLICT(resource_key,instance_id) DO UPDATE SET step_id=excluded.step_id""",
                      (key, instance, step["id"]))
        elif spec["ownership"] == "release":
            c.execute("DELETE FROM owners WHERE resource_key=? AND instance_id=?", (key, instance))
            if not self._owners(key):
                c.execute("DELETE FROM resources WHERE key=?", (key,))

    def finalize_step(self, step_id, request_id, status, observed=_UNOBSERVED, *, expected_revision):
        """Persist fresh evidence for a particular pending revision; request ID is only for replay."""
        _id(step_id)
        _id(request_id)
        if status not in _TERMINAL + _PENDING[1:]:
            raise ValueError("invalid step outcome")
        if type(expected_revision) is not int or not 0 <= expected_revision < 2**63 - 1:
            raise ValueError("invalid expected revision")
        if observed is _UNOBSERVED and status in _TERMINAL:
            raise Conflict("terminal outcome requires explicit observed state or absence")
        actual = None if observed is _UNOBSERVED else _snapshot(observed, identity_required=True)
        data = {"status": status, "observed": actual, "expected_revision": expected_revision}
        with self._write():
            if self._event_replayed("finalize", step_id, request_id, data):
                return
            step = self._row("SELECT * FROM steps WHERE id=?", step_id)
            if step is None or step["status"] not in _PENDING:
                raise Conflict("step is not pending")
            if step["revision"] != expected_revision:
                raise Conflict("stale expected revision; refresh and obtain fresh read-back")
            run = self._active_run(step["run_id"])
            spec = json.loads(step["specification"])
            if status in _TERMINAL:
                if not _matches(spec["expected"] if status == "applied" else spec["before"], actual):
                    raise Conflict("observation does not prove requested effect")
                if status == "applied":
                    if spec["operation"] == "observe":
                        raise Conflict("use no_change for observations")
                    self._check_step(run, spec)
                    self._check_path_collision(spec, actual)
            changed = self._db.execute(
                """UPDATE steps SET status=?,observation=?,revision=revision+1
                   WHERE id=? AND revision=?""", (status, _json(actual), step_id, expected_revision))
            if changed.rowcount != 1:
                raise Conflict("stale expected revision; refresh and obtain fresh read-back")
            if status == "applied":
                self._apply_ownership(run, step, spec, actual)
            self._event("finalize", step_id, request_id, data)

    def record_report(self, run_id, report_id, report):
        """Persist typed PI-01 diagnostics; drop raw targets and never touch ownership."""
        _id(run_id)
        _id(report_id)
        if type(report["sandbox"]) is not bool or type(report["stopped"]) is not bool:
            raise ValueError("invalid report flags")
        steps = []
        for raw in report["steps"]:
            step = {k: raw[k] for k in ("step", "action", "kind", "status", "reason", "code")}
            if type(step["step"]) is not int or not -1 <= step["step"] < 2**31 or any(
                    v is not None and (type(v) is not int or not -2**31 <= v < 2**32)
                    for v in (step["action"], step["code"])):
                raise ValueError("invalid report indices or code")
            for field in ("kind", "reason"):
                _id(step[field])
            if step["status"] not in _TERMINAL + _PENDING + ("planned",):
                raise ValueError("invalid report status")
            steps.append(step)
        encoded = _json({"sandbox": report["sandbox"], "stopped": report["stopped"], "steps": steps})
        with self._write():
            old = self._row("SELECT run_id,payload FROM reports WHERE id=?", report_id)
            if old is not None:
                if tuple(old) != (run_id, encoded):
                    raise Conflict("report identifier already bound to different evidence")
                return
            self._active_run(run_id)
            self._db.execute("INSERT INTO reports VALUES (?,?,?,?,?)",
                             (report_id, run_id, report["sandbox"], report["stopped"], encoded))
            self._db.executemany("INSERT INTO report_steps VALUES (?,?,?,?,?,?,?,?)", (
                (report_id, i, s["step"], s["action"], s["kind"], s["status"], s["reason"], s["code"])
                for i, s in enumerate(steps)))
            self._event("report", report_id, "append",
                        {"run_id": run_id, "sandbox": report["sandbox"], "step_count": len(steps)})

    def finish_run(self, run_id):
        with self._write():
            current = self._row("SELECT final_status FROM runs WHERE id=?", run_id)
            if current is not None and current["final_status"] is not None:
                return current["final_status"]
            self._active_run(run_id)
            states = {r[0] for r in self._db.execute("SELECT status FROM steps WHERE run_id=?", (run_id,))}
            if states.intersection(_PENDING):
                raise Conflict("run has unresolved receipt outcomes")
            # Diagnostics affect the outcome but never grant resource ownership.
            states.update(r[0] for r in self._db.execute(
                """SELECT s.status FROM report_steps s JOIN reports r ON r.id=s.report_id
                   WHERE r.run_id=?""", (run_id,)))
            if states.intersection({"planned", "prepared"}):
                states.add("needs_review")
            if "applied" in states and states - {"applied", "no_change"}:
                status = "partial"
            else:
                status = next((s for s in ("failed", "cancelled", "reboot_pending", "needs_review",
                                            "skipped", "applied") if s in states), "no_change")
            self._db.execute("UPDATE runs SET final_status=? WHERE id=?", (status, run_id))
            self._db.execute("DELETE FROM write_slot WHERE run_id=?", (run_id,))
            self._event("finish", run_id, "finish", {"status": status})
            return status

    def pending(self):
        return tuple(dict(r) for r in self._db.execute(
            "SELECT * FROM steps WHERE status IN ('prepared','needs_review','reboot_pending') ORDER BY rowid"))

    def history(self):
        return tuple({**dict(r), "data": json.loads(r["data"])} for r in self._db.execute(
            "SELECT * FROM events ORDER BY sequence"))

    def report_steps(self, report_id):
        return tuple(dict(r) for r in self._db.execute(
            "SELECT * FROM report_steps WHERE report_id=? ORDER BY ordinal", (_id(report_id),)))

    def orphan_backups(self):
        """Return unreferenced metadata IDs only. This does not remove any data."""
        return tuple(r[0] for r in self._db.execute(
            """SELECT id FROM backups b WHERE NOT EXISTS
               (SELECT 1 FROM steps s WHERE s.backup_id=b.id OR s.restore_id=b.id)
               AND NOT EXISTS (SELECT 1 FROM resources r WHERE r.baseline_backup_id=b.id)
               ORDER BY id"""))

    def resource(self, target):
        row = self._row("SELECT * FROM resources WHERE key=?", target.key)
        if row is None:
            return None
        def state(value):
            data = json.loads(value)
            return FileProof(**data) if data is not None else None
        return {"baseline": state(row["baseline"]), "current": state(row["current"]),
                "baseline_backup_id": row["baseline_backup_id"], "owners": self._owners(target.key)}
