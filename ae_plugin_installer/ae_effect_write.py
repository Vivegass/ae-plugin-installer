"""PI-12 fixture-only one-byte NTFS preference writer. No production factory.

The only source is created by a private PI-07 allocator in OS current-user
LocalAppData/Temp. Its contents are generated preferences; its .aex suffix is
only the existing allocator's fixture naming rule. No path, real Adobe profile,
OS process enumeration, UAC, E2 row or hand-built external grant can be used
to adopt a file. Durable recovery records are exercised inside the lifetime of
this fixture supervisor; restart adoption and actual AE testing are separate.
"""
from __future__ import annotations

from contextlib import closing, contextmanager, nullcontext
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass, field
from enum import Enum
from hashlib import sha256
import json
import re
import sqlite3
from threading import Lock
from time import monotonic_ns
from typing import Callable
from uuid import uuid4

from . import ae_effect_state as aes
from . import win_targets as nt


_BYTES_LIMIT = aes.Limits().prefs_bytes
_GRANT_NS = 120_000_000_000
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_BLOCKING_PHASES = ("consumed", "prepared", "uncertain", "reviewed_new", "review_required")
_ERRORS = (OSError, sqlite3.Error, ValueError, TypeError, nt.TargetConflict, nt.NativeUnavailable)


class ProcessState(str, Enum):
    STOPPED = "confirmed_stopped"
    RUNNING = "running"
    UNKNOWN = "unknown"


class FaultPoint(str, Enum):
    """Only deterministic fault points for this disposable fixture."""
    AFTER_PREPARE = "interrupt_after_prepare"
    AFTER_WRITE = "interrupt_after_write"
    AFTER_FLUSH = "interrupt_after_flush"
    FAIL_READBACK = "fail_readback_after_flush"


class WriteStatus(str, Enum):
    REFUSED = "refused"
    SAVED_PENDING_RESTART = "saved_pending_restart"
    NEEDS_REVIEW = "needs_review"
    RECOVERED_UNCHANGED = "recovered_unchanged"


class WriteRefused(RuntimeError):
    """Fixed reason codes, never paths, preference content or private metadata."""


class FixtureInterrupted(BaseException):
    """Synthetic stop at a durable boundary. Not an ordinary failed apply."""


@dataclass(frozen=True)
class ContextObservation:
    """Injected trusted fixture observations of E1 scope and current membership.

    No native process fence is implemented here. In a future production port
    STOPPED must come from a trusted process observation for this active
    build/principal, not a GUI flag. The membership digest and the complete map
    must be freshly established by the trusted reader for this pinned scope.
    """
    sid: str = field(repr=False)
    scope: aes.HostScope
    host_generation: str
    inventory_revision: str
    membership_generation: str
    effect_map: aes.EffectMap
    process_state: ProcessState
    process_generation: str


@dataclass(frozen=True, eq=False)
class Preview(nt._Local):
    id: str
    old_digest: str
    new_digest: str
    offset: int
    old_token: bytes
    new_token: bytes


@dataclass(frozen=True, eq=False)
class FixtureGrant(nt._Local):
    id: str
    preview_id: str


@dataclass(frozen=True)
class WriteResult:
    status: WriteStatus
    reason: str
    runtime: aes.RuntimeState = aes.RuntimeState.NOT_OBSERVED


@dataclass(frozen=True)
class JournalView:
    phase: str
    backup_identity: str | None
    backup_digest: str | None
    after_digest: str | None


@dataclass(frozen=True)
class _Capture:
    snapshot: aes.PrefsSnapshot = field(repr=False)
    state: nt.NativeState


@dataclass(frozen=True)
class _Plan:
    review: Preview
    effect: aes.EffectDescriptor
    enabled: bool
    context: ContextObservation
    capture: _Capture = field(repr=False)
    expected: aes.SavedEvidence
    verified_new: bytes = field(repr=False)


@dataclass(frozen=True)
class _Backup:
    slot: str
    state: nt.NativeState


@dataclass
class _Record:
    grant: FixtureGrant
    plan: _Plan
    expires: int
    signature: str
    spent: bool = False
    backup: _Backup | None = None


def _need(condition, reason):
    if not condition:
        raise WriteRefused(reason)


def _looks(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _json(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True)


def _hash(value):
    return sha256(_json(value).encode("ascii")).hexdigest()


def _metadata(state):
    return (state.security, state.descriptor, state.created, state.written, state.attrs)


def _stable_metadata(state):
    # A legitimate write can change the last-write timestamp.
    return (state.security, state.descriptor, state.created, state.attrs)


def _proof(state):
    return (state.proof.identity, state.proof.sha256, state.proof.size, *_metadata(state))


def _backup_record(backup):
    return _json((backup.slot, *_proof(backup.state)))


def _post_matches(before, after, data):
    return (after.state.proof.identity == before.state.proof.identity
            and after.snapshot.scope == before.snapshot.scope
            and len(data) == before.state.proof.size == after.state.proof.size
            and _stable_metadata(after.state) == _stable_metadata(before.state)
            and after.snapshot.data == data)


class FixturePrefsWriter(nt._Local):
    """An isolated allocator-backed fixture. Cannot adopt outside files or profiles."""

    production_enabled = False

    def __init__(self, data: bytes, *, observe: Callable[[], ContextObservation | None]):
        _need(type(data) is bytes and 0 < len(data) <= _BYTES_LIMIT and callable(observe), "invalid_fixture_input")
        self._observe = observe
        self._gate = Lock()
        self._plans = {}
        self._records = {}
        self._confirmed = set()
        self._volume = nt.FixtureVolume()
        try:
            self._cap = self._volume.seed(data)
            self._name = self._volume._name(self._cap)
            self._identity = self._volume._known["live",self._name]
            self._scope = aes.HostScope("26.3",f"{self._volume.sid}:fixture-{uuid4().hex}",self._identity)
            with self._volume._db_path("fixture.sqlite", create=True) as dbpath, closing(
                    sqlite3.connect(dbpath.as_uri()+"?mode=rw", uri=True, isolation_level=None, timeout=0)) as db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("""CREATE TABLE operations (
                    job TEXT PRIMARY KEY NOT NULL, signature TEXT NOT NULL, phase TEXT NOT NULL,
                    backup TEXT, after_digest TEXT)""")
        except BaseException:
            self._volume.close()
            raise

    @property
    def scope(self):
        return self._scope

    @property
    def sid(self):
        return self._volume.sid

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        with self._guard(check_volume=False):
            self._volume.close()

    @contextmanager
    def _guard(self, *, check_volume=True):
        _need(self._gate.acquire(blocking=False), "operation_in_progress")
        try:
            if check_volume:
                self._volume._check()
            yield
        finally:
            self._gate.release()

    @contextmanager
    def _connect(self):
        with self._volume._db_path("fixture.sqlite") as dbpath, closing(
                sqlite3.connect(dbpath.as_uri()+"?mode=rw", uri=True, isolation_level=None, timeout=0)) as db:
            db.execute("PRAGMA synchronous=FULL")
            _need(db.execute("PRAGMA journal_mode").fetchone()[0] == "delete" and
                  db.execute("PRAGMA synchronous").fetchone()[0] >= 2, "journal_durability_unverified")
            yield db

    @contextmanager
    def _file(self, *, edit=False):
        # The same minted file always lies beneath the allocator's pinned live
        # directory. Access deliberately omits DELETE, WRITE_DAC and read bypass.
        v = self._volume
        name = v._name(self._cap)
        h = v._w.relative(v._dirs["live"],name,access=nt._READ | (0x2 if edit else 0),share=1)
        try:
            _need(v._w.identity(h) == self._identity == v._known["live",name], "prefs_object_changed")
            yield h
        finally:
            v._w.close(h)

    def _capture(self, handle):
        v,w = self._volume,self._volume._w
        v._check()
        first = w.get(handle,0,nt._Basic())
        st,_ = w.file_state(handle)
        _need(st.proof.identity == self._identity and 0 < st.proof.size <= _BYTES_LIMIT, "prefs_object_changed")
        v._source_security(self._cap,st)
        data = w.read_verified_bytes(handle,st,_BYTES_LIMIT)
        last = w.get(handle,0,nt._Basic())
        _need((first.created,first.written,first.changed) == (last.created,last.written,last.changed),
              "prefs_revision_changed")
        return _Capture(aes.PrefsSnapshot(self.scope,_hash((*_proof(st),last.changed)),data),st)

    def fixture_bytes(self):
        """Test-only inspection, restricted to this instance's minted fixture."""
        with self._guard(), self._file() as handle:
            return self._capture(handle).snapshot.data

    def _trusted(self, expected=None):
        try:
            value = self._observe()
        except Exception:
            raise WriteRefused("write_observer_unavailable") from None
        _need(type(value) is ContextObservation and value.sid == self.sid and value.scope == self.scope
              and _looks(_TOKEN,value.host_generation) and _looks(_TOKEN,value.inventory_revision)
              and _looks(_DIGEST,value.membership_generation) and _looks(_TOKEN,value.process_generation)
              and type(value.effect_map) is aes.EffectMap and value.effect_map.scope == self.scope
              and value.effect_map.complete is True, "unverified_write_context")
        _need(value.process_state is ProcessState.STOPPED, "ae_process_not_confirmed_stopped")
        _need(expected is None or value == expected, "write_context_changed")
        return value

    def _clear(self, db):
        slots = ",".join("?" for _ in _BLOCKING_PHASES)
        _need(db.execute(f"SELECT 1 FROM operations WHERE phase IN ({slots}) LIMIT 1",_BLOCKING_PHASES).fetchone()
              is None, "unresolved_journal")

    def _one_byte(self, frozen, effect_map, effect, expected, enabled):
        plan = aes.plan_toggle(frozen.snapshot,effect_map,effect,expected,enabled=enabled)
        _need(plan.kind is aes.PlanKind.PROPOSED and plan.precondition == expected
              and type(plan.proposed_bytes) is bytes, plan.reason)
        begin,end = expected.span
        old = frozen.snapshot.data
        desired = b"01" if enabled else b"00"
        _need(end == begin+2 and 0 <= begin < end <= len(old)
              and old[begin:end] == expected.value and expected.value in (b"00",b"01")
              and old[begin:begin+1] == desired[:1] and old[begin+1:end] != desired[1:]
              and plan.proposed_bytes == old[:begin+1] + desired[1:] + old[end:],
              "plan_is_not_exact_one_byte")
        return plan.proposed_bytes, begin+1, desired

    def preview(self, effect: aes.EffectDescriptor, *, enabled: bool) -> Preview:
        _need(type(effect) is aes.EffectDescriptor and type(enabled) is bool, "invalid_full_map_effect")
        with self._guard(), self._connect() as db, self._file() as handle:
            self._clear(db)
            observed = self._trusted()
            capture = self._capture(handle)
            reading = aes.read_saved(capture.snapshot,observed.effect_map,effect)
            _need(reading.evidence is not None,reading.reason)
            data,offset,desired = self._one_byte(capture,observed.effect_map,effect,reading.evidence,enabled)
            self._trusted(observed)
            review = Preview(uuid4().hex,reading.evidence.sha256,sha256(data).hexdigest(),
                             offset,reading.evidence.value,desired)
            self._plans[review.id] = _Plan(review,effect,enabled,observed,capture,reading.evidence,data)
            return review

    def confirm(self, preview: Preview, *, confirmed_preview_id: str) -> FixtureGrant:
        _need(type(preview) is Preview and type(preview.id) is str and preview.id in self._plans
              and self._plans[preview.id].review is preview, "unissued_preview")
        _need(type(confirmed_preview_id) is str and confirmed_preview_id == preview.id, "explicit_confirmation_required")
        with self._guard(), self._connect() as db, self._file() as handle:
            self._clear(db)
            _need(preview.id not in self._confirmed, "preview_already_confirmed")
            plan = self._plans[preview.id]
            self._revalidate(plan,handle)
            grant = FixtureGrant(uuid4().hex,preview.id)
            binding = plan.context
            descriptor = plan.effect
            signature = _hash((
                self.sid,self.scope.host_build,self.scope.profile_id,self.scope.prefs_identity,
                tuple(self._volume._pinned.values()), binding.host_generation,binding.inventory_revision,
                binding.membership_generation,binding.process_generation,binding.effect_map.revision,
                descriptor.file_identity,descriptor.binary_sha256,descriptor.machine,descriptor.resource_id,
                descriptor.language,descriptor.match_name,descriptor.effect_version,descriptor.resource_language_count,
                preview.id,preview.offset,preview.old_token.hex(),preview.new_token.hex(),
                preview.old_digest,preview.new_digest,plan.expected.revision, *_proof(plan.capture.state),
            ))
            record = _Record(grant,plan,monotonic_ns()+_GRANT_NS,signature)
            db.execute("INSERT INTO operations(job,signature,phase) VALUES(?,?,'issued')",(grant.id,signature))
            self._confirmed.add(preview.id)
            self._records[grant.id] = record
            return grant

    def _issued(self, grant):
        _need(type(grant) is FixtureGrant and type(grant.id) is str and grant.id in self._records
              and self._records[grant.id].grant is grant, "unissued_grant")
        return self._records[grant.id]

    def _row(self, db, record):
        row = db.execute("SELECT signature,phase,backup,after_digest FROM operations WHERE job=?",
                         (record.grant.id,)).fetchone()
        _need(row is not None and row[0] == record.signature, "journal_intent_mismatch")
        return row[1:]

    def _mark(self, db, record, old, new, *, backup=None, after=None):
        changed = db.execute("""UPDATE operations SET phase=?,
                    backup=COALESCE(?,backup), after_digest=COALESCE(?,after_digest)
                    WHERE job=? AND signature=? AND phase=?""",
                    (new,backup,after,record.grant.id,record.signature,old)).rowcount
        _need(changed == 1, "journal_phase_changed")

    def _revalidate(self, plan, handle):
        observation = self._trusted(plan.context)
        capture = self._capture(handle)
        _need(capture.snapshot == plan.capture.snapshot and capture.state == plan.capture.state,
              "prefs_revision_changed")
        data,offset,token = self._one_byte(capture,observation.effect_map,plan.effect,plan.expected,plan.enabled)
        _need(data == plan.verified_new and offset == plan.review.offset and token == plan.review.new_token,
              "plan_binding_changed")
        return capture

    def _backup(self, handle, before):
        v,w = self._volume,self._volume._w
        v._capacity(before.state.proof.size)
        slot = uuid4().hex+".aex"
        with v._open("copies",slot,create=True,edit=True) as copy:
            v._known["copies",slot] = w.identity(copy)
            st = before.state
            _need(w._stream(handle,st.proof.size,copy) == st.proof.sha256, "backup_content_differs")
            created,written = C.c_int64(st.created),C.c_int64(st.written)
            w.ok(w.times(copy,C.byref(created),None,C.byref(written)),"fixture backup timestamps")
            w.ok(w.flush(copy),"fixture backup flush")
            copy_state,_ = w.file_state(copy)
            _need(copy_state.proof.identity != st.proof.identity and
                  copy_state.proof.sha256 == st.proof.sha256 and copy_state.proof.size == st.proof.size
                  and _metadata(copy_state) == _metadata(st), "backup_proof_differs")
            proof = _Backup(slot,copy_state)
            self._check_backup(proof)
        return proof

    def _check_backup_handle(self, backup, handle):
        v,w = self._volume,self._volume._w
        verified,_ = w.file_state(handle)
        _need(verified == backup.state and verified.proof.identity == v._known["copies",backup.slot],
              "backup_independent_readback_failed")

    def _check_backup(self, backup):
        _need(type(backup) is _Backup, "missing_independent_backup")
        with self._volume._open("copies",backup.slot) as readback:
            self._check_backup_handle(backup,readback)

    @contextmanager
    def _pin_backup(self, backup):
        _need(type(backup) is _Backup, "missing_independent_backup")
        # No write/delete sharing while the target can be changed or verified.
        with self._volume._open("copies",backup.slot,pin=True) as backup_handle:
            self._check_backup_handle(backup,backup_handle)
            yield backup_handle

    def _write_byte(self, handle, offset, token):
        # The exact pinned handle has already been positioned before the final
        # process/expiry guard. This helper makes just the one mutating write.
        # No pathname replacement, file append, truncation or restore path.
        w = self._volume._w
        _need(type(offset) is int and 0 <= offset < _BYTES_LIMIT and token in (b"0",b"1"),"invalid_byte_operation")
        written = W.DWORD()
        w.ok(w.write(handle,token,1,C.byref(written),None),"fixture byte write")
        _need(written.value == 1, "short_preference_write")

    def apply(self, grant: FixtureGrant, *, fault: FaultPoint | None = None) -> WriteResult:
        attempted = False
        try:
            with self._guard(), self._connect() as db:
                record = self._issued(grant)
                _need(fault is None or type(fault) is FaultPoint, "invalid_fixture_fault")
                _need(not record.spent and self._row(db,record)[0] == "issued", "grant_already_used")
                self._clear(db)
                record.spent = True
                self._mark(db,record,"issued","consumed")
                phase = "consumed"
                try:
                    _need(monotonic_ns() < record.expires,"expired_grant")
                    plan = record.plan
                    with self._file(edit=True) as handle:
                        before = self._revalidate(plan,handle)
                        record.backup = self._backup(handle,before)
                        self._mark(db,record,phase,"prepared",backup=_backup_record(record.backup))
                        phase = "prepared"
                        if fault is FaultPoint.AFTER_PREPARE:
                            raise FixtureInterrupted("durable_prepare")
                        with self._pin_backup(record.backup) as backup_handle:
                            self._revalidate(plan,handle)
                            w = self._volume._w
                            w.ok(w.seek(handle,plan.review.offset,None,0),"fixture byte seek")
                            self._trusted(plan.context)
                            _need(monotonic_ns() < record.expires,"expired_grant")
                            attempted = True
                            self._write_byte(handle,plan.review.offset,plan.review.new_token[1:])
                            if fault is FaultPoint.AFTER_WRITE:
                                raise FixtureInterrupted("after_same_handle_byte_write")
                            w.ok(w.flush(handle),"fixture preference flush")
                            if fault is FaultPoint.AFTER_FLUSH:
                                raise FixtureInterrupted("after_preference_flush")
                            _need(fault is not FaultPoint.FAIL_READBACK, "injected_readback_failure")
                            after = self._capture(handle)
                            _need(_post_matches(before,after,plan.verified_new), "unexpected_preference_readback")
                            # A separately opened namespace handle must observe the
                            # same exact file and bytes before committing success.
                            with self._volume._open("live",self._name) as independent:
                                _need(self._capture(independent) == after, "namespace_preference_readback_failed")
                            self._trusted(plan.context)
                            self._check_backup_handle(record.backup,backup_handle)
                            self._mark(db,record,phase,"verified_saved",after=after.state.proof.sha256)
                except (WriteRefused, *_ERRORS) as error:
                    try:
                        self._mark(db,record,phase,"uncertain" if attempted else "refused")
                    except (WriteRefused, *_ERRORS):
                        return WriteResult(WriteStatus.NEEDS_REVIEW,"journal_or_write_outcome_uncertain")
                    if attempted:
                        return WriteResult(WriteStatus.NEEDS_REVIEW,"preference_write_not_verified")
                    return WriteResult(WriteStatus.REFUSED,str(error) if type(error) is WriteRefused else "native_fixture_refused")
                return WriteResult(WriteStatus.SAVED_PENDING_RESTART,"verified_saved_bytes_only")
        except WriteRefused as error:
            status = WriteStatus.NEEDS_REVIEW if attempted else WriteStatus.REFUSED
            return WriteResult(status,str(error))
        except _ERRORS:
            return WriteResult(WriteStatus.NEEDS_REVIEW if attempted else WriteStatus.REFUSED,
                               "journal_or_native_fixture_unavailable")

    def audit(self, grant: FixtureGrant) -> JournalView:
        with self._guard(), self._connect() as db:
            record = self._issued(grant)
            phase,raw,after = self._row(db,record)
            if raw is None:
                return JournalView(phase,None,None,after)
            _need(record.backup is not None and raw == _backup_record(record.backup), "journal_backup_mismatch")
            return JournalView(phase,record.backup.state.proof.identity,record.backup.state.proof.sha256,after)

    def reconcile(self, grant: FixtureGrant) -> WriteResult:
        """Observe only: report exact pre/post bytes or uncertainty. Never replay."""
        try:
            with self._guard(), self._connect() as db:
                record = self._issued(grant)
                phase,raw,_ = self._row(db,record)
                _need(record.spent and phase in ("consumed","prepared","uncertain"),
                      "no_reconcilable_operation")
                plan = record.plan
                try:
                    with self._file() as handle:
                        self._trusted(plan.context)
                        if phase in ("prepared","uncertain"):
                            _need(record.backup is not None and raw == _backup_record(record.backup),
                                  "journal_backup_mismatch")
                            backup_context = self._pin_backup(record.backup)
                        else:
                            _need(raw is None, "journal_backup_mismatch")
                            backup_context = nullcontext()
                        with backup_context:
                            current = self._capture(handle)
                            self._trusted(plan.context)
                            if current == plan.capture:
                                self._mark(db,record,phase,"recovered_unchanged",after=current.state.proof.sha256)
                                return WriteResult(WriteStatus.RECOVERED_UNCHANGED,"preference_unchanged_no_replay")
                            if (phase != "consumed" and
                                    _post_matches(plan.capture,current,plan.verified_new)):
                                self._mark(db,record,phase,"reviewed_new",after=current.state.proof.sha256)
                                return WriteResult(WriteStatus.NEEDS_REVIEW,"new_bytes_observed_after_interruption")
                except (WriteRefused, *_ERRORS):
                    pass
                self._mark(db,record,phase,"review_required")
                return WriteResult(WriteStatus.NEEDS_REVIEW,"recovery_cannot_verify_backup_or_source")
        except (WriteRefused, *_ERRORS):
            return WriteResult(WriteStatus.NEEDS_REVIEW,"recovery_not_verified")

