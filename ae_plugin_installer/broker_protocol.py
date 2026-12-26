"""W1 machine review protocol. No transport, filesystem, elevation or writer.

The wire boundary is bytes -> IDs, not Python objects -> authorities. Objects and
callbacks below are *broker-owned adapter inputs*. They are not IPC encodings.
The in-process model cannot attest Windows itself. Even its success result is
only a fixture observation; it must never be treated as permission to mutate.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
import re
import secrets
from threading import Lock
from time import monotonic

_MAX_FRAME = 8192
_MAX_SELECTION = 64
_MAX_SEQUENCE = 4096
_REVIEW_TTL = 60.0
_SESSION_TTL = 300.0
_OPAQUE = re.compile('[a-f0-9]{32}')
_SHA = re.compile('[a-f0-9]{64}')
_SID = re.compile(r'S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}')
_COMPONENT = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}')
_RESERVED = {'nul', 'prn', 'aux', 'con'} | {
    p + str(n) for n in range(10) for p in ('com', 'lpt')
}


class Denied(ValueError):
    """Stable, non-sensitive failure; never expose or log the incoming frame."""


def _need(condition):
    if not condition:
        raise Denied('broker request refused')


def _match(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _sequence(n):
    return type(n) is int and 1 <= n <= _MAX_SEQUENCE


@dataclass(frozen=True)
class Request:
    channel: str
    seq: int
    op: str
    intent: str
    selection: tuple[str, ...]
    revision: str


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result)
        result[key] = value
    return result


def parse(frame: bytes) -> Request:
    """Transport must bound reads *before* allocation. Only this schema is public."""
    _need(type(frame) is bytes and 0 < len(frame) <= _MAX_FRAME)
    try:
        msg = json.loads(frame.decode('ascii'), object_pairs_hook=_unique_pairs)
    except (ValueError, RecursionError):
        raise Denied('invalid broker frame') from None
    _need(type(msg) is dict and msg.keys() == {
        'v', 'channel', 'seq', 'op', 'intent', 'selection', 'revision'})
    _need(type(msg['v']) is int and msg['v'] == 1 and _sequence(msg['seq']))
    _need(_match(_OPAQUE, msg['channel']) and _match(_OPAQUE, msg['revision']))
    _need(msg['op'] in ('preview', 'review') and msg['intent'] in ('quarantine', 'restore'))
    ids = msg['selection']
    _need(type(ids) is list and 0 < len(ids) <= _MAX_SELECTION)
    _need(all(_match(_OPAQUE, i) for i in ids) and len(ids) == len(set(ids)))
    return Request(msg['channel'], msg['seq'], msg['op'], msg['intent'], tuple(ids), msg['revision'])


class _Sequence:
    """Per-connection random epoch + increasing sequence; no unbounded replay cache."""
    def __init__(self):
        self.channel = secrets.token_hex(16)
        self.next = 1

    def accept(self, frame, op):
        req = parse(frame)
        _need(req.channel == self.channel and req.seq == self.next and req.op == op)
        self.next += 1
        return req


class PreviewSession:
    """Local, non-elevated input for the existing read-only preview; never a grant."""
    def __init__(self):
        self._wire = _Sequence()
        self._lock = Lock()

    @property
    def channel(self):
        return self._wire.channel

    def receive(self, frame: bytes) -> Request:
        with self._lock:
            return self._wire.accept(frame, 'preview')


@dataclass(frozen=True)
class Token:
    sid: str
    session: int                # interactive Windows session, not a GUI cookie
    logon: int                  # OS token AuthenticationId as unsigned LUID


@dataclass(frozen=True)
class Peer:
    """Fresh, independently observed facts, never produced by decoding the client.

    Process stamps identify held process instances, not PIDs. original and
    expected_process come from the trusted launch/connection context. The high
    token's linked original can have a different logon LUID from the high token.
    """
    actual: Token
    original: Token
    helper: Token
    linked_original: Token
    actual_process: str
    expected_process: str
    actual_helper: str
    expected_helper: str
    restricted_local_pipe: bool  # local-only, bounded rights, expected logon ACL/first instance
    client_verified_helper: bool  # trusted mutual endpoint check, not a wire flag
    split_elevated: bool


def _valid_token(t):
    if type(t) is not Token or not _match(_SID, t.sid):
        return False
    parts = t.sid.split('-')[4:]
    return (all(str(int(x)) == x and int(x) < 2**32 for x in parts)
            and type(t.session) is int and 0 < t.session < 2**32
            and type(t.logon) is int and 0 < t.logon < 2**64)


def _valid_peer(p):
    return (type(p) is Peer and all(_valid_token(t) for t in
            (p.actual, p.original, p.helper, p.linked_original))
            and p.actual == p.original == p.linked_original
            and (p.helper.sid, p.helper.session) == (p.original.sid, p.original.session)
            and all(_match(_OPAQUE, s) for s in
                    (p.actual_process, p.expected_process, p.actual_helper, p.expected_helper))
            and p.actual_process == p.expected_process and p.actual_helper == p.expected_helper
            and p.actual_process != p.actual_helper and p.restricted_local_pipe is True
            and p.client_verified_helper is True and p.split_elevated is True)


@dataclass(frozen=True)
class ReleasePin:
    """Complete digest inventory obtained independently from the trusted distributor.

    Never construct this from untrusted input or a manifest next to the broker.
    Paths are internal portable manifest names, never IPC paths.
    """
    root: str
    files: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Deployment:
    """Held-handle observations from a privileged deployment-verification adapter."""
    kind: str
    root: str
    files: tuple[tuple[str, str], ...]
    under_program_files: bool  # trusted known-folder handle and root-relative walk
    restricted_tree: bool      # no reparse links; restricted owner/ACL for parents + contents
    closed_loader: bool        # excludes untrusted current dir, PATH, modules and configuration
    complete: bool             # all shipped files, not just EXE or currently loaded libraries


def _relative(value):
    return (type(value) is str and 0 < len(value) <= 512
            and all(_COMPONENT.fullmatch(s) and not s.endswith('.')
                    and s.split('.')[0].lower() not in _RESERVED for s in value.split('/')))


def _inventory(files):
    _need(type(files) is tuple and 0 < len(files) <= 4096)
    result = {}
    for pair in files:
        _need(type(pair) is tuple and len(pair) == 2)
        name, digest = pair
        _need(_relative(name) and _match(_SHA, digest) and name.lower() not in result)
        result[name.lower()] = digest
    _need('pi-broker.exe' in result)
    return result


def verified_deployment(pin: ReleasePin, observation: Deployment) -> bool:
    if (type(pin) is not ReleasePin or type(observation) is not Deployment
            or not _relative(pin.root) or pin.root != observation.root
            or observation.kind != 'onedir' or not all(v is True for v in
            (observation.under_program_files, observation.restricted_tree,
             observation.closed_loader, observation.complete))):
        return False
    try:
        return _inventory(pin.files) == _inventory(observation.files)
    except Denied:
        return False


@dataclass(frozen=True)
class Plan:
    """Only a trusted resolver supplies this. It must rebuild it from current facts.

    target_digest commits to the complete immutable operation and targets shown
    by the broker (including actual identities, disposition and backup proofs).
    These fields are never accepted as a wire representation of a Plan.
    """
    intent: str
    selection: tuple[str, ...]
    revision: str
    generation: str
    target_digest: str
    scope: str


@dataclass(frozen=True)
class _Grant:
    request: Request
    peer: Peer
    plan: Plan
    expires: float


def _trusted(fn, *args):
    _need(callable(fn))
    try:
        return fn(*args)
    except Exception:
        raise Denied('trusted observation unavailable') from None


class ReviewSession:
    """In-process W1 seam, not a machine worker. No public run/apply operation.

    peer() must observe the live protected pipe and process/token handles.
    resolve(req, original_token) reads only broker-owned machine facts.
    native_gate(plan) must prove actual held-target and backup preconditions.
    prompt(plan) represents the broker's own explicit UI showing this exact
    plan via that resolver, never the caller's dialog. No adapters by default.
    """
    def __init__(self, pin=None, *, peer=None, deployment=None, resolve=None,
                 native_gate=None, prompt=None, clock=monotonic):
        self._pin, self._peer, self._deployment = pin, peer, deployment
        self._resolve, self._native_gate, self._prompt = resolve, native_gate, prompt
        self._clock = clock
        self._last = -1.0
        self._end = self._now() + _SESSION_TTL
        self._binding = self._attest()
        self._wire = _Sequence()
        self._busy = Lock()
        self._grant = None
        self._closed = False

    @property
    def channel(self):
        return self._wire.channel

    def _now(self):
        now = _trusted(self._clock)
        _need(type(now) in (float, int) and 0 <= now <= 2**53 and math.isfinite(now)
              and now >= self._last)
        self._last = now
        return now

    def _attest(self):
        _need(verified_deployment(self._pin, _trusted(self._deployment)))
        p = _trusted(self._peer)
        _need(_valid_peer(p))
        return p

    def _resolve_now(self, req):
        _need(self._now() < self._end and self._attest() == self._binding)
        p = _trusted(self._resolve, req, self._binding.original)
        _need(type(p) is Plan and p.scope == 'machine' and p.intent == req.intent
              and p.selection == req.selection and p.revision == req.revision
              and _match(_OPAQUE, p.generation) and _match(_SHA, p.target_digest))
        _need(_trusted(self._native_gate, p) is True)
        return p

    def receive(self, frame: bytes) -> str:
        """Only wire entry point. Returns status, never an authorization object."""
        _need(self._busy.acquire(blocking=False))
        try:
            _need(not self._closed)
            req = self._wire.accept(frame, 'review')
            self._grant = None                   # a new review always supersedes the last
            p = self._resolve_now(req)
            _need(_trusted(self._prompt, p) is True)
            _need(self._resolve_now(req) == p)
            now = self._now()
            _need(now < self._end)
            self._grant = _Grant(req, self._binding, p, min(self._end, now + _REVIEW_TTL))
            return 'review-recorded'
        finally:
            self._busy.release()

    def consume_review(self) -> str:
        """Broker-internal fixture transition. Not dispatchable by an IPC frame."""
        _need(self._busy.acquire(blocking=False))
        try:
            g, self._grant = self._grant, None   # atomically burn before calling any adapter
            _need(g is not None and not self._closed)
            self._closed = True                 # one workflow per short-lived broker session
            _need(self._now() < g.expires and self._binding == g.peer)
            _need(self._resolve_now(g.request) == g.plan and self._now() < g.expires)
            return 'fixture-review-consumed'
        finally:
            self._busy.release()

