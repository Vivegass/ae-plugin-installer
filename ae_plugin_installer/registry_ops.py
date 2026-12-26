"""PI-09/F17 synthetic registry model. Never opens a key or runs a command.

Only exact value addresses in a made-up fixture namespace are representable.
The in-memory install method is the sole source of verified steps. PI-02
currently stores file proofs, not registry backups. No SQLite/Windows binding,
native authorization, durable journal, or production worker is implied here.
"""
from dataclasses import dataclass, field
from enum import Enum
import re

from .receipts import Scope


FIXTURE_KEY = r"Software\PiFixture\SyntheticPlugin"
_NAMES = frozenset({"State", "Mode"})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")


def _identifier(value):
    if type(value) is not str or not _ID.fullmatch(value):
        raise ValueError("invalid fixture identifier")


@dataclass(frozen=True)
class Ref:
    receipt: str
    step: str

    def __post_init__(self):
        _identifier(self.receipt)
        _identifier(self.step)


@dataclass(frozen=True)
class Actor:
    """Original and effective fixture identity; elevation is not identity."""
    initiating_sid: str
    effective_sid: str
    elevated: bool = False

    def __post_init__(self):
        Scope("user", self.initiating_sid)
        Scope("user", self.effective_sid)
        if type(self.elevated) is not bool:
            raise ValueError("invalid context")


@dataclass(frozen=True)
class Address:
    hive: str
    view: int
    sid: str | None
    key: str
    name: str

    def __post_init__(self):
        if (self.hive not in ("HKCU", "HKLM") or type(self.view) is not int or
                self.view not in (32, 64) or self.key != FIXTURE_KEY or self.name not in _NAMES):
            raise ValueError("outside exact fixture value allowlist")
        Scope("user" if self.hive == "HKCU" else "machine", self.sid)


@dataclass(frozen=True)
class Image:
    """Raw bytes including terminators: do not decode strings or expand paths.

    None denotes an observed absent value, never a failed or incomplete read.
    An empty payload of a supported type is distinct from absence. These bytes
    belong only in the synthetic before/applied evidence, not previews or logs.
    """
    kind: str | None
    raw: bytes = field(repr=False)

    def __post_init__(self):
        widths = {None: 0, "DWORD": 4, "QWORD": 8}
        if (type(self.raw) is not bytes or self.kind not in
                (None, "SZ", "EXPAND_SZ", "MULTI_SZ", "BINARY", "DWORD", "QWORD") or
                (self.kind in widths and len(self.raw) != widths[self.kind])):
            raise ValueError("unsupported registry value image")

    @classmethod
    def absent(cls):
        return cls(None, b"")


class Direction(Enum):
    BLOCKED = "blocked"
    NO_CHANGE = "no_change"
    REMOVE_VALUE = "remove_value"
    RESTORE_VALUE = "restore_value"


class Undo(Enum):
    REFUSED = "refused"
    NO_CHANGE = "no_change"
    RESTORED = "restored"


@dataclass(frozen=True)
class Preview:
    ref: Ref
    address: Address
    direction: Direction
    revision: int
    live: bool = field(default=False, init=False)


@dataclass(frozen=True)
class _Step:
    address: Address
    actor: Actor
    before: Image = field(repr=False)
    applied: Image = field(repr=False)
    stamp: int
    done: bool = False


class FixtureRegistry:
    """Single-threaded model, not an injectable backend or service.

    Simulates known typed writes and independent observations in memory.
    No untyped import, log, command or externally constructed receipt is
    reversible. Unknown attribution is never inferred by name or by contents.
    Only the most recently issued preview can be confirmed in this instance.
    """
    def __init__(self):
        self._values = {}
        self._stamps = {}
        self._owners = {}
        self._shared = set()
        self._steps = {}
        self._revision = 0
        self._issued = None

    def read(self, address):
        if type(address) is not Address:
            raise ValueError("invalid fixture address")
        return self._values.get(address, Image.absent())

    def _change(self, address, image):
        if type(address) is not Address or type(image) is not Image:
            raise ValueError("typed evidence required")
        self._revision += 1
        self._issued = None
        self._stamps[address] = self._revision
        if image.kind is None:
            self._values.pop(address, None)
        else:
            self._values[address] = image

    def observe_external(self, address, image):
        # Even replacing bytes with identical bytes changes this fixture's identity stamp.
        self._change(address, image)

    def mark_shared(self, address):
        if type(address) is not Address:
            raise ValueError("invalid fixture address")
        self._shared.add(address)
        self._revision += 1
        self._issued = None

    @staticmethod
    def _allowed(address, actor):
        return (type(address) is Address and type(actor) is Actor and
                actor.initiating_sid == actor.effective_sid and
                (address.sid == actor.initiating_sid if address.hive == "HKCU" else actor.elevated))

    def install(self, ref, address, actor, applied):
        if (type(ref) is not Ref or not self._allowed(address, actor) or
                type(applied) is not Image or applied.kind is None or ref in self._steps or
                address in self._owners or address in self._shared):
            raise ValueError("fixture cannot record this installation")
        before = self.read(address)
        if before != applied:
            self._change(address, applied)
        else:
            # Record a new receipt revision without claiming a preexisting value.
            self._revision += 1
            self._issued = None
        if self.read(address) != applied:
            raise ValueError("fixture read-back mismatch")
        self._owners[address] = ref
        self._steps[ref] = _Step(address, actor, before, applied, self._stamps.get(address, 0))

    def _direction(self, ref, address, actor):
        if type(ref) is not Ref or not self._allowed(address, actor):
            return Direction.BLOCKED
        step = self._steps.get(ref)
        if (not step or step.address != address or step.actor != actor or
                address in self._shared or self._stamps.get(address, 0) != step.stamp):
            return Direction.BLOCKED
        if step.done:
            return Direction.NO_CHANGE if self.read(address) == step.before else Direction.BLOCKED
        if self._owners.get(address) != ref or self.read(address) != step.applied:
            return Direction.BLOCKED
        if step.before == step.applied:
            return Direction.NO_CHANGE
        return Direction.RESTORE_VALUE if step.before.kind is not None else Direction.REMOVE_VALUE

    def preview(self, ref, address, actor):
        if type(ref) is not Ref or type(address) is not Address:
            raise ValueError("typed fixture identity required")
        direction = self._direction(ref, address, actor)
        plan = Preview(ref, address, direction, self._revision)
        self._issued = plan if direction is not Direction.BLOCKED else None
        return plan

    def confirm(self, plan, actor, *, consent):
        """Simulated undo only. No value data or callable comes from a preview."""
        if (consent is not True or type(plan) is not Preview or self._issued is not plan or
                plan.revision != self._revision or
                self._direction(plan.ref, plan.address, actor) is not plan.direction or
                plan.direction is Direction.BLOCKED):
            return Undo.REFUSED
        self._issued = None
        step = self._steps[plan.ref]
        if step.done:
            return Undo.NO_CHANGE
        if plan.direction is not Direction.NO_CHANGE:
            self._change(step.address, step.before)
        else:
            self._revision += 1
        if self.read(step.address) != step.before:
            raise RuntimeError("fixture read-back mismatch")
        self._owners.pop(step.address, None)
        self._steps[plan.ref] = _Step(step.address, step.actor, step.before, step.applied,
                                      self._stamps.get(step.address, 0), done=True)
        return Undo.NO_CHANGE if plan.direction is Direction.NO_CHANGE else Undo.RESTORED
