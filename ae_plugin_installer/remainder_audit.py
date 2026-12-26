"""PI-09 read-only audit of supplied synthetic post-removal observations.

An opaque resource id represents a verified fixture resource, not a path or a
display name. No ownership may be derived from a legacy log, sniffed
command, filename, vendor branding or a guess. No scanner, registry access,
command execution or cleaning API is exposed. A review selection is NOT a
mutation/authorization token, including when every row is classified OWNED.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import Enum

from .receipts import Scope
from .registry_ops import Ref, _identifier


class Category(Enum):
    COMPONENT = "fixture_component"
    CACHE = "cache"
    LOG = "log"
    LICENSE = "license"
    PREFERENCES = "preferences"
    SHARED_ADOBE = "adobe_common"
    SYSTEM = "system"
    VENDOR_REGISTRATION = "vendor_registration"
    UNKNOWN = "unclassified"


_PROTECTED = frozenset({Category.CACHE, Category.LOG, Category.LICENSE, Category.PREFERENCES,
                        Category.SHARED_ADOBE, Category.SYSTEM, Category.VENDOR_REGISTRATION})


class Observation(Enum):
    PRESENT = "present"
    MISSING = "missing"
    UNKNOWN = "unknown"


class Classification(Enum):
    OWNED = "known_owned_leftover"
    POSSIBLE = "possible"
    MISSING = "missing"
    SHARED = "shared"
    UNKNOWN = "unknown"
    PROTECTED = "protected"


def _revision(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid fixture revision")


@dataclass(frozen=True)
class AuditScope:
    product: str
    sid: str
    revision: int

    def __post_init__(self):
        _identifier(self.product)
        Scope("user", self.sid)
        _revision(self.revision)


@dataclass(frozen=True)
class Finding:
    scope: AuditScope
    resource: str
    category: Category
    state: Observation
    generation: int
    shared: bool = False
    possible: bool = False

    def __post_init__(self):
        _identifier(self.resource)
        _revision(self.generation)
        if (type(self.scope) is not AuditScope or type(self.category) is not Category or
                type(self.state) is not Observation or type(self.shared) is not bool or
                type(self.possible) is not bool):
            raise ValueError("invalid fixture observation")


@dataclass(frozen=True)
class _Claim:
    """Trusted fixture observation from a verified typed step, not a production binding."""
    scope: AuditScope
    resource: str
    category: Category
    generation: int
    ref: Ref

    def __post_init__(self):
        _identifier(self.resource)
        _revision(self.generation)
        if (type(self.scope) is not AuditScope or type(self.category) is not Category or
                type(self.ref) is not Ref):
            raise ValueError("invalid fixture proof")


@dataclass(frozen=True)
class Row:
    resource: str
    status: Classification


@dataclass(frozen=True)
class Report:
    scope: AuditScope
    rows: tuple[Row, ...]
    _book: object = field(default=None, repr=False, compare=False)
    _stamps: tuple = field(default=(), repr=False, compare=False)
    selected: tuple = field(default=(), init=False)
    live: bool = field(default=False, init=False)


class FixtureClaims:
    """Synthetic evidence adapter. A typed claim cannot be submitted as authority.

    seed() models an already-existing item; install_created() records the before
    image, a simulated creation and its read-back on this exact test ledger.
    Existing objects, skipped steps and legacy records never become claims.
    Domain objects, generations and observations are supplied fixture inputs.
    """
    def __init__(self):
        # Physical identity is global in this fixture; product and SID identify
        # observation sources, not distinct copies of the physical resource.
        self._observed = defaultdict(dict)
        self._stamps = Counter()
        self._records = {}
        self._superseded = set()
        self._used = set()

    def seed(self, scope, resource, category, generation):
        item = Finding(scope, resource, category, Observation.PRESENT, generation)
        source = (scope.product, scope.sid)
        current = (item.category, item.generation)
        observations = self._observed[resource]
        if source in observations and observations[source] == current:
            return
        if (scope.product, scope.sid, resource) in self._records:
            self._superseded.add((scope.product, scope.sid, resource))
        observations[source] = current
        self._stamps[resource] += 1

    def install_created(self, scope, resource, category, generation, ref):
        record = _Claim(scope, resource, category, generation, ref)
        key = (scope.product, scope.sid, resource)
        # A previous observation, even under another product/SID or at a
        # different generation, precludes proving this was a creation.
        if self._observed.get(resource) or ref in self._used or category is not Category.COMPONENT:
            return False
        self.seed(scope, resource, category, generation)
        if self._observed[resource].get(key[:2]) != (record.category, record.generation):
            raise RuntimeError("fixture creation read-back mismatch")
        self._used.add(ref)
        self._records[key] = record
        return True


def audit(scope, findings, claims):
    """Classify already supplied evidence; no calls to readers or installers."""
    if type(scope) is not AuditScope:
        raise ValueError("invalid fixture scope")
    observations = tuple(findings)
    if any(type(f) is not Finding for f in observations):
        raise ValueError("typed observations required")
    counts = Counter(f.resource for f in observations)
    proofs = defaultdict(list)
    refs = Counter()
    # Only observations recorded by the fixture ledger can establish ownership.
    # Neither a public DTO, nor a match in an unrelated product is proof.
    book = claims if type(claims) is FixtureClaims else None
    if book is not None:
        for claim in book._records.values():
            proofs[claim.resource].append(claim)
            refs[claim.ref] += 1

    def classify(f):
        if f.scope != scope or counts[f.resource] != 1:
            return Classification.UNKNOWN
        if f.category in _PROTECTED:
            return Classification.PROTECTED
        if f.shared:
            return Classification.SHARED
        if f.state is Observation.UNKNOWN or f.category is Category.UNKNOWN:
            return Classification.UNKNOWN
        if f.state is Observation.MISSING:
            return Classification.MISSING
        if book is not None:
            source = (scope.product, scope.sid)
            seen = book._observed.get(f.resource, {})
            foreign = [state for owner, state in seen.items() if owner != source]
            if foreign:
                return (Classification.SHARED if (f.category, f.generation) in foreign
                        else Classification.UNKNOWN)
            if (scope.product, scope.sid, f.resource) in book._superseded:
                return Classification.UNKNOWN
        matches = proofs.get(f.resource, ())
        if matches:
            if len(matches) != 1:
                return Classification.UNKNOWN
            claim = matches[0]
            if (refs[claim.ref] == 1 and claim.scope == f.scope and
                    claim.category is f.category and claim.generation == f.generation):
                return Classification.OWNED
            return Classification.UNKNOWN
        return Classification.POSSIBLE if f.possible else Classification.UNKNOWN

    rows = tuple(Row(f.resource, classify(f)) for f in observations)
    stamps = tuple((r.resource, book._stamps[r.resource]) for r in rows
                   if r.status is Classification.OWNED)
    return Report(scope, rows, book, stamps)


def review_selection(report, selected, current_scope, *, consent):
    """IDs for a second read-only preview; never a cleanup instruction."""
    if (type(report) is not Report or type(current_scope) is not AuditScope or
            report.scope != current_scope or consent is not True or type(selected) not in (list, tuple)):
        return ()
    ids = tuple(selected)
    if (not ids or any(type(i) is not str for i in ids) or len(set(ids)) != len(ids)):
        return ()
    if type(report._book) is not FixtureClaims:
        return ()
    # Later evidence vetoes an old preview without invalidating unrelated rows.
    stamps = dict(report._stamps)
    eligible = {row.resource for row in report.rows if row.status is Classification.OWNED
                and stamps.get(row.resource) == report._book._stamps[row.resource]}
    return ids if set(ids) <= eligible else ()
