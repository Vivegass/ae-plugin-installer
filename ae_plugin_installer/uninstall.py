"""PI-06: pure read-only preview. No worker, filesystem, registry or native grants.

A Selection may contain only IDs; Facts is an *internal observation port*, not
a GUI schema. All rows are proposals for a future independently authorized
worker, including rows obtained from immutable synthetic Windows witnesses.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import PureWindowsPath
import re

from .inventory import InventorySnapshot, LogicalEffect, ScanRoot
from .receipts import BackupRef, FileProof, FileTarget, Scope

_ID = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z')
_SID = re.compile(r'S-1-(?:[0-9]+-)*[0-9]+\Z')
_FILE_ROOTS = {'ae_plugins', 'mediacore'}
_CEP_ROOTS = {'cep_user', 'cep_x64', 'cep_x86'}
_MANAGED_ROOTS = {
    'jsx': {'scripts', 'scriptui', 'startup'}, 'jsxbin': {'scripts', 'scriptui', 'startup'},
    'js': {'scripts', 'scriptui', 'startup'}, 'ffx': {'presets'}, 'prm': _FILE_ROOTS,
    'blaceplugin': _FILE_ROOTS, 'ofx': {'ofx'},
}


def _id(s):
    return type(s) is str and _ID.fullmatch(s) is not None


@dataclass(frozen=True)
class Revisions:
    inventory: str
    receipts: str
    selection: str
    evidence: str


@dataclass(frozen=True)
class HistoryChoice:
    """Exact nonprivileged identity selected from the history view; never a path/grant."""
    step: str
    generation: str
    copy_id: str
    source: FileProof

    def __post_init__(self):
        if (not all(_id(v) for v in (self.step,self.generation,self.copy_id))
                or not isinstance(self.source,FileProof) or self.source.identity is None
                or not re.fullmatch(r'[A-Za-z0-9:_.-]{1,128}', self.source.identity)):
            raise ValueError('expected exact history identifiers, not a command or path')


@dataclass(frozen=True)
class Intent:
    kind: str  # no group/effect-name/exec/raw path intent
    subject: str
    history: HistoryChoice | None = None

    def __post_init__(self):
        if self.kind not in ('artifact', 'managed', 'product', 'restore') or not _id(self.subject):
            raise ValueError('expected a typed intent and opaque subject ID')
        if self.history is not None and (not isinstance(self.history,HistoryChoice) or
                self.kind not in ('restore','managed')):
            raise ValueError('history selection is only for recorded inverse operations')


@dataclass(frozen=True)
class Selection:
    revisions: Revisions
    intents: tuple[Intent, ...]
    visible: frozenset[str]  # filter-visible, NOT only expanded nodes


@dataclass(frozen=True)
class RootBinding:
    id: str
    root: ScanRoot
    scope: Scope
    physical_root: str


@dataclass(frozen=True)
class Witness:
    target: FileTarget
    scope: Scope
    parents: tuple[str, ...]  # proven chain from scoped root through direct parent
    generation: str
    kind: str                # file, directory, vacant
    identity: str | None
    proof: FileProof | None
    links: int
    reparse_free: bool
    local_ntfs: bool
    acl_verified: bool
    delete_pending: bool


@dataclass(frozen=True)
class CopyProof:
    target: FileTarget
    scope: Scope
    generation: str
    source: FileProof
    ref: BackupRef
    recoverable: bool  # trusted adapter verified read-back and required metadata
    purpose: str
    bound_step: str


@dataclass(frozen=True)
class Asset:
    before: Witness
    current: Witness
    backup: CopyProof | None = None


@dataclass(frozen=True)
class Managed:
    """Read model from an applied deterministic PI step and ledger projection, never TXT."""
    instance: str
    target: FileTarget
    scope: Scope
    ordinal: int
    current: FileProof
    baseline: FileProof | None
    baseline_copy: CopyProof | None
    owners: tuple[str, ...]
    applied: bool
    operation: str = 'create'
    baseline_copy_id: str | None = None
    baseline_generation: str | None = None
    baseline_step: str | None = None


@dataclass(frozen=True)
class RestoreRecord:
    target: FileTarget
    scope: Scope
    generation: str          # generation of quarantined original
    removed: FileProof
    copy: CopyProof
    removal_step: str
    destination_parents: tuple[str, ...]
    destination_generation: str  # last known absence after this removal


@dataclass(frozen=True)
class PackageMember:
    asset: Asset
    bundle_id: str
    ownership: str
    source: str


@dataclass(frozen=True)
class EffectBinding:
    """Internal independent attestation made when the complete effect map was read.

    Do not reconstruct it from the later AEX observation or from GUI fields:
    inventory rows alone do not preserve the original binary digest.
    """
    target: FileTarget
    scope: Scope
    generation: str
    source: FileProof
    inventory_revision: str
    effects: tuple[LogicalEffect, ...]


@dataclass(frozen=True)
class Candidate:
    id: str
    root_id: str
    artifact: Asset
    category: str  # aex / cep; other exact managed file categories follow PI-03
    classification: str  # third_party, adobe, unknown
    dependency: str      # independent, shared, critical, unknown
    hosts: tuple[str, ...]
    product_id: str | None = None
    members: tuple[PackageMember, ...] = ()
    members_complete: bool = False  # full owned file set, no unknown/user additions
    managed: Managed | None = None
    restoration: RestoreRecord | None = None
    effect_binding: EffectBinding | None = None


@dataclass(frozen=True)
class Product:
    """registration_context is the provider's verified *product-instance* key,
    not its display name, an install folder or merely a registry hive."""
    id: str
    label: str
    scope: Scope
    registration_context: str


@dataclass(frozen=True)
class Facts:
    revisions: Revisions
    roots: tuple[RootBinding, ...]
    candidates: tuple[Candidate, ...]
    products: tuple[Product, ...]
    actor_sid: str
    visible_subjects: frozenset[str]  # current controller-filtered IDs; not the click payload


@dataclass(frozen=True)
class Row:
    subject: str
    route: str
    targets: tuple[FileTarget, ...]
    scope: Scope
    hosts: tuple[str, ...]
    effects: tuple[str, ...]
    warnings: tuple[str, ...]
    provenance: str
    backup_state: str
    reason: str
    # Immutable IDs/proofs for display and independent re-check; not an authority.
    evidence: tuple[Witness, ...] = ()
    history: HistoryChoice | None = None


@dataclass(frozen=True)
class Excluded:
    subject: str
    reason: str


@dataclass(frozen=True)
class Preview:
    revisions: Revisions
    actor_sid: str
    intents: tuple[Intent, ...]
    rows: tuple[Row, ...] = ()
    excluded: tuple[Excluded, ...] = ()
    blockers: tuple[str, ...] = ()

    @property
    def can_execute(self):
        return False  # No PI-07 grant or mutating entry point in this module.


class _No(ValueError):
    """Fail-closed row with an actionable reason code."""


def _need(ok, reason):
    if not ok:
        raise _No(reason)


def _named_id(value):
    return type(value) is str and 0 < len(value) <= 256 and all(ord(c) >= 32 for c in value)


def _can_scope(scope, sid):
    return scope.kind == 'machine' or (scope.kind == 'user' and scope.sid == sid)


def _valid_target(t):
    parts = t.relative.split('/')
    # FileTarget already rejects absolute names, ADS, empty, '.'/'..', wildcards,
    # trailing space/dot. Windows device names also fail in every component.
    return all(not PureWindowsPath(part).is_reserved() for part in parts)


def _copy_ok(b, target, scope, generation, proof):
    return (b is not None and b.recoverable is True and b.ref.verified is True
            and _id(b.bound_step) and b.purpose in ('remove','replace','restore')
            and proof is not None and _named_id(proof.identity)
            and _named_id(generation) and (b.target, b.scope, b.generation, b.source)
            == (target, scope, generation, proof)
            and (b.ref.sha256, b.ref.size) == (proof.sha256, proof.size))


def _state(a, r, kind):
    b = a.before
    _need(b == a.current, 'stale_target')
    _need(b.kind == kind and b.target.root_id == r.id and b.scope == r.scope
          and _valid_target(b.target), 'scope_or_kind_mismatch')
    _need(b.local_ntfs is True and b.acl_verified is True and b.reparse_free is True
          and b.delete_pending is False, 'unsafe_target')
    _need(type(b.parents) is tuple and len(b.parents) == len(b.target.relative.split('/'))
          and b.parents[0] == r.physical_root and all(_named_id(s) for s in b.parents)
          and len(set(b.parents)) == len(b.parents) and _named_id(b.generation),
          'unverified_parent')
    if kind == 'file':
        _need(_named_id(b.identity) and b.identity not in b.parents and b.proof is not None
              and b.proof.identity == b.identity and type(b.links) is int and b.links == 1,
              'unproved_or_shared_file')
        _need(_copy_ok(a.backup,b.target,b.scope,b.generation,b.proof) and a.backup.purpose == 'remove',
              'no_recoverable_backup')
    elif kind == 'directory':
        _need(_named_id(b.identity) and b.identity not in b.parents and b.proof is None,
              'unproved_directory')
    else:
        _need(b.identity is None and b.proof is None, 'destination_occupied')
    return b


def _loc(path):
    # Case folding a WindowsPath is not sufficient as evidence for an exact locator.
    return path.as_posix()


def _root_key(root):
    return root.kind, _loc(root.path), _loc(root.host) if root.host else None, root.sid


def _unique(items):
    return len(items) == len(set(items))


def _product_key(products, product_id):
    p = products.get(product_id)
    if p is None or not _named_id(p.registration_context):
        return None
    return p.scope, p.registration_context


def _locator(root, witness):
    # Conservative conflict detection only. Path equality never proves identity.
    return _loc(root.root.path / witness.target.relative).casefold()


def _physical(idx, r, state):
    _need(idx['locator_ids'].get(_locator(r,state)) == {state.identity}, 'conflicting_locator_identity')
    matches = idx['entries_by_id'].get(state.identity, ())
    _need(len(matches) == 1, 'unverified_or_aliased_identity')
    e = matches[0]
    _need(e.identity_kind == 'file_id' and e.physical_presence == 'present'
          and e.root.kind == r.root.kind and e.root.sid == r.root.sid
          and e.root.host == r.root.host and _loc(e.root.path) == _loc(r.root.path)
          and e.relative.as_posix() == state.target.relative, 'inventory_mismatch')
    resources = idx['resources'].get(state.identity, ())
    _need(len(resources) == 1 and resources[0].identity_kind == 'file_id'
          and tuple(map(_loc, resources[0].locations)) == (_loc(e.location),),
          'unverified_or_aliased_identity')
    return e


def _history(intent, copy):
    choice = intent.history
    _need(choice is not None, 'exact_history_choice_required')
    _need((choice.step,choice.generation,choice.copy_id,choice.source) ==
          (copy.bound_step,copy.generation,copy.ref.id,copy.source), 'history_choice_changed')
    return choice


def _row(intent, c, r, idx, sid):
    _need(r and c.root_id == r.id and _can_scope(r.scope, sid)
          and ((r.root.kind == 'cep_user' and r.root.sid == sid and r.scope == Scope('user',sid))
               or (r.root.kind != 'cep_user' and r.root.sid is None and r.scope.kind == 'machine')),
          'foreign_or_unknown_scope')
    _need(_root_key(r.root) in idx['scanned_roots'], 'unverified_root')
    _need(c.classification == 'third_party', 'protected_or_unclassified')
    _need(c.dependency == 'independent', 'dependency_not_independent')
    _need(type(c.hosts) is tuple and c.hosts and all(_named_id(h) for h in c.hosts)
          and _unique(c.hosts), 'host_coverage_unknown')
    known = _FILE_ROOTS if c.category == 'aex' else _CEP_ROOTS if c.category == 'cep' else (
        _MANAGED_ROOTS.get(c.category, set()) if intent.kind in ('managed','restore') else set())
    _need(r.root.kind in known, 'unsupported_category')
    state = c.artifact.before
    if c.category != 'cep':
        _need(PureWindowsPath(state.target.relative).suffix.lower() == '.' + c.category, 'category_mismatch')
    warn = ('missing_effect',)
    if c.product_id:
        warn += ('vendor_repair', 'product_remains')
    if intent.kind == 'restore':
        _state(c.artifact, r, 'vacant')
        rec = c.restoration
        _need(c.category != 'cep' and rec is not None and _id(rec.removal_step)
              and rec.destination_parents == state.parents and rec.destination_generation == state.generation
              and (rec.target,rec.scope) == (state.target,state.scope)
              and _copy_ok(rec.copy,rec.target,rec.scope,rec.generation,rec.removed)
              and rec.copy.bound_step == rec.removal_step and rec.copy.purpose == 'remove',
              'unproved_restore_origin')
        dest = _loc(r.root.path / state.target.relative)
        _need(dest.casefold() not in idx['present_locations'], 'destination_occupied')
        return Row(c.id,'restore_vacant',(state.target,),r.scope,c.hosts,(),('no_overwrite',),
                   'quarantine_record','verified','exact_vacant_destination',(state,),_history(intent,rec.copy))

    st = _state(c.artifact,r,'directory' if c.category == 'cep' else 'file')
    ent = _physical(idx,r,st)
    _need(ent.kind == c.category, 'inventory_mismatch')
    if c.product_id is not None or ent.product_id is not None:
        package = _product_key(idx['products'], c.product_id)
        _need(package is not None and (ent.product_id is None or
              package == _product_key(idx['products'],ent.product_id)), 'product_binding_unknown')
    if c.category == 'cep':
        _need(intent.kind == 'artifact' and c.managed is None, 'managed_cep_requires_leaf_receipts')
        _need(ent.manifest is not None and ent.manifest.bundle_id and ent.manifest.schema_version
              and ent.manifest.version and ent.manifest.declared_hosts and
              set(ent.manifest.declared_hosts).issubset(c.hosts), 'invalid_cep_manifest')
        _need(c.members_complete is True and c.members, 'incomplete_cep')
        _need(all(m.bundle_id == ent.manifest.bundle_id and m.ownership == 'private_to_bundle'
                  and m.source in ('verified_distribution','verified_receipt') for m in c.members),
              'unproved_cep_member_ownership')
        leaves = tuple(_state(m.asset,r,'file') for m in c.members)
        _need(all(idx['locator_ids'].get(_locator(r,s), {s.identity}) == {s.identity} for s in leaves),
              'conflicting_locator_identity')
        prefix = st.target.relative + '/'
        _need(all(s.target.relative.startswith(prefix) and s.parents[:len(st.parents)+1]
                  == st.parents+(st.identity,) for s in leaves), 'foreign_cep_member')
        _need(_unique([s.identity for s in leaves]) and _unique([s.target.case_hint for s in leaves])
              and any(s.target.relative == prefix+'CSXS/manifest.xml' for s in leaves),
              'ambiguous_cep_composition')
        return Row(c.id,'quarantine_cep_leaves',tuple(s.target for s in leaves),r.scope,c.hosts,(),
                   ('no_recursive_directory','verify_cep_afterwards'),'inventory+manifest+owned_leaf_set',
                   'verified','exact_owned_cep_members',leaves)

    effects = ()
    if c.category == 'aex':
        _need(ent.effects_complete is True and ent.effects and all(_named_id(e.match_name) for e in ent.effects),
              'effect_coverage_unknown')
        binding = c.effect_binding
        _need(binding is not None and binding.inventory_revision == idx['revision']
              and (binding.target, binding.scope, binding.generation, binding.source, binding.effects) ==
                  (st.target, st.scope, st.generation, st.proof, ent.effects), 'effect_binding_stale')
        effects = tuple(dict.fromkeys(e.match_name for e in ent.effects))
    history = None
    route, source, reason = 'quarantine_file','inventory+physical_evidence','single_independent_binary'
    if intent.kind == 'managed':
        m = c.managed
        _need(m is not None and m.applied is True and _id(m.instance)
              and type(m.ordinal) is int and m.ordinal >= 0
              and (m.target,m.scope,m.current) == (st.target,st.scope,st.proof)
              and m.owners == (m.instance,), 'unproved_or_shared_receipt')
        source, reason = 'applied_receipt+physical_evidence','reverse_recorded_step'
        if m.operation == 'create' and m.baseline is None and m.baseline_copy is None and m.baseline_copy_id is None and m.baseline_generation is None and m.baseline_step is None:
            _need(intent.history is None,'unexpected_history_choice')
            route = 'reverse_created'
        elif (m.operation=='replace' and m.baseline is not None and m.baseline_copy is not None
              and m.baseline_copy_id == m.baseline_copy.ref.id and _id(m.baseline_step)
              and m.baseline_copy.bound_step == m.baseline_step and m.baseline_copy.purpose == 'replace'
              and _copy_ok(m.baseline_copy,m.target,m.scope,m.baseline_generation,m.baseline)
              and (m.current.sha256,m.current.size) != (m.baseline.sha256,m.baseline.size)):
            history=_history(intent,m.baseline_copy)
            route='restore_baseline'
        else:
            raise _No('missing_or_preexisting_baseline')
    else:
        _need(c.managed is None, 'managed_route_required')
    return Row(c.id,route,(st.target,),r.scope,c.hosts,effects,warn,source,'verified',reason,(st,),history)


def preview(inventory: InventorySnapshot, facts: Facts, selection: Selection, *, actor_sid: str) -> Preview:
    """No mutation. Selection visibility/revision must originate from current view, not stale clicks."""
    rev=facts.revisions
    req=tuple(dict.fromkeys(selection.intents))
    def stop(code):
        return Preview(rev, actor_sid, req, blockers=(code,))
    if (not isinstance(actor_sid,str) or len(actor_sid)>128 or not _SID.fullmatch(actor_sid)
            or facts.actor_sid != actor_sid):
        return stop('invalid_actor')
    if (selection.revisions != rev or rev.inventory != inventory.revision
            or not all(_id(v) for v in (rev.inventory,rev.receipts,rev.selection,rev.evidence))):
        return stop('stale_revision')
    if not inventory.complete:
        return stop('partial_inventory')
    if any(i.subject not in selection.visible or i.subject not in facts.visible_subjects for i in req):
        return stop('hidden_selection')
    if (not _unique([c.id for c in facts.candidates]+[p.id for p in facts.products])
            or not _unique([r.id for r in facts.roots]) or not _unique([r.physical_root for r in facts.roots])
            or any(not _id(x.id) for xs in (facts.candidates,facts.products,facts.roots) for x in xs)):
        return stop('ambiguous_selection')
    roots={r.id:r for r in facts.roots}
    products={p.id:p for p in facts.products}
    candidates={c.id:c for c in facts.candidates}
    if len({i.subject for i in req}) != len(req):
        return stop('incompatible_routes')
    subject_objects = [c.artifact.before.identity for c in facts.candidates if c.artifact.before.identity]
    if not _unique(subject_objects):
        return stop('ambiguous_physical_evidence')
    entries=defaultdict(list)
    resources=defaultdict(list)
    locator_ids=defaultdict(set)
    for e in inventory.entries:
        entries[e.physical_id].append(e)
        locator_ids[_loc(e.location).casefold()].add(e.physical_id)
    for resource in inventory.resources:
        resources[resource.id].append(resource)
        for path in resource.locations:
            locator_ids[_loc(path).casefold()].add(resource.id)
    for c in facts.candidates:
        root = roots.get(c.root_id)
        if root:
            for state in (c.artifact.before,c.artifact.current):
                if state.identity:
                    locator_ids[_locator(root,state)].add(state.identity)
    whole = {_product_key(products,i.subject) for i in req if i.kind=='product'} - {None}
    if whole:
        for i in req:
            c = candidates.get(i.subject)
            if c is None or i.kind == 'product':
                continue
            claims = {c.product_id} | {e.product_id for e in entries.get(c.artifact.before.identity,())}
            if any(_product_key(products,claim) in whole for claim in claims):
                return stop('choose_component_or_product')
    idx=dict(entries_by_id=entries,resources=resources,present_locations=frozenset(locator_ids),
             locator_ids=locator_ids, products=products, revision=inventory.revision,
             scanned_roots={_root_key(report.root) for report in inventory.root_reports if report.status=='scanned'})
    rows, excluded=[], []
    claimed_ids, claimed_targets=set(),set()
    proposed_products=set()
    for i in req:
        try:
            if i.kind=='product':
                p=products.get(i.subject)
                _need(p and _can_scope(p.scope,actor_sid) and _named_id(p.registration_context),
                      'unverified_product')
                key=_product_key(products,i.subject)
                if key in proposed_products:
                    continue
                proposed_products.add(key)
                row=Row(p.id,'windows_apps',(),p.scope,(),(),('no_vendor_command',),'registration',
                        'not_applicable','manual_windows_list')
            else:
                c=candidates.get(i.subject)
                _need(c,'unknown_selection')
                row=_row(i,c,roots.get(c.root_id),idx,actor_sid)
            ids={w.identity for w in row.evidence if w.identity is not None}
            targets={(row.scope,t.case_hint) for t in row.targets}
            if claimed_ids.intersection(ids) or claimed_targets.intersection(targets):
                return stop('incompatible_routes')
            claimed_ids.update(ids)
            claimed_targets.update(targets)
            rows.append(row)
        except _No as exc:
            excluded.append(Excluded(i.subject,str(exc)))
    # Deterministic reverse sequence per install instance, including steps selected out of order.
    managed=[n for n,row in enumerate(rows) if row.route in ('reverse_created','restore_baseline')]
    for n,row in zip(managed,sorted((rows[n] for n in managed),key=lambda r:
            (candidates[r.subject].managed.instance,-candidates[r.subject].managed.ordinal,r.subject))):
        rows[n]=row
    return Preview(rev,actor_sid,req,tuple(rows),tuple(excluded))
