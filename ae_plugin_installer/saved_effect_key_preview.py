"""E3: narrow read-only what-if for an existing, empirically observed saved AE effect key.

Neither a full E1 inventory nor an authorization to change prefs. Other binaries may
share the same key. No default refresh, write factory, raw path, write offset, backup
slot, executable payload, global census or assertion about what a running AE loaded.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import re
from types import MappingProxyType

from . import ae_effect_display as d, ae_effect_state as aes, ae_effect_native_write as w3
from . import inventory as inv, native_ae_scope as w0, ui_preview
from .win_targets import NativeUnavailable, TargetConflict


@dataclass(frozen=True)
class _Case:
    """Observed pair. No binary-wide/runtime or publisher assertion follows from this key."""
    match_name: str
    effect_version: int
    resource: int
    language: int

# Only these three had both directions observed in the ordinary 26.3 Effect Manager.
# 'Camera Shake Dissolve' was an unchanged control, NOT a registered toggle case.
_OBSERVED = MappingProxyType({
    ("BorisFX", "Continuum", "Borders.aex"): _Case("BCC_BORDERS", 525824, 16000, 1033),
    ("BorisFX", "Continuum", "Blur Dissolve.aex"): _Case("BCC_BLURDISSOLVE", 525824, 16000, 1033),
    ("BorisFX", "Continuum", "Camera Shake.aex"): _Case("BCC_CAMERASHAKE", 525824, 16000, 1033),
})
_FIXED_BUILD = re.compile(r"26[.]3[.](?:0|[1-9][0-9]{0,4})[.](?:0|[1-9][0-9]{0,4})")
_NO_LIVE = "profile_qa_and_native_writer_required"


@dataclass(frozen=True)
class KeyReview:
    status: str
    blockers: tuple[str, ...]
    build: str | None = None
    key: str | None = None
    observed_enabled: bool | None = None
    desired_enabled: bool | None = None
    changed_bytes: int | None = None
    before_digest: str | None = field(default=None, repr=False)
    after_digest: str | None = field(default=None, repr=False)
    shared_impact: bool = False
    confirmation_text: str | None = None

    @property
    def runtime(self): return "not_observed"

    @property
    def can_execute(self): return False


def _unavailable(reason):
    return KeyReview("unavailable",(reason, _NO_LIVE))


def _choose(snapshot, request, enabled):
    if (type(enabled) is not bool or type(snapshot) is not inv.InventorySnapshot or
            not d._valid_request(request) or len(request.subject_ids)!=1 or snapshot.cancelled or
            request.inventory_revision!=snapshot.revision or len(snapshot.entries)>65536):
        return None
    [subject] = request.subject_ids
    rows=[row for row in snapshot.entries if row.kind=="aex" and ui_preview.subject_id(row)==subject]
    if len(rows)!=1: return None
    row=rows[0]
    if row.root.kind!="mediacore" or row.root.host is not None or row.identity_kind!="file_id":
        return None
    # Paths in InventorySnapshot do not grant any I/O. W0c must separately authorize
    # the exact registered root, one physical AEX, host, user/logon, profile and prefs.
    return _OBSERVED.get(tuple(row.relative.parts))


def _inspect(session, request, case, enabled):
    scope=session.scope
    if not d._valid_scope(scope,request) or not _FIXED_BUILD.fullmatch(scope.build):
        return _unavailable("missing_attested_exact_build")
    [subject] = request.subject_ids
    noop=lambda: None
    with session.open_candidate(subject) as binary:
        if binary is None: return _unavailable("candidate_unavailable")
        a=d._checked_stamp(binary,scope,subject,"aex",d._LIMITS.pe_bytes,"unverified_candidate")
        r=d._RangeReader(binary,a,d._MAX_CANDIDATE_BYTES,[d._MAX_CANDIDATE_BYTES],noop)
        leaves=d._static_keys(r)
        # All positive resources in THIS binary, not a census of other files.
        expected=(case.resource,case.language,case.match_name,case.effect_version,False)
        if leaves!=[expected] or binary.stamp!=a or binary.unchanged() is not True:
            return _unavailable("static_key_or_language_not_observed")
    # Only open the prefs data after confirming the candidate independently.
    with session.open_prefs() as prefs:
        if prefs is None: return _unavailable("registered_prefs_unavailable")
        p=d._checked_stamp(prefs,scope,None,"prefs-effects",d._LIMITS.prefs_bytes,"unverified_prefs")
        if a.physical_id==p.physical_id: return _unavailable("aliased_source")
        r=d._RangeReader(prefs,p,d._LIMITS.prefs_bytes,[d._LIMITS.prefs_bytes],noop)
        data=b"".join(r.take(i,min(d._MAX_READ,p.size-i),"invalid_prefs_range")
                      for i in range(0,p.size,d._MAX_READ))
        # This shared byte parser uses match_name/effect_version only. Do not invent
        # an EffectDescriptor, map.complete, source SHA, receipt, origin or binary entitlement.
        start,end=aes._target_pref(data,case,d._LIMITS)
        token=data[start:end]
        if token not in (b"00",b"01") or prefs.stamp!=p or prefs.unchanged() is not True:
            return _unavailable("unstable_saved_token")
    if session.is_current(scope,p) is not True:
        return _unavailable("scope_changed")
    old=token==b"01"
    before=sha256(data).hexdigest()
    if old!=enabled:
        patched=sha256()
        patched.update(memoryview(data)[:start+1])
        patched.update(b"1" if enabled else b"0")
        patched.update(memoryview(data)[end:])
        after=patched.hexdigest()
    else:
        after=before
    obs=w3.observe_ae_processes()
    if session.is_current(scope,p) is not True:
        return _unavailable("scope_changed")
    blockers=[_NO_LIVE]
    # Even a complete clean Toolhelp sample isn't a lease against a later AE startup.
    if obs.state!=w3.ProcessState.NOT_SEEN: blockers.append(obs.state.value)
    action="включить" if enabled else "выключить"
    key=f"{case.match_name} {case.effect_version}"
    text=(f"Сохранённая настройка AE {scope.build}: {action} «{key}» после перезапуска. "
          "Все эффекты с этим ключом могут измениться. Это предварительный просмотр; файл не изменён.")
    return KeyReview("no_change" if old==enabled else "projected_one_byte",tuple(blockers),
                     scope.build,key,old,enabled,int(old!=enabled),before,after,True,text)


def preview_registered_key(snapshot, request, *, enabled):
    """Call only for the user's explicit one-row preview. Returns display data; never a grant.

    W3 still owns native write, private backup, durable journal and conflict gates. No method
    converts this result to a W3 preview. Actual approved per-build/profile AE round trip
    and a writer specifically authorized for shared-key semantics are still required.
    """
    case=_choose(snapshot,request,enabled)
    if case is None: return _unavailable("single_observed_bcc_case_required")
    try:
        with w0.open_registered_display(snapshot,request) as admission:
            if (admission.port is None or admission.reason!="ready" or admission.skipped or
                    admission.prefs_status!="pinned"):
                return _unavailable("registered_scope_unavailable")
            with admission.port.begin(request) as session:
                if session is None: return _unavailable("registered_scope_expired")
                return _inspect(session,request,case,enabled)
    except (aes._Unsupported, NativeUnavailable, TargetConflict, OSError, ValueError):
        return _unavailable("unsupported_or_changed_source")
