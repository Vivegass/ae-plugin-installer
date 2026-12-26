"""Persist non-authoritative install diagnostics after a validated, completed submission.

No source archive, destination, registry, plugin or external process is opened here.
The writer reuses the bounded native user-store transaction, not the install worker.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import uuid

from . import core, native_user_import as storage, user_history_store as H


@dataclass(frozen=True)
class AuditResult:
    status: str
    reason: str


@dataclass(frozen=True)
class _Submission:
    rid: str
    package: str
    payload: str
    stopped: bool
    rows: tuple
    final_status: str


class _Control:
    cancelled = False
    def remaining(self):
        return H.MAX_WORK


def _supported():
    return os.name == "nt" and all(hasattr(sqlite3.Connection, name) for name in
                                     ("serialize", "deserialize", "setlimit"))


def _json(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _path_text(path):
    # Descriptive only. Don't resolve, open, hash or otherwise inspect a live target.
    text = str(path)
    if (not path.is_absolute() or len(path.drive) != 2 or not path.drive[0].isascii() or
        not path.drive[0].isalpha() or path.drive[1] != ":" or len(text) > 1024 or
        any(not c.isprintable() for c in text) or
        any(part in (".", "..") or ":" in part for part in path.parts[1:])):
        return None
    return text


def _bound_target(plan, roots, row):
    # Copy names originate entirely in the submitted plan. ZXP bundle names are
    # read by the worker from the manifest, not independently known by the parent;
    # retain only its known install-root slot, never the claimed bundle path.
    if row.kind not in ("copy", "zxp") or row.target is None:
        return None
    a = plan.steps[row.step].actions[row.action]
    observed = Path(row.target)
    for dest in a.dest.resolve(roots):
        candidate = dest/a.item.name if row.kind == "copy" else dest
        if observed == candidate or row.kind == "zxp" and observed.parent == dest:
            return _path_text(candidate)
    raise ValueError("unbound_target")


def _prepare(plan, result, roots, request_id, *, copy_observation=None):
    if (type(plan) is not core.Plan or type(result) is not core.RunResult or
        type(request_id) is not uuid.UUID or type(roots) not in (tuple,list) or len(roots)>64 or
        len(plan.steps)>2048 or len(result.steps)>4096 or
        sum(len(step.actions) for step in plan.steps)>4096 or
        any(not isinstance(root,Path) for root in roots)):
        raise ValueError("invalid_submission")
    typed = core.RunResult.from_worker_dict(result.to_dict(),plan,roots,None)
    if not typed.steps:
        raise ValueError("no_results")
    # Keep only a digest for exact idempotency; instructions, warnings, original
    # archive directory, command lines and registry/body text never go in SQLite.
    h = hashlib.sha256()
    size = 0
    encoder = json.JSONEncoder(sort_keys=True,separators=(",",":"),allow_nan=False)
    for chunk in encoder.iterencode([plan.to_dict(),[str(r) for r in roots],typed.to_dict()]):
        size += len(chunk)
        if size > 2*1024*1024:
            raise ValueError("plan_too_large")
        h.update(chunk.encode("ascii"))

    rows=[]; details=[]
    for i,r in enumerate(typed.steps):
        if r.kind not in ("copy","zxp","manual","reg","run","worker"):
            raise ValueError("unsupported_action_kind")
        if r.code is not None and not -2**31 <= r.code < 2**32:
            raise ValueError("unsupported_exit_code")
        reported = r.status.value
        # Even a successful API call is not a verified copy/leaf/backup receipt.
        status = "needs_review" if reported in ("applied","no_change","prepared","planned") else reported
        evidence = ("copy_api_returned" if reported=="applied" and r.kind=="copy" else
                    "unpack_api_returned" if reported=="applied" and r.kind=="zxp" else
                    "process_exit" if r.code is not None and r.kind in ("run","reg") else
                    "not_executed" if reported=="skipped" or r.reason=="no_ae_target" else
                    "unverified")
        details.append(dict(ordinal=i,step=r.step,action=r.action,kind=r.kind,reported_status=reported,
                            reason=r.reason,status=status,evidence=evidence,target=_bound_target(plan,roots,r),
                            code=r.code))
        rows.append((i,r.step,r.action,r.kind,status,r.reason,r.code))
    states={row[4] for row in rows}
    final_status=next(s for s in ("failed","cancelled","reboot_pending","needs_review","skipped") if s in states)
    label=H._display_name(plan.archive.name)
    audit={"version":1,"submission_digest":h.hexdigest(),"package":label,
           "stopped":typed.stopped,"steps":details}
    if copy_observation is not None:
        from .install_origin import for_audit
        optional=for_audit(copy_observation,request_id,h.hexdigest(),details)
        if optional is not None:
            audit["copy_observation"]=optional
            if len(_json({"install_audit":audit}))>512*1024:
                del audit["copy_observation"]  # never lose the underlying completed-job report
    payload=_json({"install_audit":audit})
    if len(payload)>512*1024:raise ValueError("report_too_large")
    return _Submission(request_id.hex,label,payload,typed.stopped,tuple(rows),final_status)


def _append(c,sid,s):
    # One short SQLite transaction, with unique IDs isolated from PI02 live runs.
    # No ReceiptStore.begin_run, write slot, operation, owner, backup, or claim.
    run,inst,report=("h5-"+v+"-"+s.rid for v in ("run","instance","report"))
    old=c.execute("SELECT run_id,payload FROM reports WHERE id=?",(report,)).fetchone()
    if old is not None:
        if old!=(run,s.payload):
            raise H.Unavailable("conflicting_request")
        return "duplicate"
    c.execute("INSERT INTO instances(id,label) VALUES(?,?)",(inst,s.package))
    c.execute("INSERT INTO runs(id,instance_id,intent,actor_sid,final_status) VALUES(?,?,'install',?,?)",
              (run,inst,sid,s.final_status))
    c.execute("INSERT INTO reports(id,run_id,sandbox,stopped,payload) VALUES(?,?,0,?,?)",
              (report,run,int(s.stopped),s.payload))
    c.executemany("INSERT INTO report_steps(report_id,ordinal,step,action,kind,status,reason,code) VALUES(?,?,?,?,?,?,?,?)",
                  ((report,*r) for r in s.rows))
    utc=datetime.now(timezone.utc).isoformat()
    events=(("begin",run,{"instance_id":inst,"intent":"install"}),
            ("report",report,{"run_id":run,"sandbox":False,"step_count":len(s.rows)}),
            ("finish",run,{"status":s.final_status}))
    c.executemany("INSERT INTO events(event_type,subject,request_id,data,utc) VALUES(?,?,?,?,?)",
                  ((tag,subject,s.rid,_json(data),utc) for tag,subject,data in events))
    return "recorded"


def record_completed(plan,result,roots,sandbox,*,request_id,copy_observation=None):
    """Call once in the ordinary parent, after the exact submitted job completed."""
    try:
        if sandbox is not None or (type(result) is core.RunResult and result.sandbox):
            return AuditResult("skipped","sandbox")
        if core.is_admin():
            return AuditResult("skipped","elevated")
        if not _supported():
            return AuditResult("not_recorded","unsupported_runtime")
        submission=_prepare(plan,result,roots,request_id,copy_observation=copy_observation)
    except Exception:
        return AuditResult("not_recorded","unconfirmed_submission")
    try:
        return AuditResult(storage._perform(None,_Control(),audit=submission),"observation_only")
    except Exception:
        # Never disclose raw worker input, exception paths, commands or secrets.
        return AuditResult("not_recorded","storage_unavailable")
