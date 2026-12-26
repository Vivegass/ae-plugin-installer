"""Headless install-result controller (H9). NOT an authenticated transport.

There is deliberately no production caller, UAC launcher, process, socket,
registry, live profile, or default storage/observation port here. A future adapter
must independently bind the channel to the retained launched-process handle and
expected security context BEFORE dispatch, enforce deadlines and byte limits at
read time, separate control from text/prompts, keep all extracted directories until
end(), and obtain EOF and exit_code from that channel/process (never from a frame).
The source argument is an adapter-private object() identifying this verified
connection, NOT a process ID or a proof supplied by the worker. Run IDs and digests
correlate messages; knowing them does not authenticate a peer.

One owner thread drives one session. Plans/AE roots/extracted directories are
parent inputs. Only the exact sealed result stream goes to the optional parent
ports. Neither a worker report nor a matching file comparison establishes ownership.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from threading import get_ident
from typing import Callable
from uuid import uuid4

from . import core


_MAX_JOBS = 16
_MAX_FRAME = 512 * 1024
_MAX_WIRE = 2 * 1024 * 1024
_MAX_STREAM = 4 * 1024 * 1024
_NO_PEER = object()


def _need(condition):
    if not condition:
        raise ValueError("invalid_install_exchange")


def _encode(obj):
    parts = []
    remaining = _MAX_WIRE
    enc = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    for part in enc.iterencode(obj):
        remaining -= len(part)
        _need(remaining >= 0)
        parts.append(part)
    return "".join(parts).encode("ascii")


def _pairs(items):
    result = {}
    for key, value in items:
        _need(key not in result)
        result[key] = value
    return result


def _non_integer(_):
    raise ValueError("invalid_install_exchange")



_MAX_ROWS = 4096


def _json_size(value):
    # Upper bound for ordinary compact or default-spaced, ASCII-escaped JSON.
    # An adapter must not indent/pad its normal output; individual receives stay capped.
    return len(json.dumps(value, ensure_ascii=True, allow_nan=False))


def _response_capacity(plan, hosts, run, batch, i, ref):
    """Bound normal core.execute_result output from the frozen wire plan, without I/O."""
    info = dict(run=run, batch=batch, i=i, **ref)
    start = _json_size(dict(t="archive_start", **info))
    empty = dict(status="reboot_pending", steps=[], stopped=False, sandbox=False)
    envelope = _json_size(dict(t="archive_done", result=empty, **info))
    # Worst case for existing core outcomes, fixed reason strings (all <=32)
    # and any 32-bit Windows exit code. Include comma + space after each row.
    def row_size(step, index, kind, target):
        return 2 + _json_size(dict(step=step, action=index, kind=kind,
            status="reboot_pending", reason="x"*32, target=None, code=-9223372036854775808)
        ) + max(0, _json_size(target) - 4)

    maximum = _MAX_FRAME - envelope
    used = count = 0
    missing = not hosts and any(a.dest and a.dest.kind == "ae" for a in plan.actions)
    for step_index, step in enumerate(plan.steps):
        for j, a in enumerate(step.actions or ([None] if step.text else [])):
            index, kind = (j, a.kind) if a is not None else (None, "manual")
            dests = (a.dest.resolve(hosts) if not missing and kind in ("copy","zxp") and a.dest else ())
            for dest in dests or (None,):
                count += 1
                _need(count <= _MAX_ROWS)
                # copy uses the exact leaf; ZXP's validated manifest ID may be up to
                # 160 portable ASCII characters. Do not open the archive to learn it.
                target = None if dest is None else str(dest / (a.item.name if kind=="copy" else "x"*160))
                used += row_size(step_index, index, kind, target)
                _need(used <= maximum)
    _need(count > 0)  # this protocol does not accept a zero-row result
    used = max(used, row_size(-1, None, "worker", None))  # failed worker fallback
    _need(used <= maximum)
    return start + envelope + used


def _history_ack(ans):
    """Only a recognized typed ACK can positively confirm a write or pre-write refusal."""
    from .install_audit import AuditResult
    if type(ans) is AuditResult and type(ans.status) is str and type(ans.reason) is str:
        if ans.reason == "observation_only" and ans.status in ("recorded", "duplicate"):
            return ans.status
        if ((ans.status == "not_recorded" and ans.reason in ("unsupported_runtime", "unconfirmed_submission"))
                or (ans.status == "skipped" and ans.reason in ("sandbox", "elevated"))):
            return "not_recorded"
    # storage_unavailable may also mean that a commit succeeded but ACK was lost.
    return "unconfirmed"


@dataclass(frozen=True)
class Ports:
    """Optional ordinary-parent ports with H7/H5 signatures; no real default."""
    before: Callable | None = None
    after: Callable | None = None
    record: Callable | None = None


@dataclass(frozen=True)
class End:
    state: str
    reported: int = 0  # count of structurally validated archive_done messages, not installations
    install_statuses: tuple[str, ...] = ()
    history: tuple[str, ...] = ()
    retry: bool = False


class Session:
    def __init__(self, plans, roots, *, extracted_roots=(), ports=Ports()):
        _need(type(plans) in (list, tuple) and 1 <= len(plans) <= _MAX_JOBS)
        _need(type(roots) in (list, tuple) and len(roots) <= 32 and
              all(type(p) is type(Path()) and p.is_absolute() for p in roots))
        _need(type(extracted_roots) in (list, tuple) and len(extracted_roots) in (0, len(plans)) and
              all(p is None or type(p) is type(Path()) and p.is_absolute() for p in extracted_roots))
        _need(type(ports) is Ports and all(p is None or callable(p) for p in (ports.before, ports.after, ports.record)))
        self._hosts = tuple(roots)
        self._extracted = extracted_roots[0] if len(plans) == len(extracted_roots) == 1 else None
        self._ports = ports
        self._owner = get_ident()
        self._run = uuid4().hex
        self._ids = tuple(uuid4() for _ in plans)
        self._plans = []
        refs = []
        remaining = _MAX_WIRE
        host_names = [str(p) for p in roots]
        for op, plan in zip(self._ids, plans):
            _need(type(plan) is core.Plan and len(plan.steps) <= 256 and sum(len(s.actions) for s in plan.steps) <= 512)
            image = _encode(plan.to_dict())
            remaining -= len(image)
            _need(remaining >= 0)
            payload = json.loads(image)
            ref = hashlib.sha256(_encode([payload, host_names])).hexdigest()
            refs.append({"operation": op.hex, "plan_digest": ref})
            self._plans.append(image)
        self._refs = tuple((ref["operation"], ref["plan_digest"]) for ref in refs)
        self._batch = hashlib.sha256(_encode([self._run, refs])).hexdigest()
        self._wire = _encode({"v": 1, "run": self._run, "batch": self._batch,
                              "archives": refs, "plans": [json.loads(p) for p in self._plans],
                              "ae_roots": host_names, "sandbox": None})
        response_bytes = _json_size(dict(t="done", run=self._run, batch=self._batch))
        for i, ref in enumerate(refs):
            response_bytes += _response_capacity(self._plan(i), self._hosts, self._run, self._batch, i, ref)
            _need(response_bytes <= _MAX_STREAM)
        self._source = _NO_PEER
        self._phase = "ready"
        self._result = None
        self._outcomes = []
        self._pending = None
        self._seen_bytes = 0

    def _plan(self, i):
        # Reconstruct each time; a callback cannot change the approved wire or the next invocation.
        return core.Plan.from_dict(json.loads(self._plans[i]))

    def _retire(self, state, statuses=(), history=()):
        self._result = End(state, len(self._outcomes), tuple(statuses), tuple(history))
        self._phase = "closed"
        self._pending = None
        self._outcomes.clear()
        self._wire = b""
        self._plans.clear()
        self._extracted = None
        self._hosts = self._refs = self._ids = ()
        self._ports = Ports()
        self._source = _NO_PEER
        return self._result

    def _lost(self):
        return self._retire("partial_unconfirmed" if self._outcomes else "unknown")

    def _thread(self):
        if self._owner != get_ident():
            raise RuntimeError("single_thread_required")

    def dispatch(self, source):
        """For the adapter to send exactly once. Returns no bytes after abort/dispatch."""
        self._thread()
        if self._phase != "ready" or type(source) is not object or source is _NO_PEER:
            return None
        self._source = source
        self._phase = "preparing"
        p = self._plan(0)
        if (self._extracted is not None and str(p.root) == str(self._extracted)
                and self._ports.record and self._ports.before and self._ports.after):
            try:
                pending = self._ports.before(p, self._hosts, None, request_id=self._ids[0],
                                             extracted_root=self._extracted)
            except Exception:
                pending = None
            if self._phase != "preparing":
                return None
            self._pending = pending
        self._phase = "start"
        return self._wire

    def receive(self, source, frame):
        """Strict bounded JSON control frames only. Refusal is terminal after dispatch."""
        self._thread()
        if self._phase in ("ready", "preparing", "committing", "closed"):
            return False
        try:
            _need(source is self._source and type(frame) is bytes and 0 < len(frame) <= _MAX_FRAME)
            self._seen_bytes += len(frame)
            _need(self._seen_bytes <= _MAX_STREAM)
            data = json.loads(frame.decode("utf-8"), object_pairs_hook=_pairs,
                              parse_constant=_non_integer, parse_float=_non_integer)
            _need(type(data) is dict and data.get("run") == self._run and data.get("batch") == self._batch)
            t = data.get("t")
            base = {"t", "run", "batch"}
            i = len(self._outcomes)
            if t == "done":
                _need(set(data) == base and self._phase == "start" and i == len(self._plans))
                self._phase = "await_end"
            else:
                _need(t in ("archive_start", "archive_done") and i < len(self._plans))
                fields = base | {"i", "operation", "plan_digest"}
                _need(set(data) == (fields if t == "archive_start" else fields | {"result"}))
                _need(type(data["i"]) is int and data["i"] == i and
                      (data["operation"], data["plan_digest"]) == self._refs[i])
                if t == "archive_start":
                    _need(self._phase == "start")
                    self._phase = "result"
                else:
                    _need(self._phase == "result" and type(data["result"]) is dict and
                          type(data["result"].get("steps")) is list and len(data["result"]["steps"]) <= _MAX_ROWS)
                    out = core.RunResult.from_worker_dict(data["result"], self._plan(i), self._hosts, None)
                    _need(bool(out.steps))
                    self._outcomes.append(out)
                    self._phase = "start"
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
            self._lost()
            return False
        return True

    def abort(self, reason):
        """Parent signal. UAC refusal/cancel before dispatch differs from uncertain execution."""
        self._thread()
        if self._result is not None:
            return self._result
        _need(self._phase != "committing")
        if self._phase in ("ready", "preparing"):
            states = {"uac_refused": "uac_refused", "cancelled": "cancelled_before_dispatch",
                      "launch_failed": "not_dispatched"}
            return self._retire(states.get(reason, "not_dispatched"))
        return self._lost()

    def end(self, source, *, eof, exit_code):
        """Only for adapter-observed EOF and the actual retained process exit, never wire values."""
        self._thread()
        if self._result is not None:
            return self._result
        _need(self._phase != "committing")
        expected = 0 if all(out.succeeded for out in self._outcomes) else 1
        if not (source is self._source and self._phase == "await_end" and eof is True and
                type(exit_code) is int and exit_code == expected):
            return self._lost()
        self._phase = "committing"
        statuses = tuple(out.status for out in self._outcomes)
        history = []
        for i, out in enumerate(self._outcomes):
            obs = None
            if self._pending is not None and out.succeeded and not out.stopped:
                try:
                    obs = self._ports.after(self._pending, self._plan(i), out, self._hosts, None,
                                            request_id=self._ids[i])
                except Exception:
                    pass  # The underlying typed result may still be recorded.
                finally:
                    self._pending = None
            saved = "not_requested"
            if self._ports.record is not None:
                saved = "unconfirmed"
                try:
                    ans = self._ports.record(self._plan(i), out, self._hosts, None, request_id=self._ids[i],
                                             copy_observation=obs)
                    saved = _history_ack(ans)
                except Exception:
                    pass  # No retry of SQLite, the worker, or the installation.
            history.append(saved)
        return self._retire("completed", statuses, history)
