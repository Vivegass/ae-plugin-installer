"""Headless Pi router; catalog, history and preview never dispatch installation.

Run with python -m ae_plugin_installer.product_cli. Existing install and CEP
commands retain their separate contracts. A catalog ID is an observation,
never ownership or deletion authority.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import sys
from time import monotonic

SCHEMA = "pi-cli-v1"
OK, ERROR, INVALID, BLOCKED, PARTIAL = 0, 1, 2, 3, 4
_MAX_ROWS = 65536
_MAX_PAGE = 500
_MAX_SELECTED = 64
_KINDS = ("all", "aex", "prm", "blaceplugin", "cep", "ffx", "jsx", "jsxbin", "js", "ofx")
_ROOT_KINDS = ("ae_plugins", "mediacore", "scripts", "scriptui", "startup", "presets",
               "ofx", "cep_x86", "cep_x64", "cep_user")
_TOKEN = re.compile(r"entry-[0-9a-f]{64}\Z", re.ASCII)


class _Control:
    """Cooperative read budget; the native reader also enforces its own budget."""
    def __init__(self, seconds):
        self.deadline = monotonic() + seconds

    @property
    def cancelled(self):
        return monotonic() >= self.deadline

    def remaining(self):
        return max(0., self.deadline - monotonic())


def _inventory(control):
    # Same discovery/scan path as the GUI; no arbitrary caller roots.
    from . import inventory
    return inventory.scan(inventory.windows_roots(), cancelled=lambda: control.cancelled)


def _validate_scoped_locations(snapshot):
    """Pure lexical correspondence, not a filesystem or ownership check.

    The native scanner's normal entries/resources describe exact observed
    paths. Reject malformed projection data instead of reporting a foreign
    path as a complete scoped result. Never resolve/open a supplied locator.
    """
    from . import inventory
    if (type(snapshot.entries) is not tuple or type(snapshot.resources) is not tuple
            or len(snapshot.entries) > _MAX_ROWS or len(snapshot.resources) > _MAX_ROWS):
        raise ValueError("invalid scope projection")
    path_type = type(Path())

    def ordinary(part):
        return (type(part) is str and bool(part) and part not in (".", "..")
                and not part.endswith((" ", "."))
                and not any(ord(ch) < 32 or ch in '<>:"/\\|?*' for ch in part)
                and not Path(part).is_reserved())

    expected = {}
    for row in snapshot.entries:
        if (type(row) is not inventory.InventoryEntry or type(row.relative) is not path_type
                or type(row.physical_id) is not str or not row.physical_id
                or row.identity_kind not in ("file_id", "path_only")):
            raise ValueError("invalid scoped row")
        relative = row.relative
        parts = relative.parts
        if relative.anchor or relative.drive or not parts or not all(ordinary(p) for p in parts):
            raise ValueError("invalid scoped relative locator")
        location = row.location
        root = row.root.path
        if (type(location) is not path_type or location.parts != root.parts + parts
                or str(location) != str(root.joinpath(*parts))):
            raise ValueError("foreign scoped locator")
        key = (row.physical_id, row.identity_kind)
        expected.setdefault(key, set()).add(str(location))

    seen = set()
    for resource in snapshot.resources:
        if (type(resource) is not inventory.PhysicalResource or type(resource.id) is not str
                or resource.identity_kind not in ("file_id", "path_only")
                or type(resource.locations) is not tuple or not resource.locations
                or any(type(location) is not path_type for location in resource.locations)):
            raise ValueError("invalid scoped resource")
        key = (resource.id, resource.identity_kind)
        if key in seen or key not in expected or len(resource.locations) != len(expected[key]):
            raise ValueError("foreign or mismatched scoped resource")
        paths = {str(location) for location in resource.locations}
        if len(paths) != len(resource.locations) or paths != expected[key]:
            raise ValueError("foreign or mismatched scoped resource")
        seen.add(key)
    if seen != expected.keys():
        raise ValueError("missing scoped resource")


def _inventory_scoped(control, kind):
    """Scan only roots of an exact kind from normal discovery, never arbitrary paths.

    All discovered roots of this kind are retained, including multiple AE
    versions. Preserve the discovery host roster and issues for PreparedImpact.
    """
    from . import inventory
    discovered = inventory.windows_roots()
    if (type(discovered) is not inventory.Roots or kind not in _ROOT_KINDS
            or type(discovered.roots) is not tuple or len(discovered.roots) > 4096):
        raise ValueError("invalid scope")
    def root_stamp(root):
        if type(root) is not inventory.ScanRoot:
            raise ValueError("invalid discovery roots")
        return (root.kind, str(root.path), str(root.host) if root.host is not None else None, root.sid)
    exact = {root_stamp(root) for root in discovered.roots}
    unique = tuple(dict.fromkeys(discovered.roots))
    # WindowsPath equality may fold case; refuse incompatible exact spellings.
    if len(exact) != len(unique):
        raise ValueError("ambiguous discovery roots")
    selected = tuple(root for root in unique if root.kind == kind)
    omitted = Counter(root.kind for root in unique if root.kind != kind)
    narrowed = inventory.Roots(selected, discovered.ae_hosts, discovered.issues)
    snap = inventory.scan(narrowed, cancelled=lambda: control.cancelled)
    # Never present a row outside the requested discovered scope. Do not repair
    # or relabel incomplete/cancelled native snapshots.
    expected = frozenset(root_stamp(root) for root in selected)
    if (type(snap) is not inventory.InventorySnapshot
            or type(snap.root_reports) is not tuple
            or type(snap.entries) is not tuple or len(snap.entries) > _MAX_ROWS
            or type(snap.resources) is not tuple or len(snap.resources) > _MAX_ROWS
            or len(snap.root_reports) != len(expected)
            or frozenset(root_stamp(report.root) for report in snap.root_reports) != expected
            or tuple(map(str, snap.ae_hosts)) != tuple(map(str, discovered.ae_hosts))
            or not set(discovered.issues) <= set(snap.issues)
            or any(root_stamp(row.root) not in expected for row in snap.entries)):
        raise ValueError("foreign or incomplete scope")
    _validate_scoped_locations(snap)
    return snap, {"restricted": True, "root_kind": kind,
                  "selected_roots": len(selected), "omitted_roots": sum(omitted.values()),
                  "omitted_by_kind": dict(sorted(omitted.items()))}


def _history_port():
    # The read-only native port, not the import/writer module or Qt HistoryPane.
    from .native_user_history import current_user_history
    return current_user_history()


def _impact(snapshot):
    from .removal_impact import PreparedImpact
    return PreparedImpact(snapshot)


def _integer(lower, upper):
    def parse(value):
        try:
            n = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError("expected an integer") from None
        if not lower <= n <= upper:
            raise argparse.ArgumentTypeError(f"expected {lower}..{upper}")
        return n
    return parse


def _search(value):
    if len(value) > 256:
        raise argparse.ArgumentTypeError("search must be <=256 characters")
    return value


def _id(value):
    if not _TOKEN.fullmatch(value):
        raise argparse.ArgumentTypeError("expected the exact entry-<64 lowercase hex> ID from list")
    return value


def _registration_id(value):
    if not re.fullmatch(r"reg-[0-9a-f]{64}",value,re.ASCII):
        raise argparse.ArgumentTypeError("expected the exact reg-<64 lowercase hex> ID from packages list")
    return value


def _page(parser):
    parser.add_argument("--offset", type=_integer(0, _MAX_ROWS), default=0,
                        help="rows to skip (default 0)")
    parser.add_argument("--limit", type=_integer(1, _MAX_PAGE), default=100,
                        help="maximum returned rows, 1..500 (default 100)")


def _scope_args(parser):
    parser.add_argument("--root-kind", choices=_ROOT_KINDS,
                        help="only this discovered root kind, not a path; result is scoped, not global")
    parser.add_argument("--scan-seconds", type=_integer(5, 60), default=15,
                        help="cooperative discovery/scan budget 5..60 seconds (default 15)")


def _json(parser):
    parser.add_argument("--json", action="store_true", help="one pi-cli-v1 JSON object")


def _ids(parser):
    parser.add_argument("--id", action="append", required=True, type=_id,
                        help="exact catalog ID; repeat for up to 64 distinct observations")


def _parser():
    parser = argparse.ArgumentParser(prog="pi-cli", allow_abbrev=False,
        description="Pi AE Plugin Installer: installed inventory, indexed history, read-only preview and explicit delegated operations.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("install", allow_abbrev=False, help="forward the existing installer CLI arguments")
    commands.add_parser("cep", allow_abbrev=False, help="forward the separate interactive CEP CLI")
    commands.add_parser("aex", allow_abbrev=False, help="explicit human Explorer handoff of one examined AEX")
    p = commands.add_parser("list", allow_abbrev=False, help="read installed inventory (local discovered roots only)")
    p.add_argument("--kind", choices=_KINDS, default="all")
    p.add_argument("--search", type=_search, default="")
    _scope_args(p); _page(p); _json(p)
    p = commands.add_parser("history", allow_abbrev=False, help="read existing indexed history (no import)")
    p.add_argument("--source", choices=("all", "receipts", "legacy"), default="all")
    _page(p); _json(p)
    p = commands.add_parser("preview", allow_abbrev=False, help="read-only check of exact catalog IDs")
    _scope_args(p); _ids(p); _json(p)
    p = commands.add_parser("remove", allow_abbrev=False, help="report unavailable protected file removal (never executes)")
    _ids(p); _json(p)
    p = commands.add_parser("packages", allow_abbrev=False,
                            help="read registered packages or explicitly hand off to Windows Installed Apps")
    _json(p)  # legacy bare command remains a read-only refusal
    package_commands=p.add_subparsers(dest="package_action")
    q=package_commands.add_parser("list",allow_abbrev=False,help="read supported product registrations")
    _json(q)
    q=package_commands.add_parser("handoff",allow_abbrev=False,
        help="interactive whole-product review, open Windows list only, then read-only registration check")
    q.add_argument("registration_id",type=_registration_id)
    return parser


def _result(command, status, message, data=None):
    """Stable envelope for our read-only commands only, never delegated runs."""
    return {"schema": SCHEMA, "command": command, "status": status, "message": message,
            "read_only": True, "can_execute": False, "data": data or {}}


def _emit(output, as_json):
    if as_json:
        print(json.dumps(output, ensure_ascii=True, separators=(",", ":"), allow_nan=False))
    else:
        try:
            sys.stdout.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass
        print(f"[{output['status']}] {output['command']}: {output['message']}")
        d = output["data"]
        # Quote metadata as data rather than uncontrolled control sequences.
        def quote(value):
            return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        for r in d.get("rows", ()):
            if output["command"] == "list":
                print(f"{r['kind']:<12} {quote(r['name'])}  {r['id']}  {quote(r['path'])}")
            elif output["command"] == "packages":
                print(f"{quote(r['name'])}  {quote(r['publisher'])}  {quote(r['version'])}  "
                      f"{r['scope']}  {r['registry_view']}  {r['id']}")
            elif r["source"] == "receipts":
                e = r["event"]
                print(f"receipts  {e['sequence']}  {quote(e['event_type'])}  "
                      f"{quote(r['package'])}  {quote(e['utc'])}  {quote(e['data'])}")
            else:
                print(f"legacy  {r['slot']}:{r['generation']}:{r['line_no']}  "
                      f"{quote(r['time_local'])}  {quote(r['status'])}")
        for r in d.get("items", ()):
            print(f"{r['id']}  {'observed' if r['included'] else 'unverified'}  {quote(r['text'])}")
        for key in ("total", "offset", "limit", "returned", "complete", "cancelled",
                    "scope_complete", "scope", "sources", "roots", "issues", "issues_total", "issues_truncated",
                    "blocker", "note", "missing_or_ambiguous"):
            if key in d:
                print(f"{key}: {json.dumps(d[key], ensure_ascii=False, allow_nan=False)}")
        print("Read-only. No files changed; IDs are observations, not removal authority.")


def _blocked(command, message, data=None):
    return BLOCKED, _result(command, "BLOCKED", message, data)


def _snapshot(args):
    from . import inventory
    control = _Control(float(args.scan_seconds))
    if args.root_kind is None:
        snapshot = _inventory(control)
        scope = {"restricted": False, "root_kind": None, "omitted_roots": 0, "omitted_by_kind": {}}
    else:
        snapshot, scope = _inventory_scoped(control, args.root_kind)
    if type(snapshot) is not inventory.InventorySnapshot:
        raise ValueError("invalid inventory")
    if len(snapshot.entries) > _MAX_ROWS or len(snapshot.resources) > _MAX_ROWS or len(snapshot.root_reports) > 4096:
        raise ValueError("inventory beyond supported bounds")
    if not scope["restricted"]:
        scope["selected_roots"] = len(snapshot.root_reports)
    scope["scan_seconds"] = args.scan_seconds
    return snapshot, scope


def _coverage(snapshot, scope):
    # A complete narrowed scan still says nothing about other roots or aliases.
    scoped_complete = snapshot.complete and (not scope["restricted"] or scope["selected_roots"] > 0)
    return {
        "complete": scoped_complete and not scope["restricted"],
        "scope_complete": scoped_complete, "scope": scope, "cancelled": snapshot.cancelled,
        "roots": [{"kind": r.root.kind, "path": str(r.root.path), "status": r.status}
                  for r in snapshot.root_reports],
        "issues": [{"code": i.code, "path": str(i.path), "source": i.source}
                   for i in snapshot.issues[:200]],
        "issues_total": len(snapshot.issues), "issues_truncated": len(snapshot.issues) > 200,
    }


def _row_id(row):
    from .ui_preview import subject_id
    return subject_id(row)


def _entry(row, token, ambiguous):
    version = row.manifest.version if row.manifest is not None else None
    # Preserve exact paths and IDs; bound freeform manifest version.
    version_truncated = isinstance(version, str) and len(version) > 128
    return {
        "id": token, "ambiguous_id": ambiguous,
        "name": row.relative.name, "path": str(row.location), "kind": row.kind,
        "root_kind": row.root.kind, "group": list(row.group),
        "version": version[:128] if version_truncated else version,
        "version_truncated": version_truncated,
        "native_status": row.native_status,
        "origin": getattr(row, "display_origin", "unknown"),
        "origin_confidence": getattr(row, "origin_confidence", "unknown"),
        "registered_product_observed": row.product_id is not None,
        "can_execute": False,
    }


def _paging(rows, args):
    page = rows[args.offset:args.offset + args.limit]
    return {"total": len(rows), "offset": args.offset, "limit": args.limit,
            "returned": len(page), "rows": page}


def _list(args):
    snapshot, scope = _snapshot(args)
    ids = tuple(_row_id(row) for row in snapshot.entries)
    counts = Counter(ids)
    q = args.search.strip().casefold()
    rows = []
    for row, token in zip(snapshot.entries, ids):
        if args.kind != "all" and row.kind != args.kind:
            continue
        if q and q not in (" ".join(row.group) + " " + str(row.location) + " " + token).casefold():
            continue
        rows.append(_entry(row, token, counts[token] != 1))
    output = _paging(rows, args)
    output.update(_coverage(snapshot, scope))
    ambiguous = any(n != 1 for n in counts.values())
    output["ambiguous_ids"] = ambiguous
    output["scope_complete"] &= not ambiguous
    complete = output["complete"] and not ambiguous
    output["complete"] = complete
    output["note"] = ("Read-only observations. A new scan may invalidate IDs. For a faster scoped check, "
                      "list with the row's root_kind as --root-kind, then preview using the fresh IDs "
                      "and same --root-kind. IDs never authorize removal.")
    if scope["restricted"]:
        output["note"] += " Other root kinds/aliases were not checked; not global inventory."
        if scope["selected_roots"] == 0:
            return _blocked("list", "No discovered roots of this kind; not proof of absence.", output)
    status = "OK" if complete else "PARTIAL"
    if complete:
        message = "Inventory observed."
    elif scope["restricted"] and output["scope_complete"]:
        message = "Selected root kind fully scanned; other roots/cross-root aliases unknown."
    else:
        message = "Inventory incomplete/ambiguous; not proof of absence."
    return (OK if complete else PARTIAL), _result("list", status, message, output)


def _receipt(row):
    from .user_history_store import ReceiptObservation
    if type(row) is not ReceiptObservation or type(row.event) is not dict:
        raise ValueError("invalid receipt observation")
    e = row.event
    if type(e.get("sequence")) is not int or type(e.get("event_type")) is not str or type(e.get("utc")) is not str:
        raise ValueError("invalid receipt observation")
    payload = e.get("data")
    if type(payload) is not dict:
        raise ValueError("invalid receipt observation")
    # Store already sanitizes its payload; keep only public fields anyway.
    safe = {}
    for key in ("status", "intent"):
        if type(payload.get(key)) is str:
            safe[key] = payload[key]
    for key in ("verified", "sandbox"):
        if type(payload.get(key)) is bool:
            safe[key] = payload[key]
    if type(payload.get("step_count")) is int:
        safe["step_count"] = payload["step_count"]
    return {"source": "receipts", "package": row.package,
            "event": {"sequence": e["sequence"], "event_type": e["event_type"],
                      "utc": e["utc"], "data": safe}}


def _legacy(row):
    from .legacy_history import HistoryRow
    if type(row) is not HistoryRow:
        raise ValueError("invalid legacy observation")
    # No target_token, raw source TXT, linked path or implied ownership.
    return {"source": "legacy", "slot": row.source.value, "generation": row.generation,
            "line_no": row.line_no, "time_local": row.time_local, "status": row.status,
            "possible_copy": row.possible_copy}


def _history(args):
    from .inventory import InventorySnapshot
    from .user_history_store import Unavailable
    names = ("receipts", "legacy") if args.source == "all" else (args.source,)
    source_results = {}
    rows = []
    # History-only: no inventory scan or false 'file not installed' inference.
    empty = InventorySnapshot("history-only", (), (), (), (), (), True)
    port = _history_port()
    for name in names:
        try:
            control = _Control(3.)
            observed = port.receipts(control) if name == "receipts" else port.legacy(empty, control)
            if type(observed) is not tuple or len(observed) > 32768:
                raise ValueError("invalid history projection")
            converted = [_receipt(r) if name == "receipts" else _legacy(r) for r in observed]
            if control.cancelled:
                raise Unavailable("budget_expired")
        except Unavailable:
            source_results[name] = "BLOCKED"
        except Exception:
            # Unknown provider diagnostics (paths, SQLite errors) stay private.
            source_results[name] = "ERROR"
        else:
            rows.extend(converted)
            source_results[name] = "OK"
    output = _paging(rows, args)
    output["sources"] = source_results
    output["note"] = ("Only existing read-only indexes. Empty results do not prove no installs. "
                      "Legacy history has no current-file join; no TXT import or database creation.")
    good = sum(value == "OK" for value in source_results.values())
    if good == len(names):
        code, status, message = OK, "OK", "Existing indexed observations."
    elif good:
        code, status, message = PARTIAL, "PARTIAL", "One history source was unavailable; rows are incomplete."
    elif any(value == "ERROR" for value in source_results.values()):
        code, status, message = ERROR, "ERROR", "No history source could be read."
    else:
        code, status, message = BLOCKED, "BLOCKED", "Existing history storage is not available in this scope."
    return code, _result("history", status, message, output)


def _preview(args):
    from . import ui_preview
    snapshot, scope = _snapshot(args)
    coverage = _coverage(snapshot, scope)
    coverage["note"] = ("Read-only check. For a faster scoped check, relist and preview using the "
                        "same --root-kind and fresh IDs; --scan-seconds is bounded 5..60.")
    if scope["restricted"]:
        coverage["note"] += " Other root kinds/cross-root aliases were not checked."
        if scope["selected_roots"] == 0:
            return _blocked("preview", "No discovered roots of this kind; list again.", coverage)
    if snapshot.cancelled:
        return _blocked("preview", "Inventory scan was cancelled or timed out; list again.", coverage)
    ids = Counter(_row_id(row) for row in snapshot.entries)
    if any(n != 1 for n in ids.values()):
        coverage["scope_complete"] = coverage["complete"] = False
    selected = tuple(args.id)
    if any(ids[token] != 1 for token in selected):
        return _blocked("preview", "Missing, stale or ambiguous IDs; list again.",
                        {**coverage, "missing_or_ambiguous": [t for t in selected if ids[t] != 1]})
    stamp = ui_preview.snapshot_key(snapshot)
    req = ui_preview.Request(snapshot.revision, stamp, 0, "artifact", selected)
    port = _impact(snapshot)
    context = port.context
    if (type(context) is not ui_preview.Context or context.snapshot != stamp
            or context.revisions.inventory != snapshot.revision):
        return _blocked("preview", "The current read-only preview context could not be verified.", coverage)
    budget = _Control(10.)
    report = port(req, cancelled=lambda: budget.cancelled)
    if (budget.cancelled or context != port.context or type(report) is not ui_preview.Report
            or not report.matches(req, context) or type(report.blocker) is not str):
        return _blocked("preview", "The read-only preview changed or could not be verified.", coverage)
    output = {**coverage, "items": []}
    output["note"] += " No backup, quarantine, deletion or authority was created."
    if report.blocker:
        output["blocker"] = report.blocker
        return _blocked("preview", "Read-only check stopped; no files changed.", output)
    output["items"] = [{"id": item.subject, "included": item.included, "text": item.text}
                       for item in report.items]
    included = sum(item.included for item in report.items)
    if not included:
        return _blocked("preview", "No selected file could be verified; no files changed.", output)
    if included == len(selected) and scope["restricted"] and coverage["scope_complete"]:
        return PARTIAL, _result("preview", "PARTIAL",
            "Scoped read-only check complete; other roots/cross-root aliases unknown; no files changed.", output)
    if included != len(selected) or not coverage["complete"]:
        return PARTIAL, _result("preview", "PARTIAL", "Only part of the check was verified; no files changed.", output)
    return OK, _result("preview", "OK", "Read-only check complete; no files changed.", output)


def _packages_list(_args):
    from . import registered_products as rp
    cat=rp.discover()
    empty={"rows":[],"scope":"current_user_and_machine","complete":False,
           "membership_verified":False}
    if (type(cat) is not rp.Catalog or cat.complete is not True
            or type(cat.stamp) is not str or not re.fullmatch(r"[0-9a-f]{64}",cat.stamp)
            or type(cat.rows) is not tuple or len(cat.rows)>64):
        return _blocked("packages", "Не подтверждён список регистраций Windows; это не означает, что программы отсутствуют.",empty)
    rows=[]
    seen=set()
    for r in cat.rows:
        if (type(r) is not rp.Registration or r.hive not in ("HKLM","HKCU") or r.view not in ("32","64")
                or (r.sid is not None if r.hive=="HKLM" else not rp.v._sid(r.sid))
                or not rp._group(r.publisher,r.name) or not rp._text(r.version,128)
                or not rp._text(r.subkey,255) or any(c in r.subkey for c in "\\/")
                or type(r.msi) is not bool or not (r.install_location=="" or rp._text(r.install_location,1024))
                or r.id in seen):
            return _blocked("packages","Не подтверждены точные строки регистраций Windows.",empty)
        seen.add(r.id)
        rows.append({"id":r.id,"name":r.name,"publisher":r.publisher,"version":r.version,
                     "scope":"machine" if r.hive=="HKLM" else "current_user",
                     "registry_view":r.view,"msi_reported":r.msi})
    data={**empty,"rows":rows,"complete":True,"catalog_stamp":cat.stamp,
          "coverage":"bounded_known_Maxon_Boris_registrations_only"}
    return OK,_result("packages","OK",
        "Проверены регистрации поддерживаемых пакетов Maxon/Boris FX. Состав файлов и хостов не подтверждён; ничего не удалялось.",data)


def _open_registered_settings():
    """Fixed Microsoft Settings URI only. No executable, arguments or elevation."""
    if sys.platform!="win32":
        return False
    # Documented general Apps & Features page, NOT a preselected MSI or
    # uninstall command. The person selects and confirms in Windows.
    try:
        os.startfile("ms-settings:appsfeatures")
    except OSError:
        return False
    return True


def _manual_terminal():
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (AttributeError,OSError,ValueError):
        return False


def _manual_line(text):
    print(text,flush=True)


def _manual_notice(text):
    try:
        _manual_line(text)
    except (OSError,ValueError):
        pass


def _manual_answer(expected):
    return sys.stdin.readline(256) in (expected+"\n",expected+"\r\n")


def _package_handoff(token):
    # This is a separate human-text command. It never uses the installer,
    # CEP, MSI dispatch, vendor.reconcile or the protected file controller.
    from . import registered_products as rp
    if not _manual_terminal():
        _manual_notice("Отказ: для перехода к штатному интерфейсу нужен интерактивный терминал ввода и вывода.")
        return BLOCKED
    handed_off=False
    try:
        session=rp.ManualProductSession()
        offer=session.prepare(token)
        if (type(offer) is not rp.ManualOffer or type(offer.registration) is not rp.Registration
                or offer.registration.id!=token):
            _manual_notice("Отказ: точная регистрация не подтверждена.")
            return BLOCKED
        row=offer.registration
        scope="для компьютера" if row.hive=="HKLM" else "для текущего пользователя"
        _manual_line("ЖУРНАЛ: проверка одного зарегистрированного пакета.")
        _manual_line(f"{row.name} | {row.publisher} | {row.version} | {scope} | вид реестра {row.view}")
        _manual_line("Точная регистрация: "+row.id)
        if offer.identity is not None:
            _manual_line("MSI-идентичность подтверждена: "+offer.identity.code)
        else:
            _manual_line("Подтверждена только запись регистрации, не идентичность MSI.")
        _manual_line("Выбор касается продукта целиком. Состав установленных файлов и используемые хосты не подтверждены.")
        if rp._group(row.publisher,row.name)=="maxon":
            _manual_line("Современный Red Giant — общий установщик Universe, Magic Bullet, Trapcode и VFX; не выбирайте целый Red Giant, если нужен лишь один эффект.")
            _manual_line("Штатная альтернативная инструкция Maxon App: https://support.maxon.net/hc/en-us/articles/212508807-How-do-I-uninstall-my-products")
        elif rp._group(row.publisher,row.name)=="boris":
            _manual_line("Штатная альтернативная инструкция Boris FX Hub: https://support.borisfx.com/hc/en-us/articles/50622350459661-How-do-I-reinstall-or-uninstall-a-product")
        _manual_line("Pi откроет только общий список приложений Windows. Самостоятельно сверьте название, издателя и версию; удаление подтверждается в штатном интерфейсе.")
        expected="HANDOFF "+token
        _manual_line("Чтобы подтвердить ОДИН переход в Windows, введите точно: "+expected)
        if not _manual_terminal() or not _manual_answer(expected) or not _manual_terminal():
            _manual_notice("ЖУРНАЛ: переход отменён. Pi ничего не удалял.")
            return BLOCKED
        if not session.recheck(offer):
            _manual_notice("ЖУРНАЛ: регистрация или выбор изменились; переход не выполнен.")
            return BLOCKED

        # A failed/uncertain Settings opening is not a removal result.
        handed_off=True
        if _open_registered_settings() is not True:
            _manual_notice("ЖУРНАЛ: Windows не подтвердила открытие списка. Pi ничего не удалял. Откройте Параметры → Приложения → Установленные приложения вручную.")
            return BLOCKED
        _manual_line("ЖУРНАЛ: Windows приняла запрос открытия общего списка. Pi ничего не удалял.")
        _manual_line("После действий в штатном интерфейсе введите CHECK, чтобы перечитать именно эту регистрацию. Другой ответ оставит результат непроверенным.")
        if not _manual_terminal() or not _manual_answer("CHECK"):
            _manual_notice("ЖУРНАЛ: регистрация после внешней операции не проверена. Полное удаление не подтверждено.")
            return PARTIAL
        result=session.observe(offer)
        if (type(result) is not rp.ManualObservation or result.registration_id!=row.id
                or type(result.msi_checked) is not bool
                or result.status not in ("registration_absent","registration_present","registration_changed","not_verified")
                or (result.status!="not_verified" and result.msi_checked!=(offer.identity is not None))):
            _manual_notice("ЖУРНАЛ: не удалось подтвердить точную регистрацию после внешней операции.")
            return PARTIAL
        _manual_line("ЖУРНАЛ: "+{
            "registration_absent":"Точная регистрация отсутствует в проверенных областях Windows.",
            "registration_present":"Та же регистрация по-прежнему присутствует.",
            "registration_changed":"Регистрация или связанная MSI-идентичность изменена либо неоднозначна.",
            "not_verified":"Не удалось получить согласованную повторную проверку регистрации."
        }[result.status])
        _manual_line("Полное удаление пакета и его файлов не подтверждено. Pi не запускал деинсталлятор и не получает его код завершения.")
        return OK if result.status=="registration_absent" else PARTIAL
    except (Exception,KeyboardInterrupt):
        if handed_off:
            _manual_notice("ЖУРНАЛ: результат перехода или последующей проверки не подтверждён. Не считайте пакет удалённым.")
            return PARTIAL
        _manual_notice("Отказ: точная регистрация или подтверждение перехода недоступны. Pi ничего не удалял.")
        return BLOCKED


_INSTALL_HELP = """usage: pi-cli install [paths ...] [--dry-run] [--yes] [--ae VERSION|all]
                      [--password P] [--sandbox DIR] [--ofx | --no-ofx]

Forwards the original ae_plugin_installer.cli unchanged. Paths default to the
current directory. --dry-run shows the installation plan; --sandbox is the
existing test mode. Actual installation may request administrator elevation;
legacy exit 2 can mean a UAC handoff, not confirmed installation. This
delegated command has its own human-text output and exit contract, not JSON.
"""


def _delegated(argv):
    command, rest = argv[0], argv[1:]
    if command == "install":
        if rest in (["--help"], ["-h"]):
            print(_INSTALL_HELP.rstrip())
            return OK
        from . import cli
        return cli.main(rest)
    if command == "aex":
        from . import aex_handoff_cli
        return aex_handoff_cli.main(rest)
    try:
        # Import only on explicit CEP command; no generic executor fallback.
        from . import cep_cli as cep
    except ImportError:
        code, result = _blocked("cep", "The separate CEP CLI is not available in this build.")
        _emit(result, False)
        return code
    return cep.main(rest)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("install", "cep", "aex"):
        return _delegated(argv)
    parser = _parser()
    try:
        args = parser.parse_args(argv)
        if args.command in ("preview", "remove") and (
                len(args.id) > _MAX_SELECTED or len(set(args.id)) != len(args.id)):
            parser.error("select 1..64 distinct IDs")
        if args.command=="packages" and args.package_action=="handoff" and args.json:
            parser.error("interactive handoff has human-text output only")
    except SystemExit as exc:
        # argparse help/usage retains its standard stdout/stderr and code.
        return int(exc.code)
    try:
        if args.command == "list":
            code, result = _list(args)
        elif args.command == "history":
            code, result = _history(args)
        elif args.command == "preview":
            code, result = _preview(args)
        elif args.command == "remove":
            code, result = _blocked("remove",
                "Protected individual-file removal is unavailable. Use the separate CEP CLI for eligible CEP; catalog IDs are not consent or authority.")
        elif args.command=="packages" and args.package_action=="list":
            code, result = _packages_list(args)
        elif args.command=="packages" and args.package_action=="handoff":
            return _package_handoff(args.registration_id)
        else:
            code, result = _blocked("packages",
                "Choose packages list, then an explicit packages handoff registration ID. Bare packages never performs a handoff or removal.")
    except KeyboardInterrupt:
        code, result = ERROR, _result(args.command, "CANCELLED", "Read cancelled; no files changed.")
    except Exception:
        code, result = ERROR, _result(args.command, "ERROR", "Read unavailable or invalid; no files changed.")
    _emit(result, args.json)
    return code


if __name__ == "__main__":
    sys.exit(main())

