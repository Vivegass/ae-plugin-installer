"""Human-only handoff of ONE examined AEX to Windows Explorer.

No plugin mutation, elevation, copy, delete, move, destination input, recovery
command, or persisted authority. Observations apply only to the original
directory entry in the current interactive session. Shell selection is not a
quarantine receipt or a claim that the user acted.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import json
from pathlib import Path
import sys

from . import product_cli as C


_MAX_BYTES = 64 * 1024 * 1024


class _Refused(ValueError):
    pass


def _need(condition):
    if not condition:
        raise _Refused("unverified handoff context")


@dataclass(frozen=True)
class _Observation:
    authority: tuple
    chain: tuple
    roster: tuple
    fs_id: str | None
    generation: str | None
    state: object | None


@dataclass
class _Dispatch:
    attempted: bool = False
    accepted: bool = False


def _parser():
    p = argparse.ArgumentParser(prog="pi-cli aex", allow_abbrev=False,
        description="Inspect one AEX and explicitly hand its selection to Windows Explorer; no file changes by Pi.")
    sub = p.add_subparsers(dest="action", required=True)
    handoff = sub.add_parser("handoff", allow_abbrev=False)
    handoff.add_argument("--root-kind", required=True, action="append", choices=("mediacore", "ae_plugins"))
    handoff.add_argument("--id", required=True, action="append", type=C._id,
                         help="one exact fresh entry-ID obtained from list in the same root kind")
    handoff.add_argument("--scan-seconds", action="append", type=C._integer(5, 60))
    return p


def _selected(args):
    from . import inventory as I, ui_preview as P
    snapshot, scope = C._snapshot(args)
    _need(type(snapshot) is I.InventorySnapshot and scope["restricted"] and scope["selected_roots"]
          and scope["root_kind"] == args.root_kind and not snapshot.cancelled)
    # Scope guard already checks exact resource/locator correspondence.
    matches = tuple(r for r in snapshot.entries if P.subject_id(r) == args.id)
    _need(len(matches) == 1)
    row = matches[0]
    _need(type(row) is I.InventoryEntry and row.kind == "aex" and row.root.kind == args.root_kind)
    stamp = P.snapshot_key(snapshot)
    request = P.Request(snapshot.revision, stamp, 0, "artifact", (args.id,))
    reader = C._impact(snapshot)
    context = reader.context
    _need(type(context) is P.Context and context.snapshot == stamp and
          context.revisions.inventory == snapshot.revision)
    budget = C._Control(10.)
    report = reader(request, cancelled=lambda: budget.cancelled)
    _need(not budget.cancelled and context == reader.context and type(report) is P.Report and
          report.matches(request, context) and not report.blocker and
          len(report.items) == 1 and report.items[0].included is True)
    return snapshot, row


def _show_exact_selection(path):
    """Fixed standard, unelevated Shell selection; never execute the AEX.

    Microsoft SHOpenFolderAndSelectItems: full item PIDL, cidl=0, flags=0.
    ILCreateFromPathW is MAX_PATH bounded; exact filesystem roundtrip required.
    The caller retains the verified read handles until the API returns.
    """
    import ctypes as T
    from ctypes import wintypes as W
    text = str(path)
    _need(sys.platform == "win32" and type(path) is type(Path()) and
          path.is_absolute() and len(path.drive) == 2 and path.drive[1] == ":" and
          path.suffix.casefold() == ".aex" and len(text.encode("utf-16-le")) // 2 < 260)
    ole = T.WinDLL("ole32", winmode=0x800)
    shell = T.WinDLL("shell32", winmode=0x800)
    initialize = ole.CoInitializeEx
    initialize.argtypes = [T.c_void_p, W.DWORD]
    initialize.restype = T.c_int32
    uninitialize = ole.CoUninitialize
    uninitialize.argtypes = []
    uninitialize.restype = None
    create = shell.ILCreateFromPathW
    create.argtypes = [W.LPCWSTR]
    create.restype = T.c_void_p
    path_from = shell.SHGetPathFromIDListW
    path_from.argtypes = [T.c_void_p, W.LPWSTR]
    path_from.restype = W.BOOL
    select = shell.SHOpenFolderAndSelectItems
    select.argtypes = [T.c_void_p, W.UINT, T.c_void_p, W.DWORD]
    select.restype = T.c_int32
    free = shell.ILFree
    free.argtypes = [T.c_void_p]
    free.restype = None
    _need(initialize(None, 2) in (0, 1))  # COINIT_APARTMENTTHREADED
    try:
        item = create(text)
        _need(bool(item))
        try:
            roundtrip = T.create_unicode_buffer(260)
            _need(path_from(item, roundtrip) and roundtrip.value == text)
            _need(select(item, 0, None, 0) == 0)  # S_OK: request accepted, no action by Pi
        finally:
            free(item)
    finally:
        uninitialize()


def _observe(snapshot, row, *, expected=None, dispatch=None):
    return _inspect(snapshot, row, expected=expected, dispatch=dispatch,
                    confirmed=C._manual_terminal)


def _inspect(snapshot, row, *, expected=None, dispatch=None, confirmed):
    """Exact original entry only, in existing read-only native AE scope.

    No raw user paths. All native handles are read-only and closed before
    control returns to a human. A bounded complete parent listing twice, a
    namespace-change watch, exact native lookup and scope checks are required.
    """
    from contextlib import ExitStack
    from . import removal_impact as R, native_ae_scope as S
    from . import native_user_history as N, win_targets as nt
    # Reuse the already used read-only, fail-closed directory enumerator.
    from .cep_directory_fixture import _children
    budget = C._Control(10.)
    _need((expected is None) == (dispatch is None))
    root, parts = row.root, row.relative.parts
    _need(row.kind == "aex" and row.source == "filesystem" and row.identity_kind == "file_id"
          and row.physical_presence == "present" and not row.relative.anchor and 0 < len(parts) <= R.MAX_PARTS
          and all(S.r._component(p) for p in parts) and row.relative.suffix.casefold() == ".aex")
    name = parts[-1]
    with ExitStack() as held:
        click = R._Click(snapshot, held, lambda: budget.cancelled)
        w = click.w
        with N._authority(w) as actor:
            session, sep, luid = actor.logon.partition(":")
            _need(bool(sep) and click.actor == (actor.sid, f"session-{session}-logon-{luid}"))
            # Same exact registration restrictions as PreparedImpact.
            if root.kind == "mediacore":
                base, field = click.shared, "shared"
                _need(root.host is None)
            elif root.kind == "ae_plugins":
                base, field = click.local, "local"
                _need(str(root.host) == str(click.host))
            else:
                raise _Refused("unsupported root kind")
            _need(root.sid is None and str(root.path) == str(base)
                  and all(getattr(reg, field) is None or getattr(reg, field) == str(base)
                          for reg in click.reg))
            authority = (actor.sid, actor.logon, str(actor.path), click.actor,
                         str(click.known.profile), str(click.known.roaming),
                         str(click.known.program), frozenset(click.reg.items()))
            # Reopen the exact registered root with directory-list rights,
            # compare to the pinned original. No DELETE or write access.
            root_pin = click._root_handle(base)
            parent_pin = click._root_handle(base.parent)
            directory = w.relative(parent_pin, base.name, kind="dir", access=nt._DIR | nt._READ, share=3)
            held.callback(w.close, directory)
            native = S.r._ids(w, directory)[0]
            _need(native == S.r._ids(w, root_pin)[0])
            handles, parents = [directory], [native]
            for part in parts[:-1]:
                _need(not budget.cancelled)
                directory = w.relative(directory, part, kind="dir", access=nt._DIR | nt._READ, share=3)
                held.callback(w.close, directory)
                handles.append(directory)
                parents.append(S.r._ids(w, directory)[0])
            _need(len(set(parents)) == len(parents) and all(p.volume == native.volume for p in parents))
            chain = tuple(p.key for p in parents)
            watch = N._Watch(directory, held)
            first = _children(w, directory)
            _need(not budget.cancelled and watch.clean()
                  and not any(member != name and member.casefold() == name.casefold() for member in first))
            leaf = w.relative(directory, name, kind="file", access=nt._READ, share=1, missing=True)
            fs_id = generation = state = None
            if leaf is None:
                # Missing=True returns only a precise native not-found result.
                _need(name not in first)
            else:
                held.callback(w.close, leaf)
                _need(name in first and first[name] is False and w._facts(leaf)[0] <= _MAX_BYTES)
                record = S.r._record(w, leaf, base, root.kind, parts, tuple(parents))
                state = w.file_state(leaf)[0]
                _need(type(state) is nt.NativeState and state.proof.size == record.witness.size
                      and state.proof.identity == w.identity(leaf)
                      and not budget.cancelled
                      and S.r._record(w, leaf, base, root.kind, parts, tuple(parents)) == record)
                fs_id, generation = record.witness.physical_id, record.witness.generation
            _need(_children(w, directory) == first and watch.clean() and not budget.cancelled and
                  tuple(S.r._ids(w, h)[0].key for h in handles) == chain and click.current())
            with N._authority(w) as again:
                _need(again.sid == actor.sid and again.logon == actor.logon
                      and str(again.path) == str(actor.path) and watch.clean())
            evidence = _Observation(authority, chain, tuple(sorted(first.items())), fs_id, generation, state)
            if dispatch is not None:
                _need(type(expected) is _Observation and evidence == expected and state is not None
                      and fs_id == row.physical_id and confirmed() and not budget.cancelled)
                dispatch.attempted = True
                _show_exact_selection(row.location)
                dispatch.accepted = True
            return evidence


def _classify(before, after, name):
    """Classify only this original name and same admitted parent."""
    if (type(before) is not _Observation or type(after) is not _Observation
            or before.state is None or before.authority != after.authority or before.chain != after.chain):
        return "unknown"
    if after.state is None:
        return ("absent" if after.fs_id is None and after.generation is None and
                after.roster == tuple(x for x in before.roster if x[0] != name) else "unknown")
    if after.roster != before.roster:
        return "unknown"
    if after.fs_id == before.fs_id and after.state == before.state:
        # Windows rename can update change-time/generation. Exact physical ID,
        # content and read state metadata still have to match.
        return "same"
    if (after.state.proof.sha256 == before.state.proof.sha256
            and after.state.proof.size == before.state.proof.size):
        return "content_match_not_original"
    return "unknown"


def _line(text):
    C._manual_line(text)


def _notice(text):
    C._manual_notice(text)


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    if len(args.id) != 1 or len(args.root_kind) != 1 or len(args.scan_seconds or ()) > 1:
        parser.error("select exactly one ID and root kind, one optional scan budget")
    args.id, args.root_kind = args.id[0], args.root_kind[0]
    args.scan_seconds = args.scan_seconds[0] if args.scan_seconds else 15
    if not C._manual_terminal():
        _notice("Отказ: требуется интерактивный терминал пользователя. Pi ничего не перемещал.")
        return C.BLOCKED
    dispatch = _Dispatch()
    try:
        snapshot, row = _selected(args)
        before = _observe(snapshot, row)
        _need(before.state is not None and before.fs_id == row.physical_id)
        # JSON quoting keeps on-disk names literal, not a command or markup.
        path = json.dumps(str(row.location), ensure_ascii=False)
        _line("Выбран один AEX: " + path)
        _line("ID наблюдения: " + args.id)
        _line("Размер: " + str(before.state.proof.size) + " байт; SHA-256: " + before.state.proof.sha256)
        _line("Pi только запросит выделение этого файла в Проводнике Windows. Никакого удаления или резервного копирования.")
        _line("MediaCore может использоваться и другими приложениями. Не подтверждено, что это самостоятельный продукт или что его безопасно удалять.")
        _line("Если вы самостоятельно решили выполнить поддерживаемое ручное действие, закройте использующие плагин приложения; соблюдайте права Windows.")
        _line("При отказе Windows остановитесь. Pi не меняет права и не запрашивает повышение.")
        challenge = "OPEN " + args.id
        _line("Для запроса выделения именно этого файла введите точно: " + challenge)
        if not C._manual_terminal() or not C._manual_answer(challenge) or not C._manual_terminal():
            _notice("Отмена: запрос Проводнику не отправлен. Файлы не изменены Pi.")
            return C.BLOCKED
        _observe(snapshot, row, expected=before, dispatch=dispatch)
        _need(dispatch.accepted)
        _line("Windows приняла запрос выделения файла. Фактическое выделение и любые действия пользователя не подтверждены.")
        _line("Pi отпустил прочитанные файлы. После самостоятельного действия введите CHECK, чтобы проверить только исходное имя; любой другой ответ завершает сеанс.")
        if not C._manual_terminal() or not C._manual_answer("CHECK") or not C._manual_terminal():
            _notice("UNKNOWN: последующая проверка не выполнена. Pi не удалял файл.")
            return C.PARTIAL
        after = _observe(snapshot, row)
        status = _classify(before, after, row.relative.name)
        if status != "absent":
            if status == "same":
                _line("НАБЛЮДЕНИЕ: тот же файл по-прежнему присутствует в исходном каталоге.")
            elif status == "content_match_not_original":
                _line("UNKNOWN: совпадают байты, но исходный объект или его метаданные не подтверждены.")
            else:
                _line("UNKNOWN: исходное имя, объект, каталог или состав не подтверждены.")
            return C.PARTIAL
        _line("НАБЛЮДЕНИЕ: исходное имя отсутствует в том же проверенном каталоге.")
        _line("Местоположение вне исходного каталога неизвестно. Это не карантин, удаление Pi или доказательство деинсталляции.")
        _line("Если вы самостоятельно вернули файл, введите RESTORE CHECK для проверки исходного объекта; другой ответ оставляет только наблюдение отсутствия.")
        if not C._manual_terminal() or not C._manual_answer("RESTORE CHECK") or not C._manual_terminal():
            return C.OK  # verified *source absence only*
        restored = _observe(snapshot, row)
        status = _classify(before, restored, row.relative.name)
        if status == "same":
            _line("НАБЛЮДЕНИЕ: исходное имя, физический ID, содержимое и проверенные метаданные совпадают.")
            _line("Pi не перемещал и не восстанавливал файл. Это наблюдение исходного объекта после ручного действия.")
            return C.OK
        if status == "content_match_not_original":
            _line("UNKNOWN: содержимое совпало; исходный физический объект или метаданные не подтверждены.")
        else:
            _line("UNKNOWN: восстановление исходного объекта не подтверждено.")
        return C.PARTIAL
    except (Exception, KeyboardInterrupt):
        if dispatch.attempted:
            _notice("UNKNOWN: запрос выделения или повторная проверка не подтверждены. Pi ничего не перемещал.")
            return C.PARTIAL
        _notice("Отказ: не удалось подтвердить точную строку, файл, каталог или согласие. Pi ничего не перемещал.")
        return C.BLOCKED


if __name__ == "__main__":
    raise SystemExit(main())

