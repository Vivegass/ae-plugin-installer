"""On-demand removal impact, not an uninstall plan.

Opaque UI requests only. No plugin bytes, prefs, backups, product enumeration,
elevation or mutation. Native observations are discarded after each click.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import ExitStack
from pathlib import Path
from typing import NamedTuple
import unicodedata

from . import inventory as inv, native_ae_scope as scope, ui_preview as ui
from .uninstall import Revisions
from .win_targets import NativeUnavailable, TargetConflict, _Windows

MAX_SELECTED = 64
MAX_PARTS = 16
_ERRORS = (NativeUnavailable, TargetConflict, scope._Refusal, ValueError, OSError)
_ROOT = "Корень плагина или регистрация стандартного After Effects 2026 не подтверждены."
_STALE = "Файл изменился, недоступен или его физическая привязка неоднозначна. Обновите список."
_PRODUCT = ("Связь с зарегистрированным продуктом не подтверждена. Группа в списке не доказывает "
            "состав пакета. Штатный деинсталлятор не запускался.")
_CEP = ("Панель CEP: полный состав и принадлежность файлов не подтверждены. "
        "Папка не обходилась; размер и охват удаления неизвестны.")


class _Cancelled(Exception):
    pass


def _check_cancel(callback):
    if callback is not None and callback():
        raise _Cancelled()


def _label(row):
    # Display as literal text, neutralize bidi/line controls in untrusted names.
    return ''.join(c if not unicodedata.category(c).startswith('C') and c not in '<>&'
                   else '�' for c in row.relative.name[:255])


class _RegistrationText(NamedTuple):
    host: str
    local: str | None | bool
    shared: str | None | bool


def _exact_value(value):
    # None = missing; False = present but invalid; strings retain their spelling.
    if value is None or value is False:
        return value
    if type(value) is not type(Path()):
        raise scope._Refusal('unexpected_registration_type')
    return str(value)


class _Click:
    """One current non-elevated caller. Registry values can restrict, not nominate, paths."""
    def __init__(self, snapshot, stack, cancelled):
        self.stack = stack
        self.cancelled = cancelled
        self.w = _Windows()
        self.actor = scope.r._token(self.w)
        self.known = scope._known_context(self.w)
        self.host = self.known.program / 'Adobe' / 'Adobe After Effects 2026'
        self.local = self.host / 'Support Files' / 'Plug-ins'
        self.shared = self.known.program / 'Adobe' / 'Common' / 'Plug-ins' / '7.0' / 'MediaCore'
        if sum(str(x) == str(self.host) for x in snapshot.ae_hosts) != 1:
            raise scope._Refusal('host')
        self.reg = self._registered()
        if not self.reg or any(x.local is False and x.shared is False for x in self.reg):
            raise scope._Refusal('registration')
        self.pins = scope._Pins(self.w, stack)
        parent = self._root_handle(self.host / 'Support Files')
        self.stack.enter_context(scope.r._child(self.w, parent, 'AfterFX.exe'))

    def _registered(self):
        # Do not let WindowsPath.__eq__ merge distinct registry observations.
        # A multiset preserves counts, exact field types/spellings and is independent
        # of registry enumeration order. Validate each raw record before indexing.
        records = Counter()
        expected = str(self.host)
        for rec in scope._machine_records():
            if type(rec.host) is not type(self.host):
                raise scope._Refusal('unexpected_host_type')
            host = str(rec.host)
            if host.casefold() != expected.casefold():
                continue
            if host != expected:
                raise scope._Refusal('ambiguous_host_spelling')
            key = _RegistrationText(host, _exact_value(rec.local), _exact_value(rec.shared))
            records[key] += 1
        return records

    def _root_handle(self, path):
        # Supply only independently derived OS/registration locations to Pins.
        current = Path(path.anchor)
        for part in path.parts[1:]:
            _check_cancel(self.cancelled)
            current = current / part
            handle = self.pins.dir(current)
        return handle

    def current(self):
        self.pins._check()
        return (scope.r._token(self.w) == self.actor and scope._known_context(self.w) == self.known
                and self._registered() == self.reg)

    def inspect(self, row):
        root, parts = row.root, row.relative.parts
        if root.kind == 'ae_plugins':
            path, field = self.local, 'local'
            matches_host = str(root.host) == str(self.host)
        elif root.kind == 'mediacore':
            path, field = self.shared, 'shared'
            matches_host = root.host is None
        else:
            return None, _ROOT
        if (not matches_host or root.sid is not None or str(root.path) != str(path)
                or any(getattr(x, field) is not None and getattr(x, field) != str(path)
                       for x in self.reg)):
            return None, _ROOT
        parent = self._root_handle(path)
        # Pin every selected ancestor and leaf until report publication. No file
        # can move between identity/size collection and final scope check.
        chain = [scope.r._ids(self.w, parent)[0]]
        for part in parts[:-1]:
            _check_cancel(self.cancelled)
            parent = self.stack.enter_context(scope.r._child(self.w, parent, part, directory=True))
            chain.append(scope.r._ids(self.w, parent)[0])
        _check_cancel(self.cancelled)
        leaf = self.stack.enter_context(scope.r._child(self.w, parent, parts[-1]))
        record = scope.r._record(self.w, leaf, path, root.kind, parts, tuple(chain))
        if record.witness.physical_id != row.physical_id:
            return None, _STALE
        return record.witness.size, ''


class PreparedImpact:
    """Prepared from internal immutable PI04 scan. Construction performs no OS I/O."""
    def __init__(self, snapshot):
        if (type(snapshot) is not inv.InventorySnapshot or
                any(type(x) is not tuple for x in (snapshot.entries, snapshot.resources, snapshot.issues,
                                                  snapshot.root_reports, snapshot.ae_hosts)) or
                len(snapshot.entries) > 65536 or len(snapshot.resources) > 65536 or
                len(snapshot.root_reports) > 4096 or len(snapshot.ae_hosts) > 128):
            raise ValueError('unsupported inventory')
        self._snap = snapshot
        self._rows = {}
        self._duplicates = set()
        self._ids_at = defaultdict(set)
        self._locations = defaultdict(set)
        self._entry_count = Counter()
        self._resource_count = Counter()
        self._root_status = defaultdict(list)
        tokens = []
        for e in snapshot.entries:
            key = ui.subject_id(e)
            if key in self._rows:
                self._duplicates.add(key)
            self._rows[key] = e
            tokens.append(key)
            self._observe(e.physical_id, e.location)
            self._entry_count[e.physical_id] += 1
        for res in snapshot.resources:
            self._resource_count[res.id] += 1
            if res.identity_kind != 'file_id' or len(res.locations) != 1:
                self._resource_count[res.id] += 1
            for loc in res.locations:
                self._observe(res.id, loc)
        for rep in snapshot.root_reports:
            self._root_status[rep.root].append(rep.status)
        self._stamp = ui.snapshot_key(snapshot, tokens)
        self._ctx = ui.Context(Revisions(snapshot.revision, 'не проверялись', 'выбор в запросе',
                                         'метаданные по запросу'), 'не запрашивался для отчёта', self._stamp)

    @property
    def context(self):
        return self._ctx

    def _observe(self, key, location):
        place = str(location)
        self._ids_at[place.casefold()].add((place, key))
        self._locations[key].add(place)

    def _candidate(self, row):
        path = str(row.location)
        parts = row.relative.parts
        return (row.source == 'filesystem' and row.physical_presence == 'present'
                and row.identity_kind == 'file_id' and self._resource_count[row.physical_id] == 1
                and self._entry_count[row.physical_id] == 1 and self._locations[row.physical_id] == {path}
                and self._ids_at[path.casefold()] == {(path, row.physical_id)}
                and self._root_status[row.root] == ['scanned']
                and not row.relative.anchor and 0 < len(parts) <= MAX_PARTS
                and all(scope.r._component(p) for p in parts) and row.relative.suffix.lower() == '.aex')

    def __call__(self, request, *, cancelled=None):
        def blocked(message):
            return ui.Report(request, blocker=message)

        if (type(request) is not ui.Request or request.snapshot != self._stamp
                or request.revision != self._snap.revision or self._snap.cancelled):
            return blocked('Список устарел или сканирование отменено. Обновите список.')
        if len(request.selected) > MAX_SELECTED:
            return blocked('Выберите не более 64 файлов за один раз.')
        if any(t not in self._rows or t in self._duplicates for t in request.selected):
            return blocked('Выбранная строка отсутствует или неоднозначна.')
        items = []
        click = None
        attempted = False
        try:
            with ExitStack() as held:
                for token in request.selected:
                    _check_cancel(cancelled)
                    row = self._rows[token]
                    size = None
                    if request.kind == 'product':
                        reason = _PRODUCT
                    elif row.kind == 'cep':
                        reason = _CEP
                    elif row.kind != 'aex':
                        reason = 'Для этого типа состав и последствия удаления пока не проверяются.'
                    elif not self._candidate(row):
                        reason = 'Корень, расположение или физическая привязка строки неоднозначны.'
                    else:
                        if not attempted:
                            attempted = True
                            try:
                                click = _Click(self._snap, held, cancelled)
                            except _ERRORS:
                                pass
                        reason = _ROOT
                        if click is not None:
                            try:
                                size, reason = click.inspect(row)
                            except _ERRORS:
                                reason = _STALE
                    if size is not None:
                        hosts = ('Общий каталог MediaCore: возможны последствия для After Effects, Premiere Pro '
                                 'и других хостов; использование ими не проверено.' if row.root.kind == 'mediacore'
                                 else 'Каталог этой установки After Effects 2026.')
                        reason = (f'Один файл AEX, {size} байт. {hosts}\n'
                                  'В проектах возможен Missing Effect. Полный состав эффектов не подтвержден. '
                                  'Резервная копия этой проверкой не создана. Пакет целиком не затрагивается.')
                        if not self._snap.complete:
                            reason += ' Список неполный: общий охват неизвестен.'
                    items.append(ui.Item(token, size is not None, _label(row) + '\n' + reason))
                _check_cancel(cancelled)
                if click is not None and not click.current():
                    return blocked('Во время проверки изменился профиль или регистрация After Effects.')
                _check_cancel(cancelled)
                return ui.Report(request, tuple(items), context=self.context)
        except _Cancelled:
            return blocked('Проверка отменена.')
        except _ERRORS:
            return blocked('Не удалось подтвердить, что наблюдения ещё действительны.')

