"""Ordinary interactive user's CEP quarantine console.

    python -m ae_plugin_installer.cep_cli list
    python -m ae_plugin_installer.cep_cli quarantine PANEL_KEY
    python -m ae_plugin_installer.cep_cli history
    python -m ae_plugin_installer.cep_cli inspect OPERATION_ID
    python -m ae_plugin_installer.cep_cli restore OPERATION_ID

Only the existing current-user native CEP service is called. No install CLI,
arbitrary paths, elevation, filesystem commands, permanent deletion or replay.
"""
from __future__ import annotations

import argparse
import re
import sys
from time import monotonic

from . import native_cep_admission as A, native_cep_quarantine as Q
from . import user_history_store as H, win_targets as nt

OK = 0
USAGE = 2       # argparse
REFUSED = 3     # no apply was dispatched
REVIEW = 4      # ambiguous, or independent observation is not confirmed

_KEY = re.compile(r"[0-9a-f]{64}", re.ASCII)
_OP = re.compile(r"op-[0-9a-f]{32}", re.ASCII)
_BUNDLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", re.ASCII)
_PHASES = frozenset(("needs_review", "prepared_needs_review",
                     "quarantined_recorded", "restore_prepared_needs_review",
                     "restored_recorded"))
_SCOPE = "entire_current_folder_including_user_settings_and_late_files"
_RACE = "host_start_cannot_be_excluded"


class _Rejected(ValueError):
    """Fixed reason code, not provider diagnostics."""


def _need(condition, reason="invalid_reply"):
    if not condition:
        raise _Rejected(reason)


class _Control:
    # Each explicit native read/apply gets a separate bounded budget.
    # H._Budget applies its existing stricter limit and performs its own checks.
    def __init__(self):
        self.deadline = monotonic() + H.MAX_WORK

    @property
    def cancelled(self):
        return monotonic() >= self.deadline

    def remaining(self):
        return max(0., self.deadline-monotonic())


def _exact(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _arg(pattern, description):
    def checked(value):
        if not _exact(value, pattern):
            raise argparse.ArgumentTypeError(description)
        return value
    return checked


def _display(value):
    # Reject terminal escape/bidi/control effects without changing identifiers.
    return "".join(ch if ch.isprintable() else f"\\u{ord(ch):04x}" for ch in value)


def _line(text=""):
    print(text, flush=True)


def _notice(text):
    # A closed pipe must not turn a dispatch into an apparent refusal/success.
    try:
        _line(text)
    except (OSError, ValueError):
        pass


# Only exact, reviewed provider codes/labels are translated. None identifies
# a concrete path or SID. In particular a generic refusal in an earlier run
# cannot be reconstructed from these translations.
_REASONS = {
    "no_interactive_shell": "Не подтверждён обычный интерактивный сеанс Windows.",
    "shell_unavailable": "Не удалось открыть процесс интерактивной оболочки для проверки.",
    "not_original_interactive_user": "Токен не совпадает с интерактивным пользователем Windows.",
    "unsupported_token": "Не подтверждён требуемый обычный токен пользователя (в том числе проверяются повышенные права).",
    "unsupported_user": "Не подтверждён поддерживаемый идентификатор пользователя.",
    "noninteractive_token": "Не подтверждён интерактивный сеанс токена пользователя.",
    "impersonating_thread": "Подмена токена не допускается.",
    "thread_token_unverified": "Не удалось подтвердить отсутствие подмены токена потока.",
    "principal_changed": "Не совпали данные проверяемого пользователя или сеанса.",
    "known_folder_unavailable": "Windows не предоставила проверяемую папку профиля.",
    "redirected_profile": "Профиль или LocalAppData не соответствует поддерживаемому прямому расположению.",
    "redirected_cep_home": "Профиль CEP перенаправлен или не подтверждён.",
    "unexpected_home_layout": "Структура AppData текущего профиля не соответствует поддерживаемой.",
    "not_a_fixed_local_volume": "Не подтверждён фиксированный локальный том.",
    "mapped_volume": "Не подтверждено прямое соответствие пути локальному тому Windows.",
    "volume_unavailable": "Не удалось открыть корень проверяемого тома.",
    "not_plain_ntfs": "Не подтверждён обычный локальный том NTFS без перенаправления.",
    "unverified_user_volume": "Не подтверждены единый том и различные физические объекты профиля.",
    "wrong_owner": "Не подтверждён ожидаемый владелец или дескриптор безопасности одного из объектов.",
    "unprotected_acl": "Не подтверждён допустимый формат или защита списка прав доступа (DACL).",
    "unrecognized_dacl": "Формат списка прав доступа не распознан.",
    "unsupported_ace": "Одна из записей списка прав доступа имеет неподдерживаемый формат.",
    "untrusted_writer": "Не подтверждено, что запись разрешена только допустимым субъектам.",
    "nonprivate_reader": "Не подтверждена требуемая изоляция личного хранилища.",
    "noncanonical_private_acl": "Права личного хранилища не соответствуют проверяемой политике.",
    "unsupported_panel_layout_or_hosts": "Поддерживается только отдельная папка CEP с совпадающим bundle ID и хозяином AEFT.",
    "unsupported_cep_hosts": "Не поддерживаются другие хосты Adobe.",
    "host_open_or_unknown": "Не подтверждено, что After Effects и CEP закрыты.",
    "host_changed": "Состояние хоста Adobe изменилось или не подтверждено.",
    "stale_or_hosts_unclear": "Состояние панели или хостов не подтверждено.",
    "stale_or_unknown_panel": "Панель не найдена в свежем списке или изменилась.",
    "invalid_selection": "Выбранный идентификатор не соответствует одной панели в свежем списке.",
    "invalid_opaque_key": "Не подтверждён точный ключ панели.",
    "panel_changed": "Панель изменилась во время проверки.",
    "member_changed": "Один из объектов изменился во время проверки.",
    "namespace_changed": "Состав каталога изменился во время проверки.",
    "observation_changed": "Повторная проверка объекта не совпала с первой.",
    "repeated_identity": "Физический идентификатор объекта повторился.",
    "destination_occupied": "Исходное или целевое имя уже занято.",
    "different_panel": "Не совпал физический идентификатор папки панели.",
    "different_object_after_move": "После переноса не подтверждён прежний физический объект.",
    "different_volume": "Не подтверждено расположение карантина на том же томе.",
    "different_vault_volume": "Не подтверждено расположение хранилища на том же томе.",
    "changed_since_confirmation": "Состав панели изменился после предпросмотра.",
    "tree_changed_before_move": "Дерево папки изменилось перед переносом.",
    "contents_changed_during_move": "Содержимое папки изменилось во время переноса.",
    "confirmation_expired": "Срок подтверждения истёк.",
    "expired_or_unapproved_confirmation": "Подтверждение устарело или недействительно.",
    "scope_changed": "Изменилась проверяемая область или данные пользователя.",
    "snapshot_capacity_or_alias": "Не подтверждён состав в пределах допустимого объёма или обнаружен алиас.",
    "snapshot_metadata_capacity": "Метаданные снимка превышают допустимый предел.",
    "tree_budget": "Дерево панели превышает поддерживаемые пределы.",
    "tree_budget_or_alias": "Дерево превышает предел проверки или содержит неоднозначные объекты.",
    "operation_limit": "Достигнут предел записей карантина.",
    "cancelled": "Проверка отменена или истёк её лимит времени.",
    "unknown_operation": "Не найдена точная запись карантина.",
    "unknown_operation_or_origin": "Не подтверждена запись карантина или исходный каталог.",
    "not_restorable": "Запись не допускает восстановление.",
    "incomplete_or_ambiguous_transaction": "Запись переноса неполна или неоднозначна.",
    "origin_or_backup_unverified": "Не подтверждён исходный объект или его резервная копия.",
    "recovery_evidence_changed": "Данные восстановления изменились или не подтверждены.",
    "record_not_verified": "Не удалось независимо проверить сохранённые данные записи.",
    "damaged_record": "Данные записи не прошли проверку.",
    "invalid_vault_entries": "Не подтверждён состав хранилища карантина.",
    "invalid_vault_lock": "Не подтверждена блокировка хранилища карантина.",
    "missing_vault": "Ожидаемое хранилище карантина не найдено или не подтверждено.",
    "missing_vault_member": "Не найден ожидаемый член хранилища карантина.",
    "not_observed": "Текущий объект в карантине не подтверждён.",
    "receipt_binding_changed": "Запись не совпадает с исходной проверенной папкой или её содержимым.",
    "invalid_reply": "Служба не вернула согласованные данные.",
}

# These exact fixed messages originate in the shared Windows handle reader.
# Never display a dynamic native exception string, even if it looks familiar.
_CONFLICT_REASONS = {
    "reparse, hardlink, pending deletion or wrong type": ("native_object_type", "Не подтверждены тип объекта, отсутствие ссылок и состояние удаления."),
    "case, alias or namespace mismatch": ("native_exact_name", "Не подтверждено точное имя или пространство имён объекта."),
    "case-sensitive or unsupported fixture directory": ("native_directory_case", "Не подтверждён поддерживаемый режим регистра имён каталога."),
    "alternate or unconfirmed streams": ("native_streams", "Не подтверждены допустимые файловые потоки."),
    "unavailable owner/group/DACL": ("native_security_descriptor", "Не удалось прочитать владельца и список прав доступа."),
    "empty physical identity": ("native_identity", "Не получен устойчивый физический идентификатор объекта."),
    "unsupported Windows basename": ("native_basename", "Имя объекта не соответствует поддерживаемому формату Windows."),
    "reserved or oversized Windows basename": ("native_basename", "Имя объекта зарезервировано или превышает допустимую длину."),
    "unknown policy or SACL authority required": ("native_security_policy", "Не подтверждена поддерживаемая политика безопасности объекта."),
    "unsupported source security/audit policy": ("native_security_policy", "Политика безопасности объекта не поддерживается."),
    "unsupported directory attributes": ("native_directory_attributes", "Не подтверждены допустимые атрибуты каталога."),
    "directory streams unsupported": ("native_directory_streams", "Не подтверждены допустимые потоки каталога."),
    "oversized directory enumeration": ("native_directory_budget", "Список каталога превышает предел проверки."),
    "invalid directory record": ("native_directory_record", "Windows вернула неподтверждённую запись каталога."),
    "bad directory offset": ("native_directory_record", "Windows вернула неприменимую структуру списка каталога."),
    "truncated directory record": ("native_directory_record", "Запись каталога получена не полностью."),
    "ambiguous file": ("native_ambiguous_file", "Не подтверждён однозначный физический файл."),
    "physical metadata changed during read": ("native_metadata_changed", "Метаданные объекта изменились во время чтения."),
    "source changed before parser read": ("native_metadata_changed", "Объект изменился перед чтением."),
    "parser byte/metadata evidence changed": ("native_metadata_changed", "Не совпали содержимое или метаданные объекта при повторной проверке."),
    "file exceeds parser read budget": ("native_read_budget", "Файл превышает допустимый предел чтения."),
    "source grew during read": ("native_metadata_changed", "Размер файла увеличился во время чтения."),
    "destination occupied": ("native_destination_occupied", "Целевое имя занято."),
}

_NATIVE_FIXED = {
    "fixture requires 64-bit Windows": ("native_64bit_required", "Для этой проверки требуется 64-разрядная Windows."),
    "directory enumeration failed": ("native_directory_unavailable", "Не удалось получить подтверждённый список каталога."),
}

# Windows APIs already provide bounded numeric status in this exact format.
# Translate the label only from the fixed allowlist, not from arbitrary text.
_NATIVE_WIN_LABELS = {
    "process token": ("native_token_open", "Не удалось открыть токен процесса."),
    "current process token": ("native_token_open", "Не удалось открыть токен текущего процесса."),
    "token details": ("native_token_info", "Не удалось получить свойства токена."),
    "token SID": ("native_token_info", "Не удалось подтвердить идентификатор пользователя токена."),
    "token elevation": ("native_token_info", "Не удалось проверить повышение прав токена."),
    "token user": ("native_token_info", "Не удалось получить данные пользователя из токена."),
    "SID": ("native_token_info", "Не удалось подтвердить идентификатор пользователя."),
    "owner/group/DACL": ("native_security_descriptor", "Не удалось прочитать владельца и список прав доступа."),
    "convert bounded owner/group/DACL": ("native_security_descriptor", "Не удалось разобрать дескриптор безопасности."),
    "create private fixture descriptor": ("native_security_descriptor", "Не удалось подготовить требуемый дескриптор личного хранилища."),
    "exact open name": ("native_exact_name", "Не удалось прочитать точное имя открытого объекта."),
    "directory case policy": ("native_directory_case", "Не удалось проверить режим регистра имён каталога."),
    "stream enumeration": ("native_streams", "Не удалось проверить файловые потоки."),
    "seek source": ("native_file_read", "Не удалось подготовить чтение проверяемого файла."),
    "read bounded source block": ("native_file_read", "Не удалось прочитать проверяемые данные файла."),
    "confirm file end": ("native_file_read", "Не удалось подтвердить конец файла."),
    "seek": ("native_file_io", "Не удалось установить позицию в проверяемом объекте."),
    "write fixture block": ("native_vault_write", "Не удалось подтвердить запись данных хранилища."),
    "fixture length": ("native_vault_write", "Не удалось подтвердить размер записи хранилища."),
    "flush fixture": ("native_vault_write", "Не удалось подтвердить сохранение данных хранилища."),
}
for _name in ("handle info 0", "handle info 1", "handle info 9", "handle info 18"):
    _NATIVE_WIN_LABELS[_name] = ("native_handle_info", "Не удалось получить проверяемые метаданные объекта.")


def _known_reason(code, text, status=None):
    return f"{text} [код: {code}" + (f"; {status}]" if status is not None else "]")


def _reason(exc):
    kind = type(exc)
    code = exc.args[0] if kind in (H.Unavailable, _Rejected, nt.NativeUnavailable, nt.TargetConflict) and len(exc.args) == 1 else None
    if type(code) is not str:
        code = None
    if kind in (H.Unavailable, _Rejected):
        if code in _REASONS:
            return _known_reason(code, _REASONS[code])
        return "Служба остановила проверку; точная причина не распознана."
    if kind is nt.TargetConflict:
        if code in _CONFLICT_REASONS:
            return _known_reason(*_CONFLICT_REASONS[code])
        match = re.fullmatch(r"(fixture open conflict|destination occupied/busy|NTFS refused directory rename): ([0-9a-f]{8})", code or "", re.ASCII)
        if match:
            name, number = match.groups()
            label, text = {
                "fixture open conflict": ("native_open_conflict", "Windows не подтвердила открытие проверяемого объекта из-за конфликта."),
                "destination occupied/busy": ("native_destination_conflict", "Windows не подтвердила перенос в целевое имя."),
                "NTFS refused directory rename": ("native_rename_refused", "NTFS не подтвердила перенос папки."),
            }[name]
            return _known_reason(label, text, "NTSTATUS 0x"+number.upper())
        return "Проверяемый объект не прошёл нативную проверку; точная причина не распознана."
    if kind is nt.NativeUnavailable:
        if code in _NATIVE_FIXED:
            return _known_reason(*_NATIVE_FIXED[code])
        match = re.fullmatch(r"(NtCreateFile|handle-relative native no-replace): ([0-9a-f]{8})", code or "", re.ASCII)
        if match:
            name, number = match.groups()
            label, text = {
                "NtCreateFile": ("native_open", "Windows не подтвердила открытие проверяемого объекта."),
                "handle-relative native no-replace": ("native_rename", "Windows не подтвердила перенос без замены."),
            }[name]
            return _known_reason(label, text, "NTSTATUS 0x"+number.upper())
        match = re.fullmatch(r"([^:\r\n]{1,64}): WinError ([0-9]{1,10})", code or "", re.ASCII)
        if match:
            name, number = match.groups()
            if name in _NATIVE_WIN_LABELS and int(number) <= 0xffffffff:
                label, text = _NATIVE_WIN_LABELS[name]
                return _known_reason(label, text, "WinError "+str(int(number)))
        return "Нативная проверка не завершилась; точная причина не распознана."
    return "Не удалось подтвердить безопасную операцию; точная причина не получена."


def _catalog():
    cat = A.current_user_cep().discover(_Control())
    _need(type(cat) is A.Catalog and type(cat.panels) is tuple
          and type(cat.unsupported) is int and cat.unsupported >= 0)
    keys = set()
    for panel in cat.panels:
        _need(type(panel) is A.Panel and _exact(panel.key, _KEY)
              and type(panel.folder) is str and bool(panel.folder)
              and _exact(panel.bundle, _BUNDLE) and type(panel.hosts) is tuple
              and all(type(host) is str for host in panel.hosts)
              and panel.key not in keys)
        keys.add(panel.key)
    return cat


def _show_catalog():
    cat = _catalog()
    _line("Пользовательские CEP-панели (кандидаты, не разрешения на удаление):")
    for p in cat.panels:
        layout = ("нужен отдельный предпросмотр"
                  if p.folder == p.bundle and p.hosts == ("AEFT",)
                  else "карантин этой конфигурации не поддерживается")
        _line(f"{p.key} | {_display(p.folder)} | bundle {_display(p.bundle)} | "
              f"{_display(', '.join(p.hosts))} | {layout}")
    _line(f"Неподтверждённых каталогов: {cat.unsupported}. Ничего не перемещено.")
    return OK


def _history(svc):
    rows = svc.list_operations(_Control())
    _need(type(rows) is tuple and len(rows) <= 24)
    seen = set()
    for row in rows:
        _need(type(row) is Q.Result and _exact(row.operation, _OP)
              and type(row.status) is str and row.status in _PHASES
              and row.operation not in seen)
        seen.add(row.operation)
    return rows


def _observe(svc, operation):
    out = svc.inspect_operation(operation, _Control())
    _need(type(out) is Q.RecoveryObservation and out.operation == operation
          and type(out.phase) is str and out.phase in _PHASES
          and type(out.status) is str
          and out.status in ("observed_in_quarantine", "observed_restored", "needs_review")
          and type(out.live_matches) is bool and type(out.stored_matches) is bool
          and out.can_execute is False)
    _need(out.status == "needs_review" or (
        out.status == "observed_in_quarantine" and out.phase == "quarantined_recorded"
        and out.stored_matches and not out.live_matches) or (
        out.status == "observed_restored" and out.phase == "restored_recorded"
        and out.live_matches and not out.stored_matches))
    return out


def _show_observation(out):
    _line(f"{out.operation}: запись {out.phase}; фактическая проверка {out.status}.")
    _line("Совпадение исходной папки: "
          + ("да" if out.live_matches else "не подтверждено")
          + "; совпадение папки в карантине: "
          + ("да" if out.stored_matches else "не подтверждено") + ".")


def _ticket_ok(ticket, action, panel=None):
    _need(type(ticket) is Q.Confirmation and type(ticket.action) is str and ticket.action == action
          and _exact(ticket.folder, _BUNDLE) and _exact(ticket.bundle, _BUNDLE)
          and ticket.folder == ticket.bundle
          and _exact(ticket.tree, _KEY) and type(ticket.bytes) is int
          and 0 <= ticket.bytes <= 4*1024*1024
          and type(ticket.observed_files) is tuple and 0 < len(ticket.observed_files) <= 384
          and all(type(path) is str and 0 < len(path) <= 512
                  and all(part not in ("", ".", "..") and "\\" not in part
                          for part in path.split("/")) for path in ticket.observed_files)
          and type(ticket.scope) is str and ticket.scope == _SCOPE
          and type(ticket.restart_race) is str and ticket.restart_race == _RACE
          and ticket.owner_evidence is False)
    _need(len(set(ticket.observed_files)) == len(ticket.observed_files))
    if panel is not None:
        _need(ticket.folder == panel.folder and ticket.bundle == panel.bundle
              and panel.hosts == ("AEFT",))


def _bind_quarantine_receipt(ticket, operation):
    # Result/RecoveryObservation do not expose the selected physical tree.
    # This existing inverse preview is read-only on disk: it verifies the
    # stored panel and durable intent/backup, including physical identities.
    # A NEW service owns the unused inverse ticket. Never apply or keep it.
    proof = Q.current_user_cep_quarantine().preview_restore(operation, _Control())
    _ticket_ok(proof, "restore")
    def identity(v):
        return (v.folder, v.bundle, v.tree, v.observed_files, v.bytes,
                v.scope, v.restart_race, v.owner_evidence)
    _need(identity(proof) == identity(ticket), "receipt_binding_changed")


def _preview(ticket, operation=None):
    restore = ticket.action == "restore"
    _line("ПРЕДПРОСМОТР: " + ("восстановить всю папку" if restore else "переместить всю папку в карантин"))
    _line("Проверенный текущий профиль Windows: AppData\\Roaming\\Adobe\\CEP\\extensions\\"
          + _display(ticket.folder))
    _line(f"Bundle: {_display(ticket.bundle)}; файлов {len(ticket.observed_files)}; байт {ticket.bytes}.")
    _line("Контрольный отпечаток дерева: " + ticket.tree)
    if operation is not None:
        _line("Запись карантина: " + operation)
    for name in ticket.observed_files:
        _line("  " + _display(name))
    _line("Переносится вся текущая папка, включая настройки и поздно появившиеся файлы.")
    _line("Запуск хоста между проверками не исключён. При изменениях потребуется ручная проверка.")
    _line("Карантин обратимый при подтверждённом состоянии; это не безвозвратное удаление.")


def _terminal():
    # A batch file, pipeline, EOF or redirected output must never approve.
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _confirm(expected):
    _line(f"Чтобы подтвердить ОДНУ операцию, введите точно: {expected}")
    _line("Любой другой ответ или EOF отменит её.")
    answer = sys.stdin.readline(256)
    # Require an actual completed line, not a truncated prefix or EOF.
    return answer in (expected + "\n", expected + "\r\n")


def _mutation(action, key):
    # The TTY gate is before discovery, preview or vault access.
    if not _terminal():
        _notice("Отказ: требуется интерактивный терминал ввода и вывода. Перенос не запускался.")
        return REFUSED

    svc = Q.current_user_cep_quarantine()
    if action == "quarantine":
        cat = _catalog()
        selected = tuple(p for p in cat.panels if p.key == key)
        _need(len(selected) == 1, "invalid_selection")
        p = selected[0]
        _need(p.folder == p.bundle and p.hosts == ("AEFT",), "unsupported_panel_layout_or_hosts")
        # A returned quarantine ID must not be a pre-existing receipt.
        before = frozenset(row.operation for row in _history(svc))
        ticket = svc.preview_quarantine(key, _Control())
        _ticket_ok(ticket, action, p)
        operation = None
        expected = "QUARANTINE " + ticket.folder
    else:
        _need(_observe(svc, key).status == "observed_in_quarantine", "not_observed")
        ticket = svc.preview_restore(key, _Control())
        _ticket_ok(ticket, action)
        operation = key
        before = frozenset()
        expected = "RESTORE " + key

    _preview(ticket, operation)
    if not _confirm(expected):
        _notice("Отменено: перенос не запускался.")
        return REFUSED

    # This boundary is one-shot. Any exception/interrupt after entering apply
    # (including a failed read-back) is not proof that the folder stayed put.
    try:
        result = svc.apply(ticket, _Control(), approved_whole_current_folder=True)
        status = "quarantined" if action == "quarantine" else "restored"
        _need(type(result) is Q.Result and result.status == status
              and _exact(result.operation, _OP) and
              (result.operation not in before if action == "quarantine" else result.operation == operation))
        _line(f"Получена запись операции: {result.operation}, {result.status}. Проверяем её соответствие выбранной папке.")
        # New service instance, independent physical observation. The recorded
        # marker alone does not establish that the current state still matches.
        observed = _observe(Q.current_user_cep_quarantine(), result.operation)
        expected_status = "observed_in_quarantine" if action == "quarantine" else "observed_restored"
        _show_observation(observed)
        _need(observed.status == expected_status, "not_observed")
        if action == "quarantine":
            _bind_quarantine_receipt(ticket, result.operation)
            _line("Связь записи с исходной папкой и её содержимым подтверждена.")
        _line("Подтверждено: " + ("вся папка находится в карантине." if action == "quarantine"
                                 else "вся папка восстановлена."))
        return OK
    except (Exception, KeyboardInterrupt) as exc:
        _notice("Результат не подтверждён: " + _reason(exc)
                + " Не повторяйте операцию. Проверьте history и inspect выбранной записи.")
        return REVIEW


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m ae_plugin_installer.cep_cli",
        description="Карантин отдельной пользовательской CEP-папки; без UAC и удаления с диска.",
        allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Требования (справка, без проверки компьютера):\n"
            "  64-разрядная Windows, обычный неповышенный интерактивный процесс;\n"
            "  тот же пользователь и сеанс, что у оболочки Windows.\n"
            "  Прямой профиль AppData на фиксированном локальном томе NTFS;\n"
            "  подтверждённые имена, владельцы и списки прав доступа объектов.\n"
            "  Карантин: отдельная пользовательская CEP-папка, имя равно bundle ID,\n"
            "  только AEFT; закрыты After Effects и CEP, дерево не более 384 объектов\n"
            "  и 4 МиБ данных. Нужен свежий предпросмотр и точный ответ в терминале.\n"
            "  Отказ list означает, что список не подтверждён, а не что панелей нет.\n"
            "  Известная причина сопровождается кодом; неизвестная не угадывается.\n"
            "  Не меняйте права доступа и не повышайте права для обхода отказа.\n"
            "Коды выхода: 0 подтверждено/чтение; 2 неверные аргументы;\n"
            "3 отказ до переноса; 4 требуется независимая проверка."))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="показать кандидатов и их точные ключи", allow_abbrev=False)
    sub.add_parser("history", help="показать записанные фазы (только чтение)", allow_abbrev=False)
    q = sub.add_parser("quarantine", help="предпросмотр и одно явное подтверждение переноса",
                       allow_abbrev=False)
    q.add_argument("key", type=_arg(_KEY, "ожидается точный 64-символьный ключ панели"))
    for name, help_text in (("inspect", "независимая проверка одной записи, только чтение"),
                            ("restore", "предпросмотр и одно явное подтверждение восстановления")):
        p = sub.add_parser(name, help=help_text, allow_abbrev=False)
        p.add_argument("key", type=_arg(_OP, "ожидается op- и 32 строчных hex-символа"))

    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            return _show_catalog()
        if args.command == "history":
            _line("Записанные фазы карантина (не доказательство текущего состояния):")
            for row in _history(Q.current_user_cep_quarantine()):
                _line(f"{row.operation}: {row.status}")
            return OK
        if args.command == "inspect":
            out = _observe(Q.current_user_cep_quarantine(), args.key)
            _show_observation(out)
            return REVIEW if out.status == "needs_review" else OK
        return _mutation(args.command, args.key)
    except KeyboardInterrupt:
        read_stage = {"list": "Чтение списка CEP", "history": "Чтение истории CEP",
                      "inspect": "Проверка записи CEP"}.get(args.command)
        _notice((read_stage + " отменено. " if read_stage else "Отменено до переноса. ")
                + "Перенос не запускался.")
        return REFUSED
    except Exception as exc:
        read_stage = {"list": "Чтение списка CEP не завершено",
                      "history": "Чтение истории CEP не завершено",
                      "inspect": "Проверка записи CEP не завершена"}.get(args.command)
        _notice((read_stage or "Отказ до переноса") + ": " + _reason(exc)
                + " Перенос не запускался.")
        return REFUSED


if __name__ == "__main__":
    raise SystemExit(main())
