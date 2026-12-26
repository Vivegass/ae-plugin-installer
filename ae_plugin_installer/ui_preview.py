"""Read-only inventory preview. No filesystem, OS services, worker or launch port.

An injected reader owns a fixed inventory and independently collected PI-06
facts. UI requests identify *opaque row fingerprints within that snapshot*, never raw locations,
receipts, effect names or mutable grouping labels. The default UI has no reader.
"""
from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from hashlib import sha256
import json
from pathlib import PurePath
import re

from . import uninstall as model

_TOKEN = re.compile(r'entry-[0-9a-f]{64}\Z', re.ASCII)


def _digest(value):
    def encode(item):
        if isinstance(item, PurePath):
            return item.as_posix()
        if is_dataclass(item):
            return {f.name:getattr(item,f.name) for f in fields(item)}
        raise TypeError('unsupported inventory field')
    body=json.dumps(value, sort_keys=True, ensure_ascii=True,
                    separators=(',',':'), default=encode).encode('ascii')
    return sha256(body).hexdigest()


def subject_id(entry):
    """Opaque correlation key only; possession never proves identity or ownership."""
    return 'entry-'+_digest(entry)


def snapshot_key(snapshot, tokens=None):
    """Bind the whole immutable view, including aliases, roots and reports.
    An entry permutation has no semantic effect. Other changes fail closed.
    """
    if tokens is None:
        tokens=(subject_id(row) for row in snapshot.entries)
    return _digest({f.name:sorted(tokens) if f.name=='entries' else getattr(snapshot,f.name)
                    for f in fields(snapshot)})


@dataclass(frozen=True)
class Request:
    revision: str
    snapshot: str
    view: int
    kind: str
    selected: tuple[str, ...]

    def __post_init__(self):
        if (type(self.revision) is not str or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', self.revision)
                or type(self.snapshot) is not str or not re.fullmatch(r'[0-9a-f]{64}',self.snapshot)
                or type(self.view) is not int or self.view < 0 or self.kind not in ('artifact','product')
                or type(self.selected) is not tuple or not self.selected
                or any(type(v) is not str or not _TOKEN.fullmatch(v) for v in self.selected)
                or len(set(self.selected)) != len(self.selected)
                or (self.kind == 'product' and len(self.selected) != 1)):
            raise ValueError('invalid revision, intent or opaque row selection')


@dataclass(frozen=True)
class Item:
    subject: str  # opaque UI subject, not a path
    included: bool
    text: str


@dataclass(frozen=True)
class Context:
    revisions: model.Revisions
    actor_sid: str
    snapshot: str


@dataclass(frozen=True)
class Report:
    request: Request
    items: tuple[Item, ...] = ()
    blocker: str = ''
    context: Context | None = None

    @property
    def can_execute(self):
        return False

    def matches(self, request, expected):
        if self.request != request or type(self.items) is not tuple:
            return False
        if self.blocker:
            return not self.items and self.context is None
        if (type(expected) is not Context or self.context != expected or expected.snapshot != request.snapshot
                or expected.revisions.inventory != request.revision):
            return False
        return (all(type(s) is Item and type(s.included) is bool and type(s.text) is str for s in self.items)
                and tuple(s.subject for s in self.items) == request.selected)

    def format_text(self):
        title = ('Проверка выбранных файлов' if self.request.kind == 'artifact' else
                 'Проверка продукта целиком')
        body = self.blocker or '\n\n'.join(x.text if x.included else 'Исключено: '+x.text for x in self.items)
        if self.context is not None:
            r=self.context.revisions
            body+= (f'\n\nПрофиль проверки (SID): {self.context.actor_sid}\nСнимок: {r.inventory}\n'
                    f'Квитанции: {r.receipts}\nСвидетельства: {r.evidence}\nВыбор источника: {r.selection}')
        return f'{title}\nТолько предпросмотр. Ничего не изменено.\n\n{body}'


_WHY = {
    'unverified_root': 'Не подтверждён корневой каталог.',
    'unverified_parent': 'Цепочка каталогов не соответствует подтверждённому корню.',
    'stale_target': 'Идентичность или версия файла изменилась.',
    'unsafe_target': 'Не подтверждена безопасная привязка файла к этому расположению.',
    'scope_or_kind_mismatch': 'Тип объекта или область установки не совпадают.',
    'unproved_or_shared_file': 'Нет однозначного подтверждения независимой физической идентичности файла.',
    'conflicting_locator_identity': 'Наблюдения противоречат друг другу: путь и идентичность файла не совпадают.',
    'unverified_or_aliased_identity': 'Однозначная идентичность файла не подтверждена.',
    'binding': 'Нет проверенной привязки файла к данным предпросмотра.',
    'product_binding': 'Не подтверждена связь выбранного файла с зарегистрированным продуктом.',
    'stale_revision': 'Данные изменились. Обновите список и повторите выбор.',
    'invalid_actor': 'Данные принадлежат другому сеансу или профилю.',
    'partial_inventory': 'Список неполный. Обновите инвентаризацию.',
    'ambiguous_selection': 'Найдено несколько несовместимых привязок к одному объекту.',
    'hidden_selection': 'Объект не входит в подтверждённый видимый набор.',
    'no_recoverable_backup': 'Нет подтверждённой копии для восстановления.',
    'protected_or_unclassified': 'Стороннее происхождение не подтверждено; файл может принадлежать Adobe.',
    'dependency_not_independent': 'Не доказано, что файл можно изъять отдельно от его зависимостей.',
    'effect_coverage_unknown': 'Неизвестен полный список эффектов в этом файле.',
    'effect_binding_stale': 'Список эффектов не подтверждён для этой версии файла.',
    'host_coverage_unknown': 'Не подтверждён полный список приложений, использующих файл.',
    'managed_route_required': 'Этот файл требует отдельного плана по проверенной квитанции Pi.',
    'incomplete_cep': 'Состав панели CEP подтверждён не полностью.',
    'unproved_cep_member_ownership': 'Принадлежность всех файлов панели не подтверждена.',
    'foreign_or_unknown_scope': 'Область установки не подтверждена для этого профиля.',
}
def _why(code):
    return _WHY.get(code, f'Не пройдена проверка: {code}.')

def _scope(scope):
    return 'все пользователи' if scope.kind == 'machine' else f'профиль {scope.sid}'

def _describe(row, label):
    if row.route == 'windows_apps':
        return (f'{label}\nОбласть: весь зарегистрированный продукт ({_scope(row.scope)}).\n'
                'Основание: регистрация продукта. Состав продукта не подтверждён; '
                'список файлов и приложений неизвестен. Штатный деинсталлятор не запускается.')
    if row.route not in ('quarantine_file','quarantine_cep_leaves'):
        raise ValueError('unexpected preview route')
    targets = '\n'.join(t.root_id+': '+t.relative for t in row.targets)
    hosts = ', '.join(row.hosts) or 'не подтверждены'
    effects = ', '.join(row.effects) or 'не подтверждены / неприменимо'
    basis = ('инвентаризация, manifest и проверенный список файлов панели'
             if row.route=='quarantine_cep_leaves' else 'инвентаризация и проверенная физическая идентичность')
    common = (f'{label}\nОбласть: {_scope(row.scope)}\nТочные цели ({len(row.targets)}):\n{targets}\n'
              f'Приложения: {hosts}\nЗатронутые эффекты: {effects}\nОснование: {basis}.\n'
              f'Копия: {"проверена" if row.backup_state == "verified" else "не подтверждена"}.')
    notes = {'missing_effect':'В проектах возможен Missing Effect.',
             'vendor_repair':'Repair или обновление может вернуть файл.',
             'product_remains':'Продукт останется установленным.',
             'no_recursive_directory':'Каталог целиком не затрагивается.',
             'verify_cep_afterwards':'Для панели нужна отдельная проверка в приложении.'}
    return '\n'.join([common, *(notes.get(w,w) for w in row.warnings)])


def _location(path):
    return path.as_posix().casefold()


class _PhysicalIndex:
    """Snapshot-wide bidirectional identity evidence shared by both leaf intents.

    A path match can detect a conflict; it cannot establish ownership. Treat
    disagreement anywhere (including a second resource or changed candidate)
    as a veto, even for the informational link from a file to a registration.
    """
    def __init__(self, snap, facts):
        self.roots={r.id:r for r in facts.roots}
        self.ids_at, self.places_of, self.entries, self.resources = {}, {}, {}, {}
        self.scanned={r.root for r in snap.root_reports if r.status=='scanned'}
        def observe(path, identity):
            place=_location(path)
            self.ids_at.setdefault(place,set()).add(identity)
            if identity is not None:
                self.places_of.setdefault(identity,set()).add(place)
        for e in snap.entries:
            observe(e.location,e.physical_id)
            self.entries.setdefault(e.physical_id,[]).append(e)
        for r in snap.resources:
            self.resources.setdefault(r.id,[]).append(r)
            for place in r.locations:
                observe(place,r.id)
        for c in facts.candidates:
            for w in (c.artifact.before,c.artifact.current):
                # If two root references disagree, neither can conceal a conflicting location.
                for root_id in {c.root_id,w.target.root_id}:
                    root=self.roots.get(root_id)
                    if root:
                        observe(root.root.path / w.target.relative,w.identity)

    def verify(self, entry, c, sid):
        st=c.artifact.before
        root=self.roots.get(c.root_id)
        if (root is None or root.root not in self.scanned or root.root!=entry.root
                or root.root.path.as_posix()!=entry.root.path.as_posix()):
            return 'unverified_root'
        user=root.root.kind=='cep_user'
        if (root.scope!=st.scope or (user and (st.scope.kind!='user' or st.scope.sid!=sid or root.root.sid!=sid))
                or (not user and (st.scope.kind!='machine' or root.root.sid is not None))):
            return 'foreign_or_unknown_scope'
        if (st!=c.artifact.current or not st.generation or st.identity!=entry.physical_id or
                not st.identity or entry.identity_kind!='file_id' or entry.physical_presence!='present'):
            return 'stale_target'
        if (st.target.root_id!=root.id or st.target.relative!=entry.relative.as_posix() or
                c.category!=entry.kind or st.kind!=('directory' if c.category=='cep' else 'file')):
            return 'scope_or_kind_mismatch'
        if (st.local_ntfs is not True or st.reparse_free is not True or st.acl_verified is not True or
                st.delete_pending is not False):
            return 'unsafe_target'
        chain=st.parents
        if (type(chain) is not tuple or len(chain)!=len(st.target.relative.split('/')) or
                not all(type(v) is str and v.strip() for v in chain) or chain[0]!=root.physical_root or
                len(set(chain))!=len(chain) or st.identity in chain):
            return 'unverified_parent'
        if st.kind=='file' and (st.proof is None or st.proof.identity!=st.identity
                               or type(st.links) is not int or st.links!=1):
            return 'unproved_or_shared_file'
        if st.kind=='directory' and st.proof is not None:
            return 'scope_or_kind_mismatch'
        place=_location(entry.location)
        resource=self.resources.get(st.identity,[])
        if (self.ids_at.get(place)!={st.identity} or self.places_of.get(st.identity)!={place}):
            return 'conflicting_locator_identity'
        if (self.entries.get(st.identity)!=[entry] or len(resource)!=1 or
                resource[0].identity_kind!='file_id' or tuple(p.as_posix() for p in resource[0].locations)
                !=(entry.location.as_posix(),)):
            return 'unverified_or_aliased_identity'
        return ''


class EvidenceReader:
    """Injected immutable-snapshot reader for verified inputs, not a production scanner.

    The view revision in Request is a freshness marker, never authority to alter
    the independent evidence revision, actor or visibility of the supplied Facts.
    """
    def __init__(self, snapshot, facts, *, actor_sid):
        self._snapshot, self._facts, self._actor = snapshot, facts, actor_sid
        self._entries={subject_id(e):e for e in snapshot.entries}
        self._physical=_PhysicalIndex(snapshot,facts)
        self._stamp=snapshot_key(snapshot,self._entries) if len(self._entries)==len(snapshot.entries) else None
        # These values are published independently of the UI request. Only
        # surface a context after the read model checks the actor and revisions.
        preflight=model.preview(snapshot,facts,model.Selection(facts.revisions,(),frozenset()),actor_sid=actor_sid)
        self.context=(Context(facts.revisions,actor_sid,self._stamp)
                      if not preflight.blockers and self._stamp is not None else None)

    def __call__(self, request):
        snap, facts = self._snapshot, self._facts
        def block(code):
            return Report(request, blocker=_why(code))
        if (request.revision != snap.revision or request.revision != facts.revisions.inventory
                or request.snapshot != self._stamp):
            return block('stale_revision')
        if len(self._entries)!=len(snap.entries):
            return block('ambiguous_selection')
        if not snap.complete:
            return block('partial_inventory')
        if self._actor != facts.actor_sid:
            return block('invalid_actor')

        if self.context is None:
            return block('invalid_actor')
        roots={r.id:r.root for r in facts.roots}
        bindings={}
        for c in facts.candidates:
            witness=c.artifact.before
            key=(roots.get(c.root_id), witness.target.relative, witness.identity)
            bindings.setdefault(key,[]).append(c)
        intents, resolved, output = [], {}, {}
        def preview(intents):
            ids=frozenset(i.subject for i in intents)
            return model.preview(snap,facts,model.Selection(facts.revisions,tuple(intents),ids),
                                 actor_sid=self._actor)
        for token in request.selected:
            e=self._entries.get(token)
            if e is None:
                return block('hidden_selection')
            label=e.relative.name
            candidates=bindings.get((e.root,e.relative.as_posix(),e.physical_id),())
            if len(candidates)!=1 or e.identity_kind!='file_id':
                output[token]=Item(token,False,label+'\n'+_why('binding'))
                continue
            c=candidates[0]
            if c.id not in facts.visible_subjects:
                return block('hidden_selection')
            reason=self._physical.verify(e,c,self._actor)
            if reason:
                output[token]=Item(token,False,label+'\n'+_why(reason))
                continue
            if request.kind=='product':
                # A folder name, legacy history or product label cannot establish membership.
                # This narrow adapter requires a positively matched component AND registration.
                if not c.product_id or e.product_id!=c.product_id:
                    output[token]=Item(token,False,label+'\n'+_why('product_binding'))
                    continue
                products=[product for product in facts.products if product.id==c.product_id]
                if len(products)!=1 or products[0].scope!=c.artifact.before.scope:
                    output[token]=Item(token,False,label+'\n'+_why('product_binding'))
                    continue
                subject,label=c.product_id,products[0].label
            else:
                subject=c.id
            if subject in resolved:
                return block('ambiguous_selection')
            resolved[subject]=token,label
            intents.append(model.Intent(request.kind,subject))
        if intents:
            plan=preview(intents)
            if plan.blockers:
                return Report(request,blocker='\n'.join(_why(x) for x in plan.blockers))
            for row in plan.rows:
                token,label=resolved[row.subject]
                output[token]=Item(token,True,_describe(row,label))
            for item in plan.excluded:
                token,label=resolved[item.subject]
                output[token]=Item(token,False,label+'\n'+_why(item.reason))
        if set(output)!=set(request.selected):
            return block('ambiguous_selection')
        return Report(request,tuple(output[key] for key in request.selected),context=self.context)
