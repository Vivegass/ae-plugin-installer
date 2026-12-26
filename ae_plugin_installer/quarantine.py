"""PI-07 non-elevated native fixture quarantine for a minted NTFS file.

An allocator-owned file moves between two pinned directories by the same handle.
A separate verified physical backup precedes removal. No path/receipt/UI can
adopt a volume. Recovery is scoped to the still-running fixture supervisor.
"""
from __future__ import annotations

from contextlib import contextmanager, closing
from dataclasses import dataclass
import json
import sqlite3
import uuid

from .receipts import BackupBinding, BackupRef, FileTarget, ReceiptStore, Scope, Busy, FileProof, ReceiptError
from .win_targets import FixtureFile, FixtureVolume, NativeState, NativeUnavailable, TargetConflict, _Local, _check


class FixtureInterruption(BaseException):
    """Stop the model runner at a durable boundary; do not convert to success."""


def _uid():
    return uuid.uuid4().hex


@dataclass(frozen=True, eq=False)
class FixtureGrant(_Local):
    """Registry-checked one-shot capability. Not GUI input or PI-06 authority."""
    job: str
    run: str
    step: str
    cap: FixtureFile
    op: str
    revision: int
    sid: str
    parents: tuple[str, ...]
    state: NativeState
    slot: str
    origin: str | None

    @property
    def proof(self):
        return self.state.proof


def _signature(g, name):
    return json.dumps((g.run,g.step,name,g.op,g.revision,g.sid,g.parents,g.state.proof.identity,
        g.state.proof.sha256,g.state.proof.size,g.state.security,g.state.descriptor,g.state.created,
        g.state.written,g.state.attrs,g.slot,g.origin),separators=(',',':'))


class FixtureEngine:
    """No production entry point. Only allocator-created files may move."""
    @property
    def production_enabled(self): return False

    def __init__(self, volume):
        if type(volume) is not FixtureVolume:
            raise TypeError("expected an allocator-owned fixture")
        self.v=volume
        volume._check()
        if not getattr(volume,'_engine_initialized',False):
            with volume._db_path('fixture.sqlite',create=True) as path, closing(sqlite3.connect(path)) as c:
                c.executescript("""
                 CREATE TABLE names(name TEXT PRIMARY KEY NOT NULL,place TEXT NOT NULL,revision INTEGER NOT NULL);
                 CREATE TABLE jobs(id TEXT PRIMARY KEY NOT NULL, signature TEXT NOT NULL,phase TEXT NOT NULL);
                 CREATE TABLE copy_ids(job TEXT PRIMARY KEY NOT NULL, file_id TEXT NOT NULL UNIQUE);
                 CREATE TABLE prepared_proofs(job TEXT PRIMARY KEY NOT NULL, proof TEXT NOT NULL);
                """)
                c.commit()
            with volume._db_path('fence.sqlite',create=True) as path, closing(sqlite3.connect(path)) as c:
                c.execute('CREATE TABLE fence(marker INTEGER)'); c.commit()
            with volume._db_path('ledger.sqlite',create=True) as path:
                with ReceiptStore.open_fixture(path,Scope('user',volume.sid)): pass
            volume._engine_initialized=True

    @contextmanager
    def _conn(self,name='fixture.sqlite'):
        with self.v._db_path(name) as path, closing(sqlite3.connect(path.as_uri()+'?mode=rw',
               uri=True,isolation_level=None,timeout=0)) as c:
            c.execute('PRAGMA synchronous=FULL')
            yield c

    @contextmanager
    def _fence(self):
        with self._conn('fence.sqlite') as c:
            try: c.execute('BEGIN IMMEDIATE')
            except sqlite3.OperationalError as exc:
                if getattr(exc,'sqlite_errorcode',None) in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED):
                    raise Busy('fixture operation or reconciliation in progress') from exc
                raise
            try: yield
            finally: c.rollback()

    @contextmanager
    def _ledger(self):
        with self.v._db_path('ledger.sqlite') as path:
            with ReceiptStore.open_fixture(path,Scope('user',self.v.sid)) as db: yield db

    def _validate(self,g,actor,request_elevation=False):
        self.v._check()
        _check(type(g) is FixtureGrant and self.v._plans.get(g.job) is g and self.v._name(g.cap)
               and actor==self.v.sid==g.sid and request_elevation is False
               and g.parents==tuple(self.v._pinned[k] for k in ('base','live','vault','copies')),'unissued grant, scope or actor')
        return self.v._name(g.cap)

    def _row(self,c,g,n):
        row=c.execute('SELECT signature,phase FROM jobs WHERE id=?',(g.job,)).fetchone()
        _check(row and row[0]==_signature(g,n),'missing or inconsistent prepared intent')
        return row[1]

    def _mark(self,c,g,old,new):
        _check(c.execute('UPDATE jobs SET phase=? WHERE id=? AND phase=?',(new,g.job,old)).rowcount==1,
               'stale job phase')

    def _issue(self,c,cap,op,rev,st,slot,origin):
        g=FixtureGrant(_uid(),_uid(),_uid(),cap,op,rev,self.v.sid,
                     tuple(self.v._pinned[k] for k in ('base','live','vault','copies')),st,slot,origin)
        c.execute('INSERT INTO jobs VALUES(?,?,?)',(g.job,_signature(g,self.v._name(cap)),'planned'))
        self.v._plans[g.job]=g
        return g

    def plan_remove(self,cap):
        n=self.v._name(cap)
        with self._fence(), self._conn() as c, self.v._open('live',n) as h:
            st,_=self.v._w.file_state(h)
            self.v._source_security(cap,st)
            _check(st.proof.identity==self.v._known.get(('live',n)), 'fixture source replaced')
            c.execute("INSERT OR IGNORE INTO names VALUES(?,'live',0)",(n,))
            place,rev=c.execute('SELECT place,revision FROM names WHERE name=?',(n,)).fetchone()
            _check(place=='live','not visible in fixture namespace')
            return self._issue(c,cap,'remove',rev,st,_uid()+'.aex',None)

    def plan_restore(self,remove):
        n=self._validate(remove,self.v.sid)
        with self._fence(), self._conn() as c:
            _check(remove.op=='remove' and self._row(c,remove,n)=='applied','not an applied removal')
            place,rev=c.execute('SELECT place,revision FROM names WHERE name=?',(n,)).fetchone()
            _check(place=='vault' and rev==remove.revision+1,'occupied or new target generation')
            _check(self._at('live',n) is None,'restore would replace a file')
            with self.v._checked_copy(remove.cap,remove.slot,remove.state,area='vault'): pass
            return self._issue(c,remove.cap,'restore',rev,remove.state,remove.slot,remove.job)

    def _at(self,area,n):
        with self.v._open(area,n,missing=True) as h:
            return self.v._w.file_state(h)[0] if h else None

    def _where(self,g,n):
        """Read both directory entries. A new occupant never becomes authority."""
        live=self._at('live',n)
        vault=self._at('vault',n)
        if live==g.state and vault is None: return 'live'
        if vault==g.state and live is None: return 'vault'
        return 'ambiguous'

    def _origin(self,g,n,c):
        if g.op=='remove': return g
        old=self.v._plans.get(g.origin)
        _check(old is not None and old.cap is g.cap and old.op=='remove' and old.slot==g.slot
               and old.state==g.state and g.revision==old.revision+1 and self._row(c,old,n)=='applied',
               'invalid historical removal')
        return old

    @contextmanager
    def _attest(self,c,g,n,place):
        """Hold the exact source and backup without share-write/delete through ledger commit.
        All fallible native reads take place BEFORE yielding; cleanup only closes handles."""
        origin=self._origin(g,n,c)
        row=c.execute('SELECT file_id FROM copy_ids WHERE job=?',(origin.job,)).fetchone()
        with self.v._open(place,n,pin=True) as src, self.v._open('copies',g.slot,pin=True) as dst:
            live=self.v._w.file_state(src)[0]; copy=self.v._w.file_state(dst)[0]
            self.v._source_security(g.cap,live)
            _check(live==g.state and live.proof.identity==self.v._known.get((place,n)),
                   'source generation changed at attestation')
            _check(row==(copy.proof.identity,) and copy.proof.identity==self.v._known.get(('copies',g.slot))
                   and copy.proof.identity!=live.proof.identity and
                   self.v._w.security_matches(copy.descriptor,self.v.sid) and
                   (copy.proof.sha256,copy.proof.size,copy.created,copy.written,copy.attrs)==
                   (live.proof.sha256,live.proof.size,live.created,live.written,live.attrs),
                   'backup identity, content or metadata changed at attestation')
            _check(self._where(g,n)==place,'ambiguous namespace at attestation')
            yield

    def _read_prepared(self,c,db,g,n):
        rows=[p for p in db.pending() if p['id']==g.step and p['run_id']==g.run]
        _check(len(rows)==1 and rows[0]['status']=='prepared' and rows[0]['revision']==0,
               'missing exact prepared receipt or unexpected revision')
        spec=json.loads(rows[0]['specification'])
        proof=dict(identity=g.proof.identity,size=g.proof.size,sha256=g.proof.sha256)
        ref=g.step if g.op=='remove' else self._origin(g,n,c).step
        _check(spec==dict(id=g.step, key=FileTarget('pi07-ntfs-fixture',n).key,
                root_id='pi07-ntfs-fixture',relative=n,operation=g.op,
                before=proof if g.op=='remove' else None,expected=proof if g.op=='restore' else None,
                backup_id=ref if g.op=='remove' else None,restore_id=ref if g.op=='restore' else None,
                ownership='none'),'prepared receipt and native grant differ')
        encoded=json.dumps(proof,sort_keys=True)
        c.execute('INSERT OR IGNORE INTO prepared_proofs VALUES(?,?)',(g.job,encoded))
        _check(c.execute('SELECT proof FROM prepared_proofs WHERE job=?',(g.job,)).fetchone()==(encoded,),
               'stored receipt proof changed')

    def _set_review(self,c,db,g,n):
        phase=self._row(c,g,n)
        matches=[p for p in db.pending() if p['id']==g.step and p['run_id']==g.run]
        if len(matches)==1 and matches[0]['status']=='prepared':
            db.finalize_step(g.step,'review','needs_review',expected_revision=matches[0]['revision'])
        if phase!='needs_review': self._mark(c,g,phase,'needs_review')

    def _report_empty(self,db,g,status,reason):
        # A registered orphan may deliberately survive. The immutable report binds
        # its disposition to this job; copy_ids + the signature bind native ID/slot.
        # No unverified data is deleted; no artificial namespace step is recorded.
        db.record_report(g.run,g.job,dict(sandbox=True,stopped=True,steps=[dict(
            step=-1,action=None,kind='preparation',status=status,reason=reason,code=None)]))
        _check(db.finish_run(g.run)==status,'unexpected empty-run outcome')

    def _preprepare(self,c,db,g,n,before):
        _check(self._where(g,n)==before and c.execute('SELECT place,revision FROM names WHERE name=?',
               (n,)).fetchone()==(before,g.revision),'original namespace changed before preparation')
        # A missing copy is expected only if no removal copy was created/registered.
        if g.op=='remove':
            with self.v._open('copies',g.slot,missing=True) as dst:
                if dst is None:
                    _check(not c.execute('SELECT 1 FROM copy_ids WHERE job=?',(g.job,)).fetchone()
                           and g.step not in db.orphan_backups(),'previously evidenced copy went missing')
                    with self.v._open(before,n,pin=True) as src:
                        _check(self.v._w.file_state(src)[0]==g.state and self._where(g,n)==before,
                               'original object changed')
                        self._report_empty(db,g,'cancelled','backup_not_created')
                    return 'cancelled'
        with self._attest(c,g,n,before):
            self._report_empty(db,g,'cancelled',
                     'backup_retained_verified' if g.op=='remove' else 'historical_copy_unchanged')
        return 'cancelled'

    def apply(self,g,*,actor_sid,request_elevation=False,interrupt=None):
        n=self._validate(g,actor_sid,request_elevation)
        _check(interrupt in (None,'reserved','claimed','minted','copied','registered','ledger_prepared',
                             'prepared','renamed','moved','finished'), 'unsupported fixture boundary')
        def boundary(name):
            if interrupt==name: raise FixtureInterruption()
        before,after=('live','vault') if g.op=='remove' else ('vault','live')
        with self._fence(), self._conn() as c, self._ledger() as db:
            _check(self._row(c,g,n)=='planned' and c.execute('SELECT place,revision FROM names WHERE name=?',
                   (n,)).fetchone()==(before,g.revision),'stale or consumed grant')
            original=self._origin(g,n,c)
            _check(self._where(g,n)==before,'occupied or changed native source/destination')
            with self.v._open(before,n,move=True) as src:
                _check(self.v._w.file_state(src)[0]==g.state,'source changed before reserve')
            if g.op=='restore':
                with self._attest(c,g,n,before): pass
            else:
                self.v._capacity(g.proof.size)
                _check(self._at('copies',g.slot) is None,'backup slot not empty')
            # The signed intent already durably binds exact run, step, slot, original
            # generation, scope, SID and parents. Reserve PI02's actual exclusive
            # write slot FIRST. Busy leaves the second grant planned; no copy exists.
            _check(db.begin_run(g.run,self.v._instances[g.cap],n,g.op,actor_sid),'reserved run needs reconciliation')
            boundary('reserved')
            self._mark(c,g,'planned','claimed')
            boundary('claimed')
            def minted(identity):
                c.execute('INSERT INTO copy_ids VALUES(?,?)',(g.job,identity))
                boundary('minted')
            target=FileTarget('pi07-ntfs-fixture',n); ref_id=original.step
            try:
                with self.v._checked_copy(g.cap,g.slot,g.state,create=(g.op=='remove'),
                                area=before,on_mint=minted) as (_,copy,source):
                    boundary('copied')
                    if g.op=='remove':
                        db.register_backup(BackupRef(ref_id,copy.proof.sha256,copy.proof.size,True),
                            binding=BackupBinding(g.run,g.step,target,'remove',g.proof))
                        boundary('registered')
                    fresh=db.prepare_step(g.run,g.step,target,g.op,g.proof if g.op=='remove' else None,
                        g.proof if g.op=='restore' else None,backup_id=ref_id if g.op=='remove' else None,
                        restore_id=ref_id if g.op=='restore' else None)
                    _check(fresh,'prior preparation requires reconciliation')
                    boundary('ledger_prepared')
                    self._read_prepared(c,db,g,n)
                    self._mark(c,g,'claimed','prepared')
                    boundary('prepared')
                    self.v._w.rename_no_replace(source,self.v._dirs[after],n)
                    self.v._known[after,n]=self.v._known.pop((before,n))
                    _check(self.v._w.file_state(source)[0]==g.state and self._where(g,n)==after,
                           'native rename/read-back mismatch')
                    boundary('renamed')
                    c.execute('BEGIN IMMEDIATE')
                    try:
                        _check(c.execute('UPDATE names SET place=?,revision=revision+1 WHERE name=? AND place=? AND revision=?',
                               (after,n,before,g.revision)).rowcount==1,'stale namespace generation')
                        self._mark(c,g,'prepared','moved')
                        c.commit()
                    except BaseException:
                        c.rollback(); raise
                    boundary('moved')
                # _checked_copy has completed its end-of-operation reads before any
                # applied receipt. Verify again under newly pinned reads through commit.
                with self._attest(c,g,n,after):
                    self._finalize(c,db,g,n,after,g.revision+1,'applied')
                    boundary('finished')
                    self._mark(c,g,'moved','applied')
                return 'applied'
            except (TargetConflict,NativeUnavailable,OSError):
                # If native preparation/rename/readback failed after ledger prepare,
                # a successful step must not be inferred later from an observed name.
                if self._row(c,g,n) in ('prepared','moved'):
                    self._set_review(c,db,g,n)
                raise

    def _finalize(self,c,db,g,n,place,revision,outcome):
        _check(self._where(g,n)==place and c.execute('SELECT place,revision FROM names WHERE name=?',(n,)).fetchone()
               ==(place,revision),'native/projection read-back mismatch')
        pending=[p for p in db.pending() if p['id']==g.step and p['run_id']==g.run]
        # Distinguish an independently committed receipt awaiting projection bookkeeping.
        # A receipt is not accepted unless the same job, status AND expected state match.
        if pending:
            _check(len(pending)==1 and pending[0]['status']=='prepared' and pending[0]['revision']==0,
                   'unexpected or superseded receipt revision')
            db.finalize_step(g.step,'readback',outcome,None if place=='vault' else g.proof,
                             expected_revision=pending[0]['revision'])
        else:
            events=[e for e in db.history() if e['event_type']=='finalize' and e['subject']==g.step]
            expected=None if place=='vault' else dict(sha256=g.proof.sha256,size=g.proof.size,identity=g.proof.identity)
            _check(len(events)==1 and events[0]['data']['status']==outcome
                   and events[0]['data']['observed']==expected,'receipt does not attest read-back')
        _check(db.finish_run(g.run)==outcome,'unexpected receipt outcome')

    def recover(self,g,*,actor_sid):
        """Reconcile only. Never copy, delete or replay a namespace mutation."""
        n=self._validate(g,actor_sid)
        before,after=('live','vault') if g.op=='remove' else ('vault','live')
        with self._fence(), self._conn() as c, self._ledger() as db:
            phase=self._row(c,g,n)
            if phase in ('cancelled','applied','needs_review'): return phase
            hist=db.history()
            claimed=any(e['subject']==g.run and e['event_type']=='begin' and e['data']==dict(
                    instance_id=self.v._instances[g.cap],intent=g.op,actor_sid=g.sid) for e in hist)
            _check(claimed and phase in ('planned','claimed','prepared','moved'),'no reserved operation')
            prepared=any(e['subject']==g.step and e['event_type']=='prepare' and e['data']==dict(
                    run_id=g.run,operation=g.op) for e in hist)
            if phase in ('planned','claimed') and not prepared:
                # A crash can split report/finish/phase CAS across two SQLite
                # files. Replay an already verified disposition, never attribute
                # later changes to the earlier unexecuted job or copy anything.
                if any(e['event_type']=='report' and e['subject']==g.job and
                       e['data'].get('run_id')==g.run for e in hist):
                    rows=db.report_steps(g.job)
                    _check(len(rows)==1 and rows[0]['step']==-1 and rows[0]['kind']=='preparation',
                           'invalid preprepare disposition')
                    reason=rows[0]['reason']; status=rows[0]['status']
                    _check((status,reason) in {
                           ('cancelled','backup_not_created'),('cancelled','backup_retained_verified'),
                           ('cancelled','historical_copy_unchanged'),('needs_review','namespace_or_backup_unverified')},
                           'unverified fixture disposition')
                    self._report_empty(db,g,status,reason)
                    self._mark(c,g,phase,status)
                    return status
                try:
                    status=self._preprepare(c,db,g,n,before)
                except (TargetConflict,NativeUnavailable,OSError):
                    # An interrupted/unknown independent copy remains in place. Do
                    # NOT claim it as a valid backup. No native step was prepared.
                    self._report_empty(db,g,'needs_review','namespace_or_backup_unverified')
                    status='needs_review'
                self._mark(c,g,phase,status)
                return status
            try:
                self._origin(g,n,c)
                if phase=='claimed' and prepared:
                    _check(self._where(g,n)==before,'namespace changed before worker had authority')
                    self._read_prepared(c,db,g,n)
                    self._mark(c,g,phase,'prepared'); phase='prepared'
                place=self._where(g,n)
                _check(place in ('live','vault'),'ambiguous physical evidence')
                self.v._known[place,n]=g.proof.identity
                other='vault' if place=='live' else 'live'
                self.v._known.pop((other,n),None)
                with self._attest(c,g,n,place):
                    proj=c.execute('SELECT place,revision FROM names WHERE name=?',(n,)).fetchone()
                    if phase=='prepared' and place==before and proj==(before,g.revision):
                        self._finalize(c,db,g,n,before,g.revision,'cancelled'); status='cancelled'
                    elif phase in ('prepared','moved') and place==after:
                        if phase=='prepared' and proj==(before,g.revision):
                            _check(c.execute('UPDATE names SET place=?,revision=? WHERE name=? AND place=? AND revision=?',
                                   (after,g.revision+1,n,before,g.revision)).rowcount==1,'stale projection')
                        self._finalize(c,db,g,n,after,g.revision+1,'applied'); status='applied'
                    else:
                        raise TargetConflict('contradictory namespace generation')
            except (TargetConflict,NativeUnavailable,OSError,ReceiptError):
                self._set_review(c,db,g,n); return 'needs_review'
            self._mark(c,g,phase,status)
            return status

    def receipt_proof(self,g):
        n=self._validate(g,self.v.sid)
        with self._conn() as c:
            _check(self._row(c,g,n)=='applied','no confirmed execution')
        with self._ledger() as db:
            rows=[p for p in db.history() if p['subject']==g.step and p['event_type']=='finalize']
            _check(len(rows)==1 and rows[0]['data']['status']=='applied','unconfirmed execution')
            if g.op=='restore':
                d=rows[0]['data']['observed']
                _check((d['identity'],d['sha256'],d['size'])==(g.proof.identity,g.proof.sha256,g.proof.size),
                       'restore proof mismatch')
            with self._conn() as c:
                row=c.execute('SELECT proof FROM prepared_proofs WHERE job=?',(g.job,)).fetchone()
                _check(row,'no observed receipt evidence')
                proof=FileProof(**json.loads(row[0]))
                _check(proof==g.proof,'historical proof mismatch')
                return proof
