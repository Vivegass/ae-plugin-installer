"""W1: only in-process evidence from synthetic adapters; no native access."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from threading import Event

import pytest

from ae_plugin_installer import broker_protocol as b

A, B, REV = 'a' * 32, 'b' * 32, 'c' * 32
D = 'd' * 64
SID = 'S-1-5-21-1-2-3-1000'
U = b.Token(SID, 2, 101)
H = b.Token(SID, 2, 102)
PEER = b.Peer(U, U, H, U, A, A, B, B, True, True, True)
FILES = (('pi-broker.exe', D), ('runtime/engine.dll', 'e' * 64))
PIN = b.ReleasePin('Pi/Broker', FILES)
DEP = b.Deployment('onedir', 'Pi/Broker', FILES, True, True, True, True)
PLAN = b.Plan('quarantine', (A, B), REV, A, D, 'machine')


def wire(channel_id, seq=1, **change):
    fields = dict(v=1, channel=channel_id, seq=seq, op='review', intent='quarantine',
                  selection=[A, B], revision=REV)
    fields.update(change)
    return json.dumps(fields).encode()


class Adapters:
    def __init__(self):
        self.peer = PEER
        self.dep = DEP
        self.plan = PLAN
        self.gate = self.approved = True
        self.now = 12.0
        self.shown = []

    def prompt(self, plan):
        self.shown.append(plan)
        return self.approved

    def session(self):
        return b.ReviewSession(PIN, peer=lambda: self.peer, deployment=lambda: self.dep,
                               resolve=lambda req, principal: self.plan,
                               native_gate=lambda plan: self.gate, prompt=self.prompt,
                               clock=lambda: self.now)


def test_preview_needs_no_privileges_and_cannot_create_review():
    ch = b.PreviewSession()
    p = ch.receive(wire(ch.channel, op='preview'))
    assert p.intent == 'quarantine' and p.selection == (A, B)
    assert not hasattr(ch, 'consume_review') and not hasattr(p, 'grant')
    for msg in (wire(ch.channel, op='preview'), wire(ch.channel, 2)):
        with pytest.raises(b.Denied):
            ch.receive(msg)
    assert ch.receive(wire(ch.channel, 2, op='preview', intent='restore')).intent == 'restore'


@pytest.mark.parametrize('bad', [
    {'v': True}, {'v': 2}, {'seq': True}, {'seq': 0}, {'seq': 2**64}, {'channel': 'x'},
    {'op': 'execute'}, {'intent': 'run'}, {'intent': ['restore']}, {'op': []},
    {'selection': []}, {'selection': [A, A]}, {'selection': [True]},
    {'selection': [r'C:\work\a.aex']}, {'selection': [str(i).zfill(32) for i in range(65)]},
    {'revision': '..'}, {'path': 'a'}, {'command': 'x'}, {'receipt': 'y'},
    {'database': 'z'}, {'confirmed': True}, {'sid': SID}, {'native_gate': True}])
def test_wire_rejects_noncanonical_payload(bad):
    with pytest.raises(b.Denied):
        b.parse(wire(A, **bad))


@pytest.mark.parametrize('raw', [
    b'{}', b'\xff', b'[]', b'null', b'{' + b' ' * 8192 + b'}',
    b'[' * 1100 + b'0' + b']' * 1100, b'NaN', 'not bytes',
    wire(A).replace(b'"v": 1', b'"v": 1, "v": 1'),
    wire(A).replace(b'"v": 1', b'"v": 1.0'), wire(A)+b' {}'])
def test_bad_framing_has_stable_denial(raw):
    with pytest.raises(b.Denied):
        b.parse(raw)


def test_review_does_not_return_grant_and_consumes_only_once():
    ad = Adapters()
    s = ad.session()
    assert U.logon != H.logon
    assert s.receive(wire(s.channel)) == 'review-recorded'
    assert ad.shown == [PLAN]
    assert s.consume_review() == 'fixture-review-consumed'
    assert not hasattr(s, 'execute')
    with pytest.raises(b.Denied):
        s.consume_review()


@pytest.mark.parametrize('change', [
    {'actual': replace(U, sid='S-1-5-21-2-2-3-1000')},
    {'actual': replace(U, logon=103)}, {'original': replace(U, session=3)},
    {'linked_original': H}, {'helper': replace(H, session=3)},
    {'helper': replace(H, sid='S-1-5-21-2-2-3-1000')}, {'actual_process': B},
    {'actual_helper': A}, {'restricted_local_pipe': False}, {'client_verified_helper': False},
    {'split_elevated': False}, {'restricted_local_pipe': 1}])
def test_mismatched_trusted_peer_rejected(change):
    ad = Adapters()
    ad.peer = replace(PEER, **change)
    with pytest.raises(b.Denied):
        ad.session()


@pytest.mark.parametrize('change', [
    {'kind': 'onefile'}, {'under_program_files': False}, {'restricted_tree': False},
    {'closed_loader': False}, {'complete': False}, {'root': 'Pi/../Broker'},
    {'files': FILES[:1]}, {'files': FILES+(( 'extra.dll', D),)},
    {'files': (FILES[0], ('runtime/engine.dll', 'f'*64))},
    {'files': FILES+(('PI-BROKER.EXE', D),)}, {'files': FILES+(('../x.dll', D),)}])
def test_deployment_requires_exact_independently_pinned_tree(change):
    assert not b.verified_deployment(PIN, replace(DEP, **change))


def test_untrusted_or_ambiguous_pin():
    assert not b.verified_deployment(None, DEP)
    for files in ((), (FILES[1],), FILES+(('PI-BROKER.EXE', D),), (('pi-broker.exe', 'bad'),),
                  (('pi-broker.exe', D),('aux.dll', D)), (('pi-broker.exe', D),('f. /e.dll', D))):
        assert not b.verified_deployment(replace(PIN, files=files), replace(DEP, files=files))
    assert b.verified_deployment(PIN, replace(DEP, files=tuple(reversed(FILES))))


@pytest.mark.parametrize('attr,bad', [
    ('plan', replace(PLAN, scope='user')), ('plan', replace(PLAN, intent='restore')),
    ('plan', replace(PLAN, revision=B)), ('plan', replace(PLAN, selection=(A,))),
    ('plan', replace(PLAN, generation='')), ('plan', replace(PLAN, target_digest='bad')),
    ('gate', False), ('gate', 1), ('approved', False), ('approved', 1)])
def test_review_refuses_without_bound_local_proof(attr,bad):
    ad = Adapters()
    setattr(ad, attr, bad)
    s = ad.session()
    with pytest.raises(b.Denied):
        s.receive(wire(s.channel))
    with pytest.raises(b.Denied):
        s.consume_review()


@pytest.mark.parametrize('attr,bad', [
    ('peer', replace(PEER, linked_original=H)), ('dep', replace(DEP, closed_loader=False)),
    ('plan', replace(PLAN, generation=B)), ('plan', replace(PLAN, target_digest='e'*64)),
    ('gate', False), ('now', 1000.0), ('now', 0.1)])
def test_consume_revalidates_burns_grant_on_failure(attr,bad):
    ad = Adapters()
    s = ad.session()
    s.receive(wire(s.channel))
    original = getattr(ad, attr)
    setattr(ad, attr, bad)
    with pytest.raises(b.Denied):
        s.consume_review()
    setattr(ad, attr, original)
    with pytest.raises(b.Denied):
        s.consume_review()


def test_replay_prior_worker_or_out_of_order_never_opens_prompt():
    ad = Adapters()
    s = ad.session()
    for raw in (wire(ad.session().channel), wire(s.channel, 2), wire(s.channel, op='preview')):
        with pytest.raises(b.Denied):
            s.receive(raw)
    s.receive(wire(s.channel))
    with pytest.raises(b.Denied):
        s.receive(wire(s.channel))
    assert ad.shown == [PLAN]


def test_prompt_change_and_concurrent_confirmation_fail_closed():
    ad = Adapters()
    entered, finish = Event(), Event()

    def hold(plan):
        entered.set()
        assert finish.wait(5)
        ad.plan = replace(plan, generation=B)
        return True

    ad.prompt = hold
    s = ad.session()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(s.receive, wire(s.channel))
        assert entered.wait(5)
        try:
            with pytest.raises(b.Denied):
                s.receive(wire(s.channel, 2))
            with pytest.raises(b.Denied):
                s.consume_review()
        finally:
            finish.set()
        with pytest.raises(b.Denied):
            future.result(5)
    with pytest.raises(b.Denied):
        s.consume_review()


def test_default_configuration_is_inert():
    with pytest.raises(b.Denied):
        b.ReviewSession()


def test_cancel_new_review_invalidates_previously_approved_plan():
    ad = Adapters()
    s = ad.session()
    s.receive(wire(s.channel))
    ad.approved = False
    with pytest.raises(b.Denied):
        s.receive(wire(s.channel, 2))
    with pytest.raises(b.Denied):
        s.consume_review()


def test_expiry_at_boundary_and_time_spent_revalidating():
    ad = Adapters()
    s = ad.session()
    s.receive(wire(s.channel))
    ad.now += 60
    with pytest.raises(b.Denied):
        s.consume_review()

    ad = Adapters()
    s = ad.session()
    s.receive(wire(s.channel))
    with ThreadPoolExecutor(max_workers=2) as pool:
        def consume_once():
            try:
                return s.consume_review()
            except b.Denied:
                return 'denied'
        assert sorted(pool.map(lambda _: consume_once(), range(2))) == [
            'denied', 'fixture-review-consumed']


def test_fail_closed_callback_and_held_subject_comparison_after_prompt():
    ad = Adapters()
    def change_peer(plan):
        ad.peer = replace(PEER, actual_process='1'*32, expected_process='1'*32)
        return True
    ad.prompt = change_peer
    s = ad.session()
    with pytest.raises(b.Denied):
        s.receive(wire(s.channel))
    with pytest.raises(b.Denied):
        s.consume_review()

    ad = Adapters()
    def bad(_):
        raise RuntimeError('private fixture path must not become an IPC error')
    ad.prompt = bad
    s = ad.session()
    with pytest.raises(b.Denied, match='^trusted observation unavailable$'):
        s.receive(wire(s.channel))

