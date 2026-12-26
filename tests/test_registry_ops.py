"""F17: fixture-only undo and post-removal audit; no host registry or I/O."""
from dataclasses import replace
import pytest
from ae_plugin_installer.registry_ops import (Actor, Address, Image, Ref, FixtureRegistry,
                                              Direction, Undo, FIXTURE_KEY)
from ae_plugin_installer.remainder_audit import (AuditScope, Category, FixtureClaims, Finding, Observation,
                                                Classification, audit, review_selection)

SID = "S-1-5-21-1-2-3-1001"
OTHER = "S-1-5-21-1-2-3-1002"
ACT = Actor(SID, SID)
REF = Ref("receipt-1", "step-2")
ABS = Image.absent()
EMPTY = Image("SZ", b"")
WRITTEN = Image("BINARY", b"private-raw-data")
SCOPE = AuditScope("product-1", SID, 3)


def target(hive="HKCU", view=64, name="State"):
    return Address(hive, view, SID if hive == "HKCU" else None, FIXTURE_KEY, name)


def fixture(addr=None, before=ABS, actor=ACT):
    addr = addr or target()
    reg = FixtureRegistry()
    reg.observe_external(addr, before)
    reg.install(REF, addr, actor, WRITTEN)
    return reg, addr


@pytest.mark.parametrize("hive,view", [("HKLM",32), ("HKLM",64), ("HKCU",32), ("HKCU",64)])
@pytest.mark.parametrize("before", [ABS, EMPTY, Image("SZ", b"\x00\x00"),
                                    Image("MULTI_SZ", b"A\x00\x00\x00\x00\x00"),
                                    Image("DWORD", b"\x00\x00\x00\x01"), WRITTEN])
def test_exact_value_undo(hive,view,before):
    actor = Actor(SID, SID, elevated=(hive == "HKLM"))
    reg, addr = fixture(target(hive,view), before, actor)
    plan = reg.preview(REF, addr, actor)
    expected = Direction.NO_CHANGE if before == WRITTEN else (
        Direction.REMOVE_VALUE if before == ABS else Direction.RESTORE_VALUE)
    assert plan.direction is expected and plan.live is False
    assert "private-raw-data" not in repr((WRITTEN, plan))
    assert reg.confirm(plan, actor, consent=False) is Undo.REFUSED
    assert reg.read(addr) == WRITTEN
    assert reg.confirm(plan, actor, consent=True) is (
        Undo.NO_CHANGE if before == WRITTEN else Undo.RESTORED)
    assert reg.read(addr) == before
    assert reg.confirm(plan, actor, consent=True) is Undo.REFUSED
    assert reg.preview(REF, addr, actor).direction is Direction.NO_CHANGE


@pytest.mark.parametrize("key,name", [(r"Software\Adobe","Setting"), (r"Software\Classes\CLSID","State"),
    (r"SYSTEM\CurrentControlSet\Services","State"), (r"Software\Microsoft\Windows\CurrentVersion\Uninstall","State"),
    (FIXTURE_KEY,"License"), (FIXTURE_KEY,"*"), (FIXTURE_KEY,""), (FIXTURE_KEY+"\\..","State")])
def test_scope_not_inferred_from_receipt_or_caller(key,name):
    reg=FixtureRegistry()
    with pytest.raises(ValueError):
        reg.install(REF, Address("HKCU",64,SID,key,name), ACT, WRITTEN)


def test_absent_empty_lossless_and_schema_rejects():
    assert len({ABS, EMPTY, Image("BINARY",b""), Image("SZ",b"\x00\x00")}) == 4
    for kind,raw in ((None,b"x"),("DWORD",b"123"),("QWORD",b"1"),("LINK",b"secret"),("SZ",bytearray())):
        with pytest.raises(ValueError):
            Image(kind,raw)
    assert "private-raw-data" not in repr(WRITTEN)


def test_scope_and_verified_receipt_binding():
    reg,addr=fixture()
    assert reg.preview(Ref("legacy-reg-import","step"),addr,ACT).direction is Direction.BLOCKED
    assert reg.preview(Ref(REF.receipt,"script"),addr,ACT).direction is Direction.BLOCKED
    for foreign in [target(view=32), target("HKLM"), target(name="Mode"), replace(addr,sid=OTHER)]:
        assert reg.preview(REF,foreign,ACT).direction is Direction.BLOCKED
    for actor in [Actor(SID,OTHER,True), Actor(OTHER,OTHER), Actor(OTHER,SID,True)]:
        assert reg.preview(REF,addr,actor).direction is Direction.BLOCKED
    with pytest.raises(ValueError):
        reg.install(Ref("other","m"), target("HKLM"), ACT, WRITTEN)
    assert reg.read(target("HKLM")) == ABS


def test_stale_preview_and_aba_or_shared_are_preserved():
    reg,addr=fixture()
    plan=reg.preview(REF,addr,ACT)
    assert reg.confirm(replace(plan),ACT,consent=True) is Undo.REFUSED
    assert reg.confirm(plan,Actor(OTHER,OTHER),consent=True) is Undo.REFUSED
    reg.observe_external(addr,Image("SZ",WRITTEN.raw))
    assert reg.confirm(plan,ACT,consent=True) is Undo.REFUSED
    assert reg.preview(REF,addr,ACT).direction is Direction.BLOCKED
    reg.observe_external(addr,WRITTEN)
    assert reg.preview(REF,addr,ACT).direction is Direction.BLOCKED
    other,a=fixture()
    p=other.preview(REF,a,ACT)
    other.mark_shared(a)
    assert other.confirm(p,ACT,consent=True) is Undo.REFUSED
    assert other.preview(REF,a,ACT).direction is Direction.BLOCKED
    assert other.read(a)==WRITTEN


def test_distinct_fixture_and_receipt_reuse():
    a,addr=fixture()
    b,_=fixture()
    assert b.confirm(a.preview(REF,addr,ACT),ACT,consent=True) is Undo.REFUSED
    with pytest.raises(ValueError):
        a.install(REF,target(view=32),ACT,EMPTY)
    with pytest.raises(ValueError):
        a.install(Ref("new","same"),addr,ACT,EMPTY)


def evidence(rid="artifact-1", *, category=Category.COMPONENT, state=Observation.PRESENT, rev=9,
             shared=False, possible=False, scope=SCOPE):
    return Finding(scope,rid,category,state,rev,shared,possible)


def ledger(*entries):
    book=FixtureClaims()
    for i, (scope, resource, rev) in enumerate(entries):
        assert book.install_created(scope,resource,Category.COMPONENT,rev,Ref("fixture",str(i)))
    return book


def test_remainder_read_only_and_separate_selection():
    rows=[evidence(),evidence("guess",possible=True),evidence("missing",state=Observation.MISSING),
          evidence("shared",shared=True),evidence("denied",state=Observation.UNKNOWN),
          evidence("not-known"),evidence("wrong-rev",rev=10)]
    claims=ledger((SCOPE,"artifact-1",9),(SCOPE,"denied",9),(SCOPE,"wrong-rev",9))
    report=audit(SCOPE,rows,claims)
    assert [r.status for r in report.rows]==[
        Classification.OWNED,Classification.POSSIBLE,Classification.MISSING,
        Classification.SHARED,Classification.UNKNOWN,Classification.UNKNOWN,Classification.UNKNOWN]
    assert not report.live and not report.selected
    assert not review_selection(report,["artifact-1"],SCOPE,consent=False)
    assert not review_selection(report,["artifact-1","guess"],SCOPE,consent=True)
    assert not review_selection(report,["artifact-1"],replace(SCOPE,revision=4),consent=True)
    assert review_selection(report,["artifact-1"],SCOPE,consent=True)==("artifact-1",)
    assert not report.selected


@pytest.mark.parametrize("category",[Category.CACHE,Category.LOG,Category.LICENSE,Category.PREFERENCES,
                                     Category.SHARED_ADOBE,Category.SYSTEM,Category.VENDOR_REGISTRATION])
def test_protected_even_with_matching_claim(category):
    rows=[evidence(category=category)]
    claims=FixtureClaims()
    assert not claims.install_created(SCOPE,"artifact-1",category,9,REF)
    report=audit(SCOPE,rows,claims)
    assert report.rows[0].status is Classification.PROTECTED
    assert not review_selection(report,["artifact-1"],SCOPE,consent=True)


def test_ambiguous_foreign_and_unknown_provenance_never_owned():
    foreign=replace(SCOPE,sid=OTHER)
    direct=ledger((SCOPE,"artifact-1",9))
    both=ledger((SCOPE,"artifact-1",9))
    both.seed(foreign,"artifact-1",Category.COMPONENT,9)
    elsewhere=ledger((foreign,"artifact-1",9))
    for findings,claims in [([evidence(),evidence()],direct),([evidence()],both),
             ([evidence()],elsewhere), ([evidence()],[{"old_txt":"matched path"}]),
             ([evidence(scope=foreign)],elsewhere)]:
        report=audit(SCOPE,findings,claims)
        assert not review_selection(report,["artifact-1"],SCOPE,consent=True)


def test_preexisting_item_and_unreadable_or_removed_value():
    book=FixtureClaims()
    book.seed(SCOPE,"artifact-1",Category.COMPONENT,9)
    assert not book.install_created(SCOPE,"artifact-1",Category.COMPONENT,9,REF)
    assert audit(SCOPE,[evidence()],book).rows[0].status is Classification.UNKNOWN
    reg,addr=fixture(before=Image("EXPAND_SZ", b"%\x00A\x00%\x00\x00\x00"))
    plan=reg.preview(REF,addr,ACT)
    reg.observe_external(addr,ABS)
    assert reg.confirm(plan,ACT,consent=True) is Undo.REFUSED
    assert reg.preview(REF,addr,ACT).direction is Direction.BLOCKED
    assert reg.read(addr)==ABS


def test_separate_views_preserve_sibling_and_scoped_revision():
    reg,first=fixture(target(view=64))
    second=target(view=32)
    plan=reg.preview(REF,first,ACT)
    reg.install(Ref("other","step"),second,ACT,EMPTY)
    assert reg.confirm(plan,ACT,consent=True) is Undo.REFUSED
    assert reg.confirm(reg.preview(REF,first,ACT),ACT,consent=True) is Undo.RESTORED
    assert reg.read(second)==EMPTY


def test_foreign_uac_machine_resource_never_confirmed():
    actor=Actor(SID,SID,True)
    reg,addr=fixture(target("HKLM"),actor=actor)
    plan=reg.preview(REF,addr,actor)
    for wrong in [Actor(SID,OTHER,True),Actor(OTHER,OTHER,True),ACT]:
        assert reg.confirm(plan,wrong,consent=True) is Undo.REFUSED
    assert reg.read(addr)==WRITTEN

@pytest.mark.parametrize("old_first",[True,False])
def test_shared_physical_resource_across_products_never_owned(old_first):
    a=replace(SCOPE,product="fixture-A")
    b=replace(SCOPE,product="fixture-B")
    shared="shared-artifact"
    single="b-private"
    claims=FixtureClaims()
    local=Ref("B","single")
    popular=Ref("B","shared")
    assert claims.install_created(b,single,Category.COMPONENT,9,local)
    if old_first:
        claims.seed(a,shared,Category.COMPONENT,9)
        assert not claims.install_created(b,shared,Category.COMPONENT,9,popular)
    else:
        assert claims.install_created(b,shared,Category.COMPONENT,9,popular)
        old=audit(b,[evidence(shared,scope=b),evidence(single,scope=b)],claims)
        assert review_selection(old,[shared],b,consent=True)==(shared,)
        claims.seed(a,shared,Category.COMPONENT,9)
        assert not review_selection(old,[shared],b,consent=True)
        assert review_selection(old,[single],b,consent=True)==(single,)
    now=audit(b,[evidence(shared,scope=b),evidence(single,scope=b)],claims)
    assert [r.status for r in now.rows]==[Classification.SHARED,Classification.OWNED]
    assert not review_selection(now,[shared],b,consent=True)
    assert review_selection(now,[single],b,consent=True)==(single,)
    assert not review_selection(now,[single,shared],b,consent=True)
    foreign=audit(a,[evidence(shared,scope=a)],claims)
    assert not review_selection(foreign,[shared],a,consent=True)


def test_other_generation_is_uncertain_not_proof_of_new_ownership():
    claims=FixtureClaims()
    other=replace(SCOPE,product="older-product")
    claims.seed(other,"opaque-identity",Category.COMPONENT,7)
    assert not claims.install_created(SCOPE,"opaque-identity",Category.COMPONENT,9,REF)
    report=audit(SCOPE,[evidence("opaque-identity")],claims)
    assert report.rows[0].status is Classification.UNKNOWN
    assert not review_selection(report,["opaque-identity"],SCOPE,consent=True)



def test_reobserved_owned_resource_does_not_regain_ownership_after_aba():
    claims=ledger((SCOPE,"artifact-1",9))
    old=audit(SCOPE,[evidence()],claims)
    assert review_selection(old,["artifact-1"],SCOPE,consent=True)==("artifact-1",)
    claims.seed(SCOPE,"artifact-1",Category.COMPONENT,10)
    claims.seed(SCOPE,"artifact-1",Category.COMPONENT,9)
    assert not review_selection(old,["artifact-1"],SCOPE,consent=True)
    assert audit(SCOPE,[evidence()],claims).rows[0].status is Classification.UNKNOWN
