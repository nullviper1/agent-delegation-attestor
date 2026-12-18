from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from threading import Barrier

import pytest
from pydantic import ValidationError

from attestor.contracts import (
    Actor,
    Commit,
    History,
    Inspect,
    Prepare,
    Request,
    Resource,
    Result,
    Retire,
    Transfer,
    Withdraw,
)
from attestor.crypto import Key, canonical, digest, grant, public, valid
from attestor.demo import walkthrough
from attestor.engine import Engine, Unavailable
from attestor.policy import score
from attestor.sdk import Client, Unverified, delegate
from attestor.store import Store, connect
from scripts.evaluate import Metrics, scenario
from scripts.lab import Clock, Lab
from scripts.oracle import generate


@pytest.fixture
def t() -> Clock:
    return Clock()


@pytest.fixture
def lab(tmp_path: Path, t: Clock) -> Lab:
    db = Store.create(tmp_path)
    return Lab(db, Engine(db, t))


def pending(c: Client, req: Request) -> Commit:
    result = c.call(Prepare(request=req))
    assert result.ticket
    return Commit(request=req, ticket=result.ticket)


def decision(r: Result) -> str:
    return r.receipt.event.decision


def test_demo() -> None:
    rows = walkthrough()
    assert [r.event.decision for r in rows] == [
        "prepared",
        "revoked",
        "withdrawn",
        "missing_effect",
        "prepared",
        "committed",
        "found",
    ]
    assert rows[1].event.path[0] == rows[2].event.path[1]
    assert sum(r.event.writes for r in rows) == 1


def test_deny_unknown() -> None:
    assert score("ancestry")[1] == 55
    assert score("new_reason")[1] == 100
    assert score("committed")[1] == 0


@pytest.mark.parametrize("case", [c.id for c in generate() if c.variant == 1])
def test_template(lab: Lab, t: Clock, case: str) -> None:
    row = next(c for c in generate() if c.id == case)
    stats = Metrics()
    scenario(lab.store, lab, stats, t, row)
    assert stats.at_write == {"tn" if row.expected_allow else "tp": 1}


def test_frozen_strata() -> None:
    rows = generate()
    assert len({r.id for r in rows}) == 1200
    assert sum(r.expected_allow for r in rows) == 600
    assert {r.depth for r in rows} == {2, 3, 4, 5}


def test_nonce_consumed_even_on_bad_proof(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 3, t())
    proof = c.proof(Prepare(request=req))
    invalid = proof.model_copy(update={"signature": "0" * 128})
    assert decision(c.transport.apply(invalid).result) == "invalid_signature"
    assert decision(c.transport.apply(proof).result) == "challenge"


def test_proof_binding_and_audit(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 3, t())
    proof = c.proof(Prepare(request=req))
    result = c.transport.apply(proof).result
    assert result.ticket
    assert valid(c.pin, result.receipt.event, result.receipt.signature)
    raw = canonical(result.receipt)
    assert result.ticket.encode() not in raw and proof.message.challenge.nonce.encode() not in raw
    assert req.chain[0].signature.encode() not in raw
    c.pin = public(Key.generate())
    with pytest.raises(Unverified):
        c.call(Prepare(request=req))


def test_untrusted_server_configuration(lab: Lab) -> None:
    admin = lab.client("manager")
    admin.destination = "other"
    with pytest.raises(Unverified):
        admin.call(History())


def test_expiry_and_watermark(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 3, t())
    cmd = pending(c, req)
    proof = c.proof(cmd)
    t.value += 30
    assert decision(c.transport.apply(proof).result) == "challenge"
    t.value += 30
    assert decision(c.call(cmd)) == "ticket"
    t.value -= 1
    with pytest.raises(Unavailable):
        c.proof(cmd)


def test_ticket_binding_and_retry(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 2, t())
    cmd = pending(c, req)
    changed = req.model_copy(
        update={"order": req.order.model_copy(update={"reference": "changed"})}
    )
    assert decision(c.call(Commit(request=changed, ticket=cmd.ticket))) == "ticket"
    assert decision(lab.client("other").call(cmd)) == "ticket"
    assert decision(c.call(cmd)) == "committed"
    assert decision(c.call(cmd)) == "ticket"
    assert decision(c.execute(req)) == "duplicate"
    other = req.model_copy(
        update={
            "order": req.order.model_copy(
                update={"window": "pm" if req.order.window == "am" else "am"}
            )
        }
    )
    assert decision(c.execute(other)) == "conflict"


def test_admin_and_tenant_isolation(lab: Lab, t: Clock) -> None:
    other = Lab(lab.store, lab.transport, tenant="south")
    c, req = lab.build("r", 2, t())
    audit = lab.client("audit")
    assert decision(audit.call(Retire(target="worker1"))) == "role"
    assert decision(c.call(Withdraw(grant=digest(req.chain[0])))) == "role"
    assert decision(c.call(History())) == "role"
    assert decision(other.client("worker1").execute(req)) == "tenant"
    assert decision(other.client("manager").call(Withdraw(grant=digest(req.chain[0])))) == "revoked"
    assert c.execute(req).effect
    assert not other.client("audit").call(Inspect(reference=req.order.reference)).effect
    assert all(
        e.event.actor.tenant == "south" for e in other.client("audit").call(History()).history
    )
    assert not lab.client("other").call(Inspect(reference=req.order.reference)).effect
    assert not audit.call(History(after=100)).history


def test_stale_grant_after_round_trip_transfer(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 2, t())
    admin = lab.client("manager")
    for i, name in enumerate(("replacement", "dispatch_owner")):
        assert (
            decision(admin.call(Transfer(resource=Resource(code="r", revision=i), owner=name)))
            == "transferred"
        )
    assert decision(c.execute(req)) == "ownership"


def test_cancel_terminal(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 2, t(), "narrow_actions")
    root = req.chain[0]
    cancel = req.order.model_copy(update={"action": "cancel", "window": None})
    assert decision(c.execute(Request(chain=req.chain, order=cancel))) == "action"
    assert (
        decision(lab.client("worker0").execute(Request(chain=(root,), order=cancel))) == "committed"
    )
    c, req = lab.build("r", 2, t(), stock=False, revision=1)
    req = req.model_copy(update={"order": req.order.model_copy(update={"reference": "new"})})
    assert decision(c.execute(req)) == "ownership"


def test_bad_links(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 2, t())
    a, b = req.chain
    with pytest.raises(ValueError):
        delegate(
            lab.keys["worker0"],
            a,
            "worker1",
            resources=a.scope.resources,
            actions=a.scope.actions,
            now=t(),
        )
    with pytest.raises(ValidationError):
        Resource(code="r", revision=True)
    variants: list[tuple[dict[str, object], str]] = [
        ({"expires": a.scope.expires + 1}, "scope"),
        ({"subject": "worker0"}, "cycle"),
        ({"generation": "Z" * 43}, "generation"),
        ({"limit": 1}, "limit"),
    ]
    for changes, reason in variants:
        new = grant(lab.keys["worker0"], b.scope.model_copy(update=changes))
        assert decision(c.execute(Request(chain=(a, new), order=req.order))) == reason
    forged = grant(lab.keys["other"], b.scope)
    assert decision(c.execute(Request(chain=(a, forged), order=req.order))) == "invalid_signature"


def test_retired_ancestor_and_unrelated_role(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 4, t())
    cmd = pending(c, req)
    assert decision(lab.client("manager").call(Retire(target="worker0"))) == "retired"
    assert decision(c.call(cmd)) == "inactive"
    assert (
        decision(
            lab.client("dispatch_owner").call(
                Withdraw(grant=digest(req.chain[1]), root=req.chain[1])
            )
        )
        == "role"
    )


def test_duplicate_commit_race(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 4, t())
    cmd = pending(c, req)
    barrier = Barrier(8, timeout=10)

    def attempt(i: int) -> str:
        proof = c.proof(cmd)
        barrier.wait()
        return decision(c.transport.apply(proof).result)

    with ThreadPoolExecutor(8) as pool:
        outcomes = list(pool.map(attempt, range(8)))
    assert sorted(outcomes) == ["committed"] + ["ticket"] * 7
    with closing(connect(lab.store.file)) as db:
        assert db.execute("SELECT COUNT(*) FROM effects").fetchone()[0] == 1


@pytest.mark.parametrize("trial", range(6))
def test_commit_withdraw_order(lab: Lab, t: Clock, trial: int) -> None:
    c, req = lab.build("r", 4, t())
    cmd = pending(c, req)
    barrier = Barrier(2, timeout=10)

    def either(write: bool) -> Result:
        proof = (
            c.proof(cmd)
            if write
            else lab.client("manager").proof(Withdraw(grant=digest(req.chain[1])))
        )
        barrier.wait()
        return c.transport.apply(proof).result

    with ThreadPoolExecutor(2) as pool:
        result, revoke = pool.map(either, [True, False])
    assert decision(revoke) == "revoked"
    first = result.receipt.event.sequence < revoke.receipt.event.sequence
    assert decision(result) == ("committed" if first else "withdrawn")
    assert bool(lab.client("audit").call(Inspect(reference=req.order.reference)).effect) == first


def test_atomic_failure_rolls_back(lab: Lab, t: Clock) -> None:
    c, req = lab.build("r", 3, t())
    cmd = pending(c, req)
    with lab.store.transaction() as db:
        db.execute(
            "CREATE TRIGGER stop BEFORE INSERT ON effects BEGIN SELECT RAISE(ABORT,'test interruption'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        c.call(cmd)
    with lab.store.transaction() as db:
        assert db.execute("SELECT revision FROM dispatch").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 1
        db.execute("DROP TRIGGER stop")
    assert decision(c.call(cmd)) == "committed"


def test_offline_restore(lab: Lab, t: Clock, tmp_path: Path) -> None:
    c, req = lab.build("r", 3, t())
    cmd = pending(c, req)
    allowed, other = lab.build("p", 2, t())
    saved = allowed.execute(other)
    backup = tmp_path / "copy.db"
    lab.store.backup(backup)
    lab.client("manager").call(Withdraw(grant=digest(req.chain[0])))
    assert decision(c.call(cmd)) == "withdrawn"
    restored = Store.create(tmp_path / "restored", backup=backup)
    assert restored.generation != lab.store.generation
    restored_engine = Engine(restored, t)
    c.transport = restored_engine
    with pytest.raises(Unverified):
        c.call(cmd)
    c.generation = restored.generation
    c.pin = public(restored.signer)
    assert decision(c.call(cmd)) == "inactive"

    def fresh(name: str) -> Client:
        a = Actor(tenant="north", name=name)
        key = Key.generate()
        restored.enroll(
            a,
            "admin" if name == "newadmin" else "owner" if name == "newowner" else "agent",
            public(key),
        )
        return Client(
            restored_engine, a, key, pin=c.pin, destination="dispatch", generation=c.generation
        )

    admin = fresh("newadmin")
    assert admin.call(Inspect(reference=other.order.reference)).effect == saved.effect
    owner, worker = fresh("newowner"), fresh("newworker")
    assert decision(worker.execute(req)) == "generation"
    assert (
        decision(admin.call(Transfer(resource=req.order.resource, owner=owner.actor.name)))
        == "transferred"
    )
    from attestor.sdk import approve

    r = Resource(code="r", revision=1)
    new = approve(
        owner.key,
        owner.actor,
        worker.actor.name,
        destination="dispatch",
        generation=c.generation,
        resources=(r,),
        actions=("reschedule",),
        now=t(),
    )
    assert worker.execute(
        Request(chain=(new,), order=req.order.model_copy(update={"resource": r}))
    ).effect
