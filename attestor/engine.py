"""A single serialization point for revocation and shipment state changes."""

import sqlite3
import time
from collections.abc import Callable

from .contracts import (
    Actor,
    Challenge,
    Commit,
    Effect,
    Event,
    History,
    Inspect,
    Prepare,
    Receipt,
    Reply,
    Result,
    Retire,
    Signed,
    Transfer,
    Unassign,
    Withdraw,
)
from .crypto import canonical, digest, fingerprint, fresh, sign, valid
from .policy import check, score
from .store import Store, one, person, shipment


class Unavailable(RuntimeError):
    """No authorization decision can be trusted."""


def current() -> int:
    return int(time.time())


class Engine:
    def __init__(self, store: Store, clock: Callable[[], int] = current):
        self.store = store
        self.clock = clock

    def _now(self, db: sqlite3.Connection) -> int:
        now = self.clock()
        row = one(db, "SELECT watermark FROM instance")
        if row is None or now < row["watermark"]:
            raise Unavailable("non-monotonic clock")
        db.execute("UPDATE instance SET watermark=?", (now,))
        return now

    def challenge(self, actor: Actor) -> Challenge:
        with self.store.transaction() as db:
            now = self._now(db)
            db.execute("DELETE FROM challenges WHERE deadline<=?", (now,))
            db.execute("DELETE FROM tickets WHERE deadline<=?", (now,))
            nonce = Challenge(
                actor=actor,
                nonce=fresh(),
                generation=self.store.generation,
                destination=self.store.destination,
                expires=now + 30,
            )
            who = person(db, actor.tenant, actor.name)
            if who and who["enabled"]:
                ids = (actor.tenant, actor.name)
                if (
                    db.execute(
                        "SELECT COUNT(*) FROM challenges WHERE tenant=? AND actor=?", ids
                    ).fetchone()[0]
                    >= 64
                ):
                    raise Unavailable("challenge capacity")
                db.execute(
                    "INSERT INTO challenges VALUES(?,?,?,?)", (digest(nonce), *ids, nonce.expires)
                )
            return nonce

    def apply(self, proof: Signed) -> Reply:
        challenge = proof.message.challenge
        actor = challenge.actor
        with self.store.transaction() as db:
            now = self._now(db)
            hit = db.execute(
                "DELETE FROM challenges WHERE digest=? AND deadline>?", (digest(challenge), now)
            )
            who = person(db, actor.tenant, actor.name)
            if not who:
                result = self._record(db, proof, now, "unknown_identity")
            elif not who["enabled"]:
                result = self._record(db, proof, now, "inactive")
            elif (
                hit.rowcount != 1
                or challenge.generation != self.store.generation
                or challenge.destination != self.store.destination
            ):
                result = self._record(db, proof, now, "challenge")
            elif not valid(who["pub"], proof.message, proof.signature):
                result = self._record(db, proof, now, "invalid_signature")
            else:
                result = self._run(db, proof, now, actor, who)
            response = Reply(result=result, signature=sign(self.store.signer, result))
        return response

    def _record(
        self,
        db: sqlite3.Connection,
        proof: Signed,
        now: int,
        decision: str,
        *,
        ticket: str | None = None,
        effect: Effect | None = None,
        history: tuple[Receipt, ...] = (),
    ) -> Result:
        cmd = proof.message.command
        path: tuple[str, ...] = ()
        ref = None
        if isinstance(cmd, Prepare | Commit):
            path = tuple(digest(g) for g in cmd.request.chain)
            ref = cmd.request.order.reference
        elif isinstance(cmd, Withdraw):
            path = (cmd.grant,)
        elif isinstance(cmd, Inspect):
            ref = cmd.reference
        elif isinstance(cmd, Retire | Unassign):
            ref = cmd.target
        elif isinstance(cmd, Transfer):
            ref = cmd.resource.code
        rules, risk = score(decision)
        seq = db.execute("SELECT COALESCE(MAX(seq),0)+1 FROM events").fetchone()[0]
        event = Event(
            sequence=seq,
            at=now,
            generation=self.store.generation,
            actor=proof.message.challenge.actor,
            operation=cmd.op,
            proof=digest(proof),
            path=path,
            reference=ref,
            decision=decision,
            rules=rules,
            risk=risk,
            writes=int(decision == "committed"),
        )
        receipt = Receipt(event=event, signature=sign(self.store.signer, event))
        db.execute(
            "INSERT INTO events VALUES(?,?,?)", (seq, event.actor.tenant, canonical(receipt))
        )
        if decision == "committed" and isinstance(cmd, Commit):
            order = cmd.request.order
            effect = Effect(
                order=order, sequence=seq, actor=event.actor.name, request=digest(cmd.request)
            )
            db.execute(
                "INSERT INTO effects VALUES(?,?,?,?)",
                (event.actor.tenant, order.reference, canonical(effect), seq),
            )
        return Result(receipt=receipt, ticket=ticket, effect=effect, history=history)

    def _run(
        self, db: sqlite3.Connection, proof: Signed, now: int, actor: Actor, who: sqlite3.Row
    ) -> Result:
        cmd = proof.message.command
        tenant = actor.tenant
        role = who["role"]

        def record(reason: str) -> Result:
            return self._record(db, proof, now, reason)

        if isinstance(cmd, Withdraw):
            if role == "owner":
                root = cmd.root
                if (
                    not root
                    or digest(root) != cmd.grant
                    or root.scope.issuer != actor.name
                    or root.scope.parent is not None
                    or root.scope.tenant != tenant
                    or not valid(who["pub"], root.scope, root.signature)
                ):
                    return record("role")
            elif role != "admin":
                return record("role")
            db.execute("INSERT OR IGNORE INTO withdrawals VALUES(?,?)", (tenant, cmd.grant))
            return record("revoked")
        if role == "unassigned":
            return record("role")
        if isinstance(cmd, Unassign):
            if role != "admin":
                return record("role")
            changed = db.execute(
                "UPDATE people SET role='unassigned' WHERE tenant=? AND name=? AND role='agent' AND enabled=1",
                (tenant, cmd.target),
            )
            return record("unassigned" if changed.rowcount == 1 else "role")
        if isinstance(cmd, Retire):
            if role != "admin" or cmd.target == actor.name:
                return record("role")
            if not person(db, tenant, cmd.target):
                return record("unknown_identity")
            db.execute(
                "UPDATE people SET enabled=0 WHERE tenant=? AND name=?", (tenant, cmd.target)
            )
            return record("retired")
        if isinstance(cmd, Transfer):
            if role != "admin":
                return record("role")
            owner = person(db, tenant, cmd.owner)
            if not owner or not owner["enabled"] or owner["role"] != "owner":
                return record("unknown_identity")
            if not shipment(db, tenant, cmd.resource.code):
                return record("unknown_resource")
            updated = db.execute(
                "UPDATE dispatch SET owner=?,revision=revision+1 WHERE tenant=? AND code=? AND revision=?",
                (cmd.owner, tenant, cmd.resource.code, cmd.resource.revision),
            )
            return record("transferred" if updated.rowcount == 1 else "ownership")
        if isinstance(cmd, Inspect):
            if role not in ("admin", "agent", "auditor"):
                return record("role")
            row = one(
                db,
                "SELECT body FROM effects WHERE tenant=? AND reference=?",
                (tenant, cmd.reference),
            )
            if not row:
                return record("missing_effect")
            effect = Effect.model_validate_json(row["body"])
            if role not in ("admin", "auditor") and effect.actor != actor.name:
                return record("missing_effect")
            return self._record(db, proof, now, "found", effect=effect)
        if isinstance(cmd, History):
            if role not in ("admin", "auditor"):
                return record("role")
            rows = db.execute(
                "SELECT receipt FROM events WHERE tenant=? AND seq>? AND json_extract(CAST(receipt AS TEXT),'$.event.operation')!='history' ORDER BY seq LIMIT 50",
                (tenant, cmd.after),
            )
            return self._record(
                db,
                proof,
                now,
                "history",
                history=tuple(Receipt.model_validate_json(r[0]) for r in rows),
            )
        if role != "agent":
            return record("role")
        req = cmd.request
        if isinstance(cmd, Commit):
            hit = db.execute(
                "DELETE FROM tickets WHERE digest=? AND tenant=? AND actor=? AND request=? AND deadline>?",
                (fingerprint(cmd.ticket), tenant, actor.name, digest(req), now),
            )
            if hit.rowcount != 1:
                return record("ticket")
        order = req.order
        existing = one(
            db, "SELECT body FROM effects WHERE tenant=? AND reference=?", (tenant, order.reference)
        )
        if existing:
            prior = Effect.model_validate_json(existing["body"])
            if prior.actor != actor.name or prior.request != digest(req):
                return record("conflict")
            return record("duplicate")
        reason = check(db, actor, req, self.store.generation, self.store.destination, now)
        if reason:
            return record(reason)
        if isinstance(cmd, Prepare):
            if (
                db.execute(
                    "SELECT COUNT(*) FROM tickets WHERE tenant=? AND actor=?", (tenant, actor.name)
                ).fetchone()[0]
                >= 64
            ):
                return record("capacity")
            ticket = fresh()
            db.execute(
                "INSERT INTO tickets VALUES(?,?,?,?,?)",
                (fingerprint(ticket), tenant, actor.name, digest(req), now + 60),
            )
            return self._record(db, proof, now, "prepared", ticket=ticket)
        changed = db.execute(
            "UPDATE dispatch SET window=?,revision=revision+1 WHERE tenant=? AND code=? AND revision=?",
            (order.window or "cancelled", tenant, order.resource.code, order.resource.revision),
        )
        if changed.rowcount != 1:
            raise Unavailable("write conflict")
        return record("committed")
