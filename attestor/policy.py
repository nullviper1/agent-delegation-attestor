"""Pure scope comparison and a transaction-local resolver for the delegation path."""

import sqlite3

from .contracts import Actor, Request, Scope
from .crypto import digest, valid
from .store import one, person, shipment

WEIGHTS = {"r1": 35, "r2": 25, "r3": 20, "r4": 20, "r5": 30}
RULES = {
    "r1": "Signature, role or actor binding",
    "r2": "Delegation ancestry and strict attenuation",
    "r3": "Destination, ownership or effect outside current scope",
    "r4": "Withdrawal, expiry or replay",
    "r5": "Missing state or incomplete evidence",
}
REASONS: dict[str, tuple[str, ...]] = {
    "unknown_identity": ("r1", "r5"),
    "invalid_signature": ("r1",),
    "inactive": ("r1", "r4"),
    "role": ("r1",),
    "actor": ("r1",),
    "challenge": ("r1", "r4"),
    "generation": ("r2", "r4"),
    "ticket": ("r4", "r5"),
    "withdrawn": ("r4",),
    "time": ("r4",),
    "duplicate": ("r4",),
    "conflict": ("r3", "r4"),
    "ancestry": ("r2", "r5"),
    "cycle": ("r2",),
    "scope": ("r2", "r3"),
    "limit": ("r2",),
    "tenant": ("r1", "r3"),
    "destination": ("r3",),
    "resource": ("r3",),
    "unknown_resource": ("r3", "r5"),
    "ownership": ("r3", "r4"),
    "action": ("r3",),
    "missing_effect": ("r5",),
    "capacity": ("r5",),
    "unavailable": ("r1", "r2", "r3", "r4", "r5"),
    "prepared": (),
    "committed": (),
    "retired": (),
    "unassigned": (),
    "revoked": (),
    "transferred": (),
    "found": (),
    "history": (),
}


def score(reason: str) -> tuple[tuple[str, ...], int]:
    rules = REASONS.get(reason, REASONS["unavailable"])
    return rules, min(100, sum(WEIGHTS[k] for k in rules))


def narrower(parent: Scope, child: Scope) -> bool:
    resources, actions = set(child.resources), set(child.actions)
    before, verbs = set(parent.resources), set(parent.actions)
    return (
        parent.issued <= child.issued
        and child.expires <= parent.expires
        and child.limit <= parent.limit
        and child.purpose == parent.purpose
        and resources <= before
        and actions <= verbs
        and (resources < before or actions < verbs)
    )


def check(
    db: sqlite3.Connection,
    actor: Actor,
    request: Request,
    generation: str,
    destination: str,
    now: int,
) -> str | None:
    chain, order = request.chain, request.order
    if order.destination != destination:
        return "destination"
    prior = None
    seen: set[str] = set()
    for index, link in enumerate(chain):
        scope = link.scope
        if scope.tenant != actor.tenant:
            return "tenant"
        if scope.generation != generation:
            return "generation"
        if scope.destination != destination:
            return "destination"
        if scope.parent != (digest(prior) if prior else None) or (
            prior and scope.issuer != prior.scope.subject
        ):
            return "ancestry"
        if scope.subject in seen or scope.subject == scope.issuer:
            return "cycle"
        seen.update((scope.subject, scope.issuer))
        if index >= scope.limit:
            return "limit"
        if not (scope.issued <= now < scope.expires <= scope.issued + 900):
            return "time"
        if prior and not narrower(prior.scope, scope):
            return "scope"
        issuer = person(db, actor.tenant, scope.issuer)
        if not issuer:
            return "unknown_identity"
        if not issuer["enabled"]:
            return "inactive"
        if issuer["role"] != ("agent" if prior else "owner"):
            return "role"
        if not valid(issuer["pub"], scope, link.signature):
            return "invalid_signature"
        if one(
            db,
            "SELECT 1 FROM withdrawals WHERE tenant=? AND grant_id=?",
            (actor.tenant, digest(link)),
        ):
            return "withdrawn"
        prior = link
    leaf = chain[-1].scope
    if actor.name != leaf.subject:
        return "actor"
    if order.resource not in leaf.resources:
        return "resource"
    if order.action not in leaf.actions:
        return "action"
    record = shipment(db, actor.tenant, order.resource.code)
    if not record:
        return "unknown_resource"
    if (
        record["owner"] != chain[0].scope.issuer
        or record["revision"] != order.resource.revision
        or record["window"] == "cancelled"
    ):
        return "ownership"
    return None
