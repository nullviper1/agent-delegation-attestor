"""Trusted fixtures and local clock. No code here is loaded by the installed service."""

from __future__ import annotations

from dataclasses import dataclass

from attestor.contracts import Action, Actor, Link, Order, Request, Resource, Role
from attestor.crypto import Key, digest, fresh, grant, public
from attestor.sdk import Client, Transport, approve, delegate
from attestor.store import Store


@dataclass
class Clock:
    value: int = 1_800_000_000

    def __call__(self) -> int:
        return self.value


ROLES: dict[str, Role] = {
    "dispatch_owner": "owner",
    "replacement": "owner",
    "manager": "admin",
    "audit": "auditor",
    "other": "agent",
    **{f"worker{i}": "agent" for i in range(5)},
}


class Lab:
    def __init__(
        self, store: Store, transport: Transport, *, tenant: str = "north", enroll: bool = True
    ):
        self.tenant = tenant
        self.store = store
        self.transport = transport
        self.keys = {k: Key.generate() for k in ROLES}
        if enroll:
            for name, role in ROLES.items():
                store.enroll(self.identity(name), role, public(self.keys[name]))

    def identity(self, name: str) -> Actor:
        return Actor(tenant=self.tenant, name=name)

    def client(self, name: str) -> Client:
        return Client(
            self.transport,
            self.identity(name),
            self.keys[name],
            pin=public(self.store.signer),
            destination=self.store.destination,
            generation=self.store.generation,
        )

    def build(
        self,
        code: str,
        depth: int,
        now: int,
        family: str = "standard",
        *,
        revision: int = 0,
        stock: bool = True,
        ttl: int = 300,
    ) -> tuple[Client, Request]:
        if stock:
            self.store.stock(self.identity("dispatch_owner"), code)
        target = Resource(code=code, revision=revision)
        items = (target,) + tuple(Resource(code=f"spare{i}", revision=0) for i in range(1, depth))
        verbs: tuple[Action, ...] = (
            ("reschedule", "cancel")
            if family in {"narrow_actions", "both_narrowed"}
            else ("reschedule",)
        )
        if family in {"expired_at_commit", "last_second"}:
            ttl = 5
        root = approve(
            self.keys["dispatch_owner"],
            self.identity("dispatch_owner"),
            "worker0",
            destination="returns" if family == "wrong_audience" else self.store.destination,
            generation=self.store.generation,
            resources=items,
            actions=verbs,
            now=now,
            ttl=ttl,
            limit=depth,
        )
        path = [root]
        for i in range(1, depth):
            old = path[-1]
            if i != 1 or family != "narrow_actions":
                items = items[:-1]
            verbs = ("reschedule",)
            key = self.keys[old.scope.subject]
            sub = f"worker{i}"
            if i == 1 and family in {"add_resource", "add_action"}:
                # A signed but invalid test edge. The SDK builder refuses such changes.
                if family == "add_action":
                    verbs = ("reschedule", "cancel")
                else:
                    items = (*items, Resource(code="unrelated", revision=0))
                changed = old.scope.model_copy(
                    update={
                        "issuer": old.scope.subject,
                        "subject": sub,
                        "serial": fresh(),
                        "resources": items,
                        "actions": verbs,
                        "parent": digest(old),
                    }
                )
                edge = grant(key, changed)
            else:
                expiry = old.scope.expires - int(family == "shorter_expiry")
                edge = delegate(
                    key, old, sub, resources=items, actions=verbs, now=now, expires=expiry
                )
            path.append(edge)
        if family == "missing_parent":
            path.pop(1)
        if family == "wrong_resource":
            target = Resource(code="unrelated", revision=0)
        cancel = family == "add_action"
        order = Order(
            reference=f"job-{code}",
            resource=target,
            destination=self.store.destination,
            action="cancel" if cancel else "reschedule",
            window=None if cancel else ("am" if ord(code[-1]) % 2 else "pm"),
        )
        client = self.client("other" if family == "wrong_subject" else path[-1].scope.subject)
        return client, Request(chain=tuple(path), order=order)

    def sibling(self, link: Link) -> Link:
        return delegate(
            self.keys[link.scope.subject],
            link,
            "other",
            resources=link.scope.resources[:1],
            actions=("reschedule",),
            now=link.scope.issued,
        )
