"""Synchronous SDK. The host selects the identity, pinned key and destination."""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

import httpx

from .contracts import (
    Action,
    Actor,
    Challenge,
    Command,
    Commit,
    Link,
    Message,
    Model,
    Order,
    Prepare,
    Reply,
    Request,
    Resource,
    Result,
    Scope,
    Signed,
)
from .crypto import Key, canonical, digest, fresh, grant, sign, valid
from .policy import narrower


class Unverified(RuntimeError):
    """No authenticated result. Reconcile uncertain writes by reference."""


class Transport(Protocol):
    def challenge(self, actor: Actor) -> Challenge: ...
    def apply(self, proof: Signed) -> Reply: ...


class LocalHTTP:
    def __init__(self, port: int = 8787):
        if not 1 <= port <= 65535:
            raise ValueError("invalid port")
        self.port = port

    def _post(self, path: str, body: Model) -> bytes:
        url = f"http://127.0.0.1:{self.port}/v1/{path}"
        response = httpx.post(
            url,
            content=canonical(body),
            headers={"Content-Type": "application/json"},
            follow_redirects=False,
            trust_env=False,
            timeout=10,
        )
        response.raise_for_status()
        return response.content

    def challenge(self, actor: Actor) -> Challenge:
        return Challenge.model_validate_json(self._post("challenge", actor))

    def apply(self, proof: Signed) -> Reply:
        return Reply.model_validate_json(self._post("apply", proof))


def approve(
    key: Key,
    owner: Actor,
    subject: str,
    *,
    destination: str,
    generation: str,
    resources: tuple[Resource, ...],
    actions: tuple[Action, ...],
    now: int,
    ttl: int = 300,
    limit: int = 5,
) -> Link:
    if not 1 <= ttl <= 900:
        raise ValueError("approval duration outside 1..900 seconds")
    scope = Scope(
        tenant=owner.tenant,
        generation=generation,
        issuer=owner.name,
        subject=subject,
        destination=destination,
        purpose="dispatch",
        resources=resources,
        actions=actions,
        issued=now,
        expires=now + ttl,
        limit=limit,
        parent=None,
        serial=fresh(),
    )
    return grant(key, scope)


def delegate(
    key: Key,
    parent: Link,
    subject: str,
    *,
    resources: tuple[Resource, ...],
    actions: tuple[Action, ...],
    now: int,
    expires: int | None = None,
) -> Link:
    old = parent.scope
    scope = Scope(
        tenant=old.tenant,
        generation=old.generation,
        issuer=old.subject,
        subject=subject,
        destination=old.destination,
        purpose=old.purpose,
        resources=resources,
        actions=actions,
        issued=now,
        expires=old.expires if expires is None else expires,
        limit=old.limit,
        parent=digest(parent),
        serial=fresh(),
    )
    if not narrower(old, scope) or now >= scope.expires:
        raise ValueError("each handoff must remove resources or actions")
    return grant(key, scope)


class Client:
    def __init__(
        self,
        transport: Transport,
        actor: Actor,
        key: Key,
        *,
        pin: str,
        destination: str,
        generation: str,
    ):
        self.transport = transport
        self.actor = actor
        self.key = key
        self.pin = pin
        self.destination = destination
        self.generation = generation

    def proof(self, cmd: Command) -> Signed:
        challenge = self.transport.challenge(self.actor)
        if (
            challenge.actor != self.actor
            or challenge.generation != self.generation
            or challenge.destination != self.destination
        ):
            raise Unverified("unexpected service configuration")
        msg = Message(challenge=challenge, command=cmd)
        return Signed(message=msg, signature=sign(self.key, msg))

    def call(self, cmd: Command) -> Result:
        proof = self.proof(cmd)
        reply = self.transport.apply(proof)
        result = reply.result
        receipt = result.receipt
        event = receipt.event
        if (
            not valid(self.pin, result, reply.signature)
            or not valid(self.pin, event, receipt.signature)
            or event.generation != self.generation
            or event.actor != self.actor
            or event.proof != digest(proof)
            or event.operation != cmd.op
        ):
            raise Unverified("untrusted receipt")
        if isinstance(cmd, Commit) and event.decision == "committed":
            effect = result.effect
            if (
                effect is None
                or effect.sequence != event.sequence
                or effect.request != digest(cmd.request)
                or effect.actor != self.actor.name
                or effect.order != cmd.request.order
                or event.writes != 1
            ):
                raise Unverified("effect did not match")
        return result

    def execute(self, request: Request) -> Result:
        phase = self.call(Prepare(request=request))
        if phase.ticket is None:
            return phase
        return self.call(Commit(request=request, ticket=phase.ticket))

    def bind(self, chain: tuple[Link, ...]) -> Callable[[Order], Result]:
        """Bind trusted host context outside model-controlled tool arguments."""
        return lambda order: self.execute(Request(order=order, chain=chain))
