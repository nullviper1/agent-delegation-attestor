"""The signed wire vocabulary. All opaque identifiers are ASCII and case sensitive."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,47}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Secret = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]
Signature = Annotated[str, Field(pattern=r"^[0-9a-f]{128}$")]
Number = Annotated[int, Field(ge=0, le=2**53 - 1)]
Role = Literal["owner", "agent", "admin", "auditor"]
Action = Literal["reschedule", "cancel"]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Actor(Model):
    tenant: Name
    name: Name


class Resource(Model):
    code: Name
    revision: Number


class Scope(Model):
    tenant: Name
    generation: Secret
    issuer: Name
    subject: Name
    destination: Name
    purpose: Literal["dispatch"]
    resources: tuple[Resource, ...] = Field(min_length=1, max_length=24)
    actions: tuple[Action, ...] = Field(min_length=1, max_length=2)
    issued: Number
    expires: Number
    limit: int = Field(ge=1, le=5)
    parent: Digest | None
    serial: Secret

    @model_validator(mode="after")
    def distinct(self) -> Scope:
        if len({x.code for x in self.resources}) != len(self.resources) or len(
            set(self.actions)
        ) != len(self.actions):
            raise ValueError("ambiguous scope")
        return self


class Link(Model):
    scope: Scope
    signature: Signature


class Order(Model):
    reference: Name
    destination: Name
    resource: Resource
    action: Action
    window: Literal["am", "pm"] | None

    @model_validator(mode="after")
    def coherent(self) -> Order:
        if (self.window is None) != (self.action == "cancel"):
            raise ValueError("reschedule needs a window and cancellation excludes it")
        return self


class Request(Model):
    chain: tuple[Link, ...] = Field(min_length=1, max_length=5)
    order: Order


class Prepare(Model):
    op: Literal["prepare"] = "prepare"
    request: Request


class Commit(Model):
    op: Literal["commit"] = "commit"
    request: Request
    ticket: Secret


class Withdraw(Model):
    op: Literal["withdraw"] = "withdraw"
    grant: Digest
    root: Link | None = None


class Retire(Model):
    op: Literal["retire"] = "retire"
    target: Name


class Unassign(Model):
    op: Literal["unassign"] = "unassign"
    target: Name


class Transfer(Model):
    op: Literal["transfer"] = "transfer"
    resource: Resource
    owner: Name


class Inspect(Model):
    op: Literal["inspect"] = "inspect"
    reference: Name


class History(Model):
    op: Literal["history"] = "history"
    after: Number = 0


Command = Annotated[
    Prepare | Commit | Withdraw | Retire | Transfer | Inspect | History | Unassign,
    Field(discriminator="op"),
]


class Challenge(Model):
    actor: Actor
    nonce: Secret
    generation: Secret
    destination: Name
    expires: Number


class Message(Model):
    challenge: Challenge
    command: Command


class Signed(Model):
    message: Message
    signature: Signature


class Event(Model):
    sequence: Number
    generation: Secret
    at: Number
    actor: Actor
    operation: Name
    proof: Digest
    path: tuple[Digest, ...]
    reference: Name | None
    decision: Name
    rules: tuple[Name, ...]
    risk: int = Field(ge=0, le=100)
    writes: int = Field(ge=0, le=1)
    policy: Literal["dispatch-v1"] = "dispatch-v1"


class Receipt(Model):
    event: Event
    signature: Signature


class Effect(Model):
    order: Order
    sequence: Number
    actor: Name
    request: Digest


class Result(Model):
    receipt: Receipt
    ticket: Secret | None = None
    effect: Effect | None = None
    history: tuple[Receipt, ...] = ()


class Reply(Model):
    result: Result
    signature: Signature
