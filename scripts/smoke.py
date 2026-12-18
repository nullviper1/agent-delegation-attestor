"""Exercise the deployed two-worker service on disposable test state."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import subprocess  # nosec B404
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import mcp

from attestor.contracts import (
    Actor,
    Commit,
    History,
    Inspect,
    Order,
    Prepare,
    Request,
    Resource,
    Result,
    Retire,
    Withdraw,
)
from attestor.crypto import Key, digest, public, valid
from attestor.engine import current
from attestor.mcp_bridge import TOOL_NAME, build_server
from attestor.sdk import Client, LocalHTTP, approve, delegate


def compose(*args: str) -> str:
    # Only fixed Docker subcommands and generated public test identifiers reach this helper.
    command = ["docker", "compose", *args]
    result = subprocess.check_output(command, timeout=135, text=True)  # nosec B603
    return result.strip()


def admin(*args: str) -> str:
    return compose("exec", "-T", "dispatch", "delegation", args[0], "/state", *args[1:])


def check(ok: bool) -> None:
    if not ok:
        raise RuntimeError("unexpected dispatch outcome")


def main() -> None:
    if not os.getenv("COMPOSE_PROJECT_NAME", "").startswith("ada-check-"):
        raise SystemExit("Use an isolated ada-check- project")
    info = json.loads(admin("info"))
    tenant = "depot-" + secrets.token_hex(4)
    people: dict[str, Client] = {}
    service = LocalHTTP(int(os.getenv("ADA_PORT", "8787")))
    for name, role in [
        ("owner", "owner"),
        ("lead", "agent"),
        ("relay", "agent"),
        ("worker", "agent"),
        ("control", "admin"),
        ("review", "auditor"),
    ]:
        key = Key.generate()
        admin("enroll", tenant, name, role, public(key))
        people[name] = Client(service, Actor(tenant=tenant, name=name), key, **info)
    owner, lead, relay, worker, control, review = people.values()

    def work(code: str) -> Request:
        admin("stock", tenant, "owner", code)
        r = tuple(Resource(code=x, revision=0) for x in (code, "other", "last"))
        root = approve(
            owner.key,
            owner.actor,
            "lead",
            destination=owner.destination,
            generation=owner.generation,
            resources=r,
            actions=("reschedule",),
            now=current(),
        )
        middle = delegate(
            lead.key, root, "relay", resources=r[:2], actions=("reschedule",), now=current()
        )
        leaf = delegate(
            relay.key, middle, "worker", resources=r[:1], actions=("reschedule",), now=current()
        )
        return Request(
            chain=(root, middle, leaf),
            order=Order(
                reference=code,
                resource=r[0],
                action="reschedule",
                window="pm",
                destination=owner.destination,
            ),
        )

    def queue(req: Request) -> Commit:
        result = worker.call(Prepare(request=req))
        if not result.ticket:
            raise RuntimeError("preflight was denied")
        return Commit(request=req, ticket=result.ticket)

    a = work("first")
    waiting = queue(a)
    proof = control.proof(Withdraw(grant=digest(a.chain[1])))
    check(service.apply(proof).result.receipt.event.decision == "revoked")
    check(service.apply(proof).result.receipt.event.decision == "challenge")
    check(worker.call(waiting).receipt.event.decision == "withdrawn")
    check(review.call(Inspect(reference="first")).effect is None)
    b = work("second")

    async def invoke() -> None:
        server = build_server(worker.bind(b.chain), destination=worker.destination)
        async with mcp.Client(server) as conn:
            result = await conn.call_tool(
                TOOL_NAME, {"reference": "second", "code": "second", "window": "pm", "revision": 0}
            )
            check(not result.is_error and result.structured_content == {"status": "committed"})

    asyncio.run(invoke())
    saved = review.call(Inspect(reference="second")).effect
    check(saved is not None and saved.order == b.order)
    c = work("third")
    ticket = queue(c)
    barrier = Barrier(8, timeout=20)

    def race(i: int) -> Result:
        signed = worker.proof(ticket)
        barrier.wait()
        return service.apply(signed).result

    with ThreadPoolExecutor(8) as pool:
        replies = list(pool.map(race, range(8)))
    check(sorted(r.receipt.event.decision for r in replies) == ["committed"] + ["ticket"] * 7)
    compose("up", "-d", "--no-build", "--force-recreate", "--wait", "--wait-timeout", "90")
    check(review.call(Inspect(reference="second")).effect == saved)
    check(worker.execute(a).receipt.event.decision == "withdrawn")
    check(worker.execute(c).receipt.event.decision == "duplicate")
    d = work("fourth")
    check(worker.execute(d).effect is not None)
    check(control.call(Retire(target="worker")).receipt.event.decision == "retired")
    check(worker.call(Inspect(reference="second")).receipt.event.decision == "inactive")
    rows = review.call(History()).history
    check(sum(row.event.writes for row in rows) == 3)
    check(all(valid(review.pin, row.event, row.signature) for row in rows))
    print(
        json.dumps(
            {
                "receipts": len(rows),
                "confirmed_writes": 3,
                "withdrawn_writes": 0,
                "race_contenders": 8,
                "race_writes": 1,
                "mcp": "committed",
                "recreation": "reconciled",
                "retired": "inactive",
            }
        )
    )


if __name__ == "__main__":
    main()
