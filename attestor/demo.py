"""One offline walkthrough, using the installed SDK and real transaction engine."""

from pathlib import Path
from tempfile import TemporaryDirectory

from .contracts import (
    Actor,
    Commit,
    History,
    Inspect,
    Order,
    Prepare,
    Receipt,
    Request,
    Resource,
    Role,
    Withdraw,
)
from .crypto import Key, digest, public
from .engine import Engine, current
from .sdk import Client, approve, delegate
from .store import Store


def walkthrough() -> tuple[Receipt, ...]:
    with TemporaryDirectory() as root:
        store = Store.create(Path(root))
        engine = Engine(store)
        roles: dict[str, Role] = {
            "dispatcher": "owner",
            "planner": "agent",
            "router": "agent",
            "scheduler": "agent",
            "operator": "admin",
            "reviewer": "auditor",
        }
        people: dict[str, Client] = {}
        for name, role in roles.items():
            key = Key.generate()
            actor = Actor(tenant="harbor", name=name)
            store.enroll(actor, role, public(key))
            people[name] = Client(
                engine,
                actor,
                key,
                pin=public(store.signer),
                destination=store.destination,
                generation=store.generation,
            )
        owner = people["dispatcher"]
        resources = tuple(Resource(code=c, revision=0) for c in ("load-71", "load-72", "load-73"))
        for resource in resources:
            store.stock(owner.actor, resource.code)
        root_grant = approve(
            owner.key,
            owner.actor,
            "planner",
            destination=store.destination,
            generation=store.generation,
            resources=resources,
            actions=("reschedule",),
            now=current(),
        )
        branch = delegate(
            people["planner"].key,
            root_grant,
            "router",
            resources=resources[:2],
            actions=("reschedule",),
            now=current(),
        )
        last = delegate(
            people["router"].key,
            branch,
            "scheduler",
            resources=resources[:1],
            actions=("reschedule",),
            now=current(),
        )
        order = Order(
            reference="dock-71",
            destination=store.destination,
            resource=resources[0],
            action="reschedule",
            window="pm",
        )
        work = Request(chain=(root_grant, branch, last), order=order)
        worker = people["scheduler"]
        queued = worker.call(Prepare(request=work))
        if not queued.ticket:
            raise RuntimeError("expected approval at admission")
        people["operator"].call(Withdraw(grant=digest(branch)))
        denied = worker.call(Commit(request=work, ticket=queued.ticket))
        inspect = Inspect(reference=order.reference)
        absent = people["reviewer"].call(inspect)
        if denied.receipt.event.decision != "withdrawn" or absent.effect:
            raise RuntimeError("withdrawal verification failed")
        # A separate, still approved shipment in a different branch.
        alt = delegate(
            people["planner"].key,
            root_grant,
            "scheduler",
            resources=resources[2:],
            actions=("reschedule",),
            now=current(),
        )
        other = order.model_copy(update={"reference": "dock-73", "resource": resources[2]})
        ok = worker.execute(Request(chain=(root_grant, alt), order=other))
        saved = people["reviewer"].call(Inspect(reference=other.reference))
        if not saved.effect or saved.effect != ok.effect:
            raise RuntimeError("committed effect not reconciled")
        return people["reviewer"].call(History()).history
