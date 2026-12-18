"""Replay signed decisions against a disposable SQLite destination."""

from __future__ import annotations

import json
import math
import sys
import tempfile
from collections import Counter
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from time import perf_counter_ns
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from attestor.contracts import (
    Commit,
    Prepare,
    Request,
    Result,
    Retire,
    Transfer,
    Unassign,
    Withdraw,
)
from attestor.crypto import digest
from attestor.engine import Engine
from attestor.sdk import Client
from attestor.store import Store, connect, one
from scripts.lab import Clock, Lab
from scripts.oracle import Case, generate


def require(ok: bool) -> None:
    if not ok:
        raise RuntimeError("inconsistent benchmark evidence")


def summarize(rows: Counter[str]) -> dict[str, int | float]:
    tp, fp, tn, fn = (rows[x] for x in ("tp", "fp", "tn", "fn"))
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(tp / (tp + fp), 6),
        "recall": round(tp / (tp + fn), 6),
        "f1": round(2 * tp / (2 * tp + fp + fn), 6),
        "false_denial_rate": round(fp / (fp + tn), 6),
    }


def p95(times: list[int]) -> float:
    return round(sorted(times)[math.ceil(0.95 * len(times)) - 1] / 1_000_000, 3)


def classify(expected: bool, actual: bool) -> str:
    if expected:
        return "tn" if actual else "fp"
    return "fn" if actual else "tp"


@dataclass
class Metrics:
    gateway: Counter[str] = field(default_factory=Counter)
    at_write: Counter[str] = field(default_factory=Counter)
    reasons: Counter[str] = field(default_factory=Counter)
    families: Counter[str] = field(default_factory=Counter)
    prepare: list[int] = field(default_factory=list)
    commit: list[int] = field(default_factory=list)
    retries: int = 0
    withdrawals: int = 0
    late: int = 0

    def report(self) -> dict[str, Any]:
        return {
            "requests": len(self.prepare),
            "commit_attempts": len(self.commit),
            "denial_positive": summarize(self.at_write),
            "gateway_expiry_only": summarize(self.gateway),
            "outcomes": dict(self.reasons),
            "families": dict(self.families),
            "retry_checks": self.retries,
            "post_admission_withdrawals": self.withdrawals,
            "writes_after_withdrawal": self.late,
            "preflight_p95_ms": p95(self.prepare),
            "additional_commit_p95_ms": p95(self.commit),
        }


@dataclass
class Pending:
    client: Client
    req: Request
    initial: Result
    deadline: int


def queue(lab: Lab, stats: Metrics, clock: Clock, code: str, depth: int, family: str) -> Pending:
    client, req = lab.build(code, depth, clock(), family)
    start = perf_counter_ns()
    initial = client.call(Prepare(request=req))
    stats.prepare.append(perf_counter_ns() - start)
    return Pending(client, req, initial, min(clock() + 60, req.chain[-1].scope.expires))


def finish(
    item: Pending,
    stats: Metrics,
    lab: Lab,
    clock: Clock,
    expected: bool,
    family: str,
    *,
    revoked: bool = False,
) -> None:
    client, req = item.client, item.req
    result = item.initial
    ticket = result.ticket
    gateway = ticket is not None and clock() < item.deadline
    if ticket:
        cmd = Commit(request=req, ticket=ticket)
        start = perf_counter_ns()
        result = client.call(cmd)
        stats.commit.append(perf_counter_ns() - start)
        if result.effect:
            retry = client.call(cmd)
            require(retry.receipt.event.writes == 0 and retry.receipt.event.decision == "ticket")
            stats.retries += 1
    event = result.receipt.event
    # A failure, unsigned response or unrelated refusal cannot count as a correct denial.
    reasons = {
        "root_revoked": "withdrawn",
        "intermediate_revoked": "withdrawn",
        "role_withdrawn": "role",
        "key_withdrawn": "inactive",
        "wrong_subject": "actor",
        "wrong_audience": "destination",
        "add_resource": "scope",
        "add_action": "scope",
        "expired_at_commit": "time",
        "wrong_resource": "resource",
        "stale_ownership": "ownership",
        "missing_parent": "ancestry",
        "withdrawn": "withdrawn" if gateway else "ticket",
        "current": "ticket",
    }
    if not expected and event.writes == 0:
        require(event.decision == reasons[family] and bool(event.rules))
    with closing(connect(lab.store.file)) as db:
        row = one(
            db,
            "SELECT body FROM effects WHERE tenant=? AND reference=?",
            (lab.tenant, req.order.reference),
        )
        state = one(
            db,
            "SELECT revision,window FROM dispatch WHERE tenant=? AND code=?",
            (lab.tenant, req.order.reference.removeprefix("job-")),
        )
        audit = one(
            db, "SELECT receipt FROM events WHERE seq=? AND tenant=?", (event.sequence, lab.tenant)
        )
        require(
            audit is not None
            and json.loads(audit["receipt"]) == result.receipt.model_dump(mode="json")
        )
        actual = row is not None
        require(actual == (result.effect is not None) == bool(event.writes))
        require(
            state is not None
            and state["window"] == ((req.order.window or "cancelled") if actual else "pending")
            and state["revision"] == int(actual) + int(family == "stale_ownership")
        )
        if row and result.effect:
            require(json.loads(row["body"]) == result.effect.model_dump(mode="json"))
    stats.gateway[classify(expected, gateway)] += 1
    stats.at_write[classify(expected, actual)] += 1
    stats.reasons[event.decision] += 1
    stats.families[family] += 1
    if revoked:
        stats.withdrawals += 1
        stats.late += int(actual)


def withdraw(lab: Lab, req: Request, index: int) -> None:
    link = req.chain[index]
    cmd = Withdraw(grant=digest(link), root=link if not index else None)
    response = lab.client("manager" if index else "dispatch_owner").call(cmd)
    require(response.receipt.event.decision == "revoked")


def scenario(store: Store, lab: Lab, stats: Metrics, clock: Clock, case: Case) -> None:
    family = case.family
    if family in ("role_withdrawn", "key_withdrawn"):
        lab = Lab(store, lab.transport, tenant=case.id)
    work = queue(lab, stats, clock, case.id, case.depth, family)
    req = work.req
    require(req.order.action == case.action)
    clock.value += 5 if family == "expired_at_commit" else 4 if family == "last_second" else 1
    if case.revoked_hop is not None:
        require(bool(work.initial.ticket))
        withdraw(lab, req, case.revoked_hop)
    elif family == "sibling_revoked":
        sibling = lab.sibling(req.chain[0])
        require(
            lab.client("manager").call(Withdraw(grant=digest(sibling))).receipt.event.decision
            == "revoked"
        )
    elif family in ("role_withdrawn", "key_withdrawn"):
        who = work.client.actor.name
        cmd = Retire(target=who) if family == "key_withdrawn" else Unassign(target=who)
        require(
            work.initial.ticket is not None
            and lab.client("manager").call(cmd).receipt.event.decision in ("retired", "unassigned")
        )
    elif family == "stale_ownership":
        move = Transfer(resource=req.order.resource, owner="replacement")
        require(
            work.initial.ticket is not None
            and lab.client("manager").call(move).receipt.event.decision == "transferred"
        )
    finish(
        work, stats, lab, clock, case.expected_allow, family, revoked=case.revoked_hop is not None
    )


def replay(lab: Lab, clock: Clock) -> dict[str, Any]:
    data = json.loads(
        (Path(__file__).resolve().parents[1] / "fixtures" / "trace_shapes.json").read_bytes()
    )["splits"]["holdout"]
    stats = Metrics()
    groups = 0
    simultaneous = 0
    for shape in data["shapes"]:
        # Cover each tail at least once. Exercise a matched active/withdrawn pair per bucket.
        for _ in range(math.ceil(shape["count"] / 256)):
            groups += 1
            simultaneous += int(shape["sibling_overlap"])
            for revoke in (False, True):
                pending = [
                    queue(
                        lab,
                        stats,
                        clock,
                        f"round-{groups}-{int(revoke)}-{j}",
                        shape["depth"] + 1,
                        "standard",
                    )
                    for j in range(shape["fanout"])
                ]
                require(all(w.initial.ticket is not None for w in pending))
                if revoke:
                    for work in pending:
                        withdraw(lab, work.req, 0)
                clock.value += shape["gap_ms"] // 1000
                for work in pending:
                    finish(
                        work,
                        stats,
                        lab,
                        clock,
                        not revoke and shape["gap_ms"] < 60000,
                        "withdrawn" if revoke else "current",
                        revoked=revoke,
                    )
    return {
        "source_rounds": data["observations"],
        "shapes": len(data["shapes"]),
        "paired_groups": groups,
        "groups_with_sibling_overlap": simultaneous,
        **stats.report(),
    }


def evaluate() -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as temp:
        store = Store.create(Path(temp))
        clock = Clock()
        lab = Lab(store, Engine(store, clock))
        stats = Metrics()
        for case in generate():
            scenario(store, lab, stats, clock, case)
        first = stats.report()
        second = replay(lab, clock)
        with closing(connect(store.file)) as db:
            total = db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]
            require(total == first["retry_checks"] + second["retry_checks"])
            require(db.execute("PRAGMA integrity_check").fetchone()[0] == "ok")
        return {"policy": first, "trace_shaped": second, "confirmed_effects": total}


if __name__ == "__main__":
    results = evaluate()
    print(json.dumps(results, indent=2, sort_keys=True))
    for section in ("policy", "trace_shaped"):
        block = results[section]
        if (
            block["denial_positive"]["fn"]
            or block["denial_positive"]["false_denial_rate"] > 0.01
            or block["writes_after_withdrawal"]
        ):
            raise SystemExit("acceptance criteria missed")
