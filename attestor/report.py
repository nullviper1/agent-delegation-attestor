"""Offline projections of receipt events. No tickets or raw authority."""

from html import escape
from typing import Any

from .contracts import Receipt
from .policy import RULES


def line(receipt: Receipt) -> str:
    e = receipt.event
    return f"{e.sequence:02d}  {e.actor.name:10}  {e.operation:9}  {e.decision:16}  {len(e.path):>5}  {e.writes:>6}  {e.risk:>4}"


def sarif(receipts: tuple[Receipt, ...]) -> dict[str, Any]:
    rules = [
        {"id": code.upper(), "shortDescription": {"text": desc}} for code, desc in RULES.items()
    ]
    results = [
        {
            "ruleId": r.event.rules[0].upper(),
            "level": "warning",
            "message": {
                "text": f"Event {r.event.sequence} refused by dispatch policy ({r.event.decision})."
            },
            "properties": {
                "reason": r.event.decision,
                "risk": r.event.risk,
                "rules": [k.upper() for k in r.event.rules],
            },
        }
        for r in receipts
        if r.event.rules
    ]
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "Agent Delegation Attestor", "rules": rules}},
                "results": results,
            }
        ],
    }


def html(receipts: tuple[Receipt, ...]) -> str:
    body = []
    for r in receipts:
        e = r.event
        cells = [
            str(e.sequence),
            e.actor.name,
            e.operation,
            e.decision,
            str(len(e.path)),
            str(e.writes),
            str(e.risk),
        ]
        body.append("<tr>" + "".join("<td>" + escape(text) + "</td>" for text in cells) + "</tr>")
    return (
        """<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dispatch history</title>
<style>
body{background:#101010;color:#fafafa;font:1rem/1.6 system-ui;margin:6vw auto;padding:0 5vw;max-width:60rem}
p,caption{color:#ddd}h1{line-height:1.15;font-weight:600;font-size:clamp(2rem,5vw,4rem)}
section{overflow:auto}table{width:100%;border-collapse:collapse;font:1rem/1.6 monospace}
th,td,caption{text-align:left;padding:.8rem .6rem;border-bottom:1px solid #555}
th{color:#ccc}td:nth-child(4){font-weight:bold}small{letter-spacing:.15em}
</style>
<main><small>DISPATCH / v1</small><h1>Delegation history</h1>
<p>A prepared operation still needs permission at the write. Follow the sequence to see when authority changed.</p>
<section tabindex="0" aria-label="Event history"><table><caption>Events in transaction order, with counts of grant references and shipment changes.</caption>
<thead><tr><th>Seq</th><th>Actor</th><th>Operation</th><th>Decision</th><th>Links</th><th>Writes</th><th>Risk</th></tr></thead>
<tbody>"""
        + "".join(body)
        + """</tbody></table></section>
<p>Risk summarizes the policy checks that failed. It does not estimate a probability. Use the signed receipt for verification.</p></main></html>
"""
    )
