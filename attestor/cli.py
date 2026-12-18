"""Offline provisioning, inspection and reproducible demonstration."""

import argparse
import json
import sqlite3
import sys
from pathlib import Path

import httpx
from pydantic import TypeAdapter

from .contracts import Actor, History, Receipt, Role
from .crypto import Key, load_key, public, save_key, valid
from .demo import walkthrough
from .report import html, line, sarif
from .sdk import Client, LocalHTTP
from .store import Store


def render(rows: tuple[Receipt, ...], output: str) -> None:
    if output == "json":
        print(TypeAdapter(tuple[Receipt, ...]).dump_json(rows, indent=2).decode("utf8"))
    elif output == "html":
        print(html(rows))
    elif output == "sarif":
        print(json.dumps(sarif(rows), indent=2))
    else:
        print("ID  ACTOR       OPERATION  DECISION          LINKS  WRITES  RISK")
        for row in rows:
            print(line(row))


def run(args: argparse.Namespace) -> None:
    op = args.op
    if op == "demo":
        render(walkthrough(), args.format)
        return
    if op == "keygen":
        key = Key.generate()
        save_key(args.file, key)
        print(public(key))
        return
    if op == "verify":
        rows = TypeAdapter(tuple[Receipt, ...]).validate_json(args.file.read_bytes())
        if not rows or not all(valid(args.pin, r.event, r.signature) for r in rows):
            raise ValueError("untrusted receipts")
        print(f"Verified {len(rows)} receipt signatures")
        return
    if op == "audit":
        actor = Actor(tenant=args.tenant, name=args.name)
        client = Client(
            LocalHTTP(args.port),
            actor,
            load_key(args.key),
            pin=args.pin,
            destination=args.destination,
            generation=args.generation,
        )
        reply = client.call(History(after=args.after))
        if reply.receipt.event.decision != "history":
            raise ValueError("history unavailable")
        render(reply.history, args.format)
        return
    if op in {"init", "restore"}:
        store = Store.create(
            args.directory, args.destination, backup=args.file if op == "restore" else None
        )
    else:
        store = Store(args.directory)
    if op in {"init", "restore", "info"}:
        print(
            json.dumps(
                {
                    "generation": store.generation,
                    "destination": store.destination,
                    "pin": public(store.signer),
                }
            )
        )
    elif op == "enroll":
        store.enroll(
            Actor(tenant=args.tenant, name=args.name),
            TypeAdapter(Role).validate_python(args.role),
            args.public_key,
        )
    elif op == "stock":
        store.stock(Actor(tenant=args.tenant, name=args.name), args.code)
    elif op == "backup":
        store.backup(args.file)


def main() -> None:
    parser = argparse.ArgumentParser(prog="delegation", description=__doc__)
    subs = parser.add_subparsers(dest="op", required=True)
    for name in (
        "demo",
        "keygen",
        "init",
        "restore",
        "info",
        "enroll",
        "stock",
        "backup",
        "verify",
        "audit",
    ):
        p = subs.add_parser(name)
        if name in ("demo", "audit"):
            p.add_argument("--format", choices=("json", "text", "html", "sarif"), default="text")
        if name in ("init", "restore", "info", "enroll", "stock", "backup"):
            p.add_argument("directory", type=Path)
        if name in ("keygen", "restore", "backup", "verify"):
            p.add_argument("file", type=Path)
        if name in ("enroll", "stock", "audit"):
            p.add_argument("tenant")
            p.add_argument("name")
        if name in ("init", "restore", "audit"):
            p.add_argument("--destination", default="dispatch")
        if name in ("audit", "verify"):
            p.add_argument("--pin", required=True)
        if name == "audit":
            p.add_argument("--key", type=Path, required=True)
            p.add_argument("--generation", required=True)
            p.add_argument("--port", type=int, default=8787)
            p.add_argument("--after", type=int, default=0)
        if name == "enroll":
            p.add_argument("role", choices=("admin", "agent", "owner", "auditor"))
            p.add_argument("public_key")
        if name == "stock":
            p.add_argument("code")
    try:
        run(parser.parse_args())
    except (OSError, ValueError, sqlite3.Error, RuntimeError, httpx.HTTPError) as error:
        print(
            f"Operation unsuccessful ({type(error).__name__}). Check enrollment, pins and state.",
            file=sys.stderr,
        )
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
