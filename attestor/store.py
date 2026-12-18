"""Single-host store. All writers take the same reserved SQLite lock."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from pydantic import TypeAdapter

from .contracts import Actor, Name, Role
from .crypto import Key, fresh, load_key, public, save_key

DDL = """
CREATE TABLE instance(generation TEXT PRIMARY KEY,destination TEXT NOT NULL,signer TEXT UNIQUE NOT NULL,watermark INTEGER NOT NULL);
CREATE TABLE people(tenant TEXT,name TEXT,role TEXT NOT NULL,pub TEXT NOT NULL UNIQUE,enabled INTEGER NOT NULL,PRIMARY KEY(tenant,name)) WITHOUT ROWID;
CREATE TABLE dispatch(tenant TEXT,code TEXT,owner TEXT NOT NULL,revision INTEGER NOT NULL,window TEXT NOT NULL,PRIMARY KEY(tenant,code)) WITHOUT ROWID;
CREATE TABLE challenges(digest TEXT PRIMARY KEY, tenant TEXT NOT NULL,actor TEXT NOT NULL,deadline INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX challenge_deadline ON challenges(deadline);
CREATE INDEX challenge_actor ON challenges(tenant,actor);
CREATE TABLE tickets(digest TEXT PRIMARY KEY,tenant TEXT NOT NULL,actor TEXT NOT NULL,request TEXT NOT NULL,deadline INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX ticket_deadline ON tickets(deadline);
CREATE INDEX ticket_actor ON tickets(tenant,actor);
CREATE TABLE withdrawals(tenant TEXT,grant_id TEXT,PRIMARY KEY(tenant,grant_id)) WITHOUT ROWID;
CREATE TABLE events(seq INTEGER PRIMARY KEY,tenant TEXT NOT NULL,receipt BLOB NOT NULL);
CREATE INDEX tenant_events ON events(tenant,seq);
CREATE TABLE effects(tenant TEXT,reference TEXT,body BLOB NOT NULL,seq INTEGER NOT NULL UNIQUE REFERENCES events(seq),PRIMARY KEY(tenant,reference)) WITHOUT ROWID;
CREATE TABLE authorities(generation TEXT PRIMARY KEY,signer TEXT NOT NULL UNIQUE) WITHOUT ROWID;
PRAGMA user_version=1;
"""


def connect(file: Path) -> sqlite3.Connection:
    db = sqlite3.connect(
        file.resolve().as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=5
    )
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA synchronous=FULL")
    return db


def one(db: sqlite3.Connection, sql: str, args: tuple[object, ...] = ()) -> sqlite3.Row | None:
    row: sqlite3.Row | None = db.execute(sql, args).fetchone()
    return row


def person(db: sqlite3.Connection, tenant: str, name: str) -> sqlite3.Row | None:
    return one(db, "SELECT * FROM people WHERE tenant=? AND name=?", (tenant, name))


def shipment(db: sqlite3.Connection, tenant: str, code: str) -> sqlite3.Row | None:
    return one(db, "SELECT * FROM dispatch WHERE tenant=? AND code=?", (tenant, code))


def _copy(source: Path, target: Path) -> None:
    target.touch(mode=0o600, exist_ok=False)
    with closing(connect(source)) as src, closing(connect(target)) as dst:
        src.backup(dst)
        if (
            dst.execute("PRAGMA integrity_check").fetchall()[0][0] != "ok"
            or dst.execute("PRAGMA foreign_key_check").fetchall()
        ):
            raise ValueError("inconsistent backup")


class Store:
    def __init__(self, root: Path):
        self.root = root
        self.file = root / "dispatch.db"
        self.signer = load_key(root / "service.key")
        with closing(connect(self.file)) as db:
            row = one(db, "SELECT * FROM instance")
            if (
                not row
                or row["signer"] != public(self.signer)
                or db.execute("PRAGMA user_version").fetchone()[0] != 1
            ):
                raise ValueError("incompatible store or signer")
            self.generation: str = row["generation"]
            self.destination: str = row["destination"]

    @classmethod
    def create(
        cls, root: Path, destination: str = "dispatch", *, backup: Path | None = None
    ) -> Store:
        TypeAdapter(Name).validate_python(destination)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        file = root / "dispatch.db"
        if (root / "service.key").exists():
            raise FileExistsError("initialize an empty state directory")
        if backup is None:
            file.touch(mode=0o600, exist_ok=False)
        else:
            _copy(backup, file)
        key = Key.generate()
        generation = fresh()
        with closing(connect(file)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            if backup is None:
                db.executescript(DDL)
            elif (
                db.execute("PRAGMA user_version").fetchone()[0] != 1
                or db.execute("SELECT destination FROM instance").fetchone()[0] != destination
            ):
                raise ValueError("incompatible destination or schema")
            db.execute("BEGIN IMMEDIATE")
            # Restoring a historical copy must never re-enable identities or grants.
            db.execute("UPDATE people SET enabled=0")
            db.execute("DELETE FROM challenges")
            db.execute("DELETE FROM tickets")
            db.execute("DELETE FROM instance")
            db.execute(
                "INSERT INTO instance VALUES(?,?,?,0)", (generation, destination, public(key))
            )
            db.execute("INSERT INTO authorities VALUES(?,?)", (generation, public(key)))
            db.commit()
        save_key(root / "service.key", key)
        return cls(root)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with closing(connect(self.file)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if (
                    one(
                        db,
                        "SELECT 1 FROM instance WHERE generation=? AND signer=? AND destination=?",
                        (self.generation, public(self.signer), self.destination),
                    )
                    is None
                ):
                    raise sqlite3.DatabaseError("state changed")
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    def backup(self, target: Path) -> None:
        _copy(self.file, target)

    def enroll(self, actor: Actor, role: Role, pub: str) -> None:
        TypeAdapter(Role).validate_python(role)
        if len(pub) != 64 or bytes.fromhex(pub).hex() != pub or pub == public(self.signer):
            raise ValueError("public key required")
        with self.transaction() as db:
            db.execute(
                "INSERT INTO people VALUES(?,?,?,?,1)", (actor.tenant, actor.name, role, pub)
            )

    def stock(self, owner: Actor, code: str) -> None:
        TypeAdapter(Name).validate_python(code)
        with self.transaction() as db:
            row = person(db, owner.tenant, owner.name)
            if not row or not row["enabled"] or row["role"] != "owner":
                raise ValueError("active owner required")
            db.execute(
                "INSERT INTO dispatch VALUES(?,?,?,0,'pending')", (owner.tenant, code, owner.name)
            )
