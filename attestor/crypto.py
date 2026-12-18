"""Ed25519 over versioned, domain-separated canonical ASCII JSON."""

import hashlib
import json
import secrets
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .contracts import Link, Model, Scope

__all__ = [
    "Key",
    "fresh",
    "canonical",
    "digest",
    "fingerprint",
    "public",
    "sign",
    "valid",
    "grant",
    "save_key",
    "load_key",
]


def fresh() -> str:
    return secrets.token_urlsafe(32)


def canonical(obj: Model) -> bytes:
    return json.dumps(
        obj.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def digest(obj: Model) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def public(key: Key) -> str:
    return key.public_key().public_bytes_raw().hex()


def _wire(obj: Model) -> bytes:
    return b"ada.v1/" + type(obj).__name__.encode("ascii") + b"/" + canonical(obj)


def sign(key: Key, obj: Model) -> str:
    return key.sign(_wire(obj)).hex()


def valid(pub: str, obj: Model, signature: str) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(
            bytes.fromhex(signature), _wire(obj)
        )
    except (ValueError, InvalidSignature):
        return False
    return True


def grant(key: Key, scope: Scope) -> Link:
    return Link(scope=scope, signature=sign(key, scope))


def save_key(file: Path, key: Key) -> None:
    import os

    with os.fdopen(
        os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600),
        "wb",
    ) as f:
        f.write(key.private_bytes_raw())


def load_key(file: Path) -> Key:
    return Key.from_private_bytes(file.read_bytes())
