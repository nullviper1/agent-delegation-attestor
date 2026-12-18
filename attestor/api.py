"""Bounded loopback sidecar. No caller-controlled destinations or enrollment."""

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import Response
from starlette.concurrency import run_in_threadpool

from .contracts import Actor, Model, Signed
from .crypto import canonical
from .engine import Engine, Unavailable
from .store import Store


def unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(items)) != len(items):
        raise ValueError("duplicate key")
    return dict(items)


def response(status: int, content: bytes) -> Response:
    return Response(
        content,
        status_code=status,
        media_type="application/json",
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


async def read(request: Request) -> bytes:
    if (
        request.headers.get("content-type", "").split(";")[0] != "application/json"
        or "content-encoding" in request.headers
    ):
        raise ValueError("expected JSON")
    if request.headers.get("origin") or request.url.query:
        raise ValueError("browser and query input forbidden")
    size = int(request.headers.get("content-length", "-1"))
    if not 1 <= size <= 32768:
        raise ValueError("size")
    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > size:
            raise ValueError("length")
        buf.extend(chunk)
    if len(buf) != size:
        raise ValueError("length")
    json.loads(buf.decode("utf-8"), object_pairs_hook=unique)
    return bytes(buf)


def app_for(engine: Engine) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/healthz")
    def health() -> Response:
        try:
            with engine.store.transaction() as db:
                db.execute("SELECT 1 FROM dispatch LIMIT 1")
            return response(200, b'{"status":"ready"}')
        except sqlite3.Error:
            return response(503, b'{"status":"unavailable"}')

    async def route(request: Request, *, challenge: bool) -> Response:
        try:
            body = await read(request)
            value: Model
            if challenge:
                value = await run_in_threadpool(engine.challenge, Actor.model_validate_json(body))
            else:
                value = await run_in_threadpool(engine.apply, Signed.model_validate_json(body))
            return response(200, canonical(value))
        except (ValueError, RecursionError, OverflowError):
            return response(400, b'{"decision":"invalid","rules":["r5"],"risk":30}')
        except (Unavailable, sqlite3.Error):
            return response(503, b'{"decision":"unavailable","risk":100}')

    @app.post("/v1/challenge")
    async def challenge(request: Request) -> Response:
        return await route(request, challenge=True)

    @app.post("/v1/apply")
    async def apply(request: Request) -> Response:
        return await route(request, challenge=False)

    return app


def factory() -> FastAPI:
    return app_for(Engine(Store(Path(os.environ["ADA_STATE"]))))
