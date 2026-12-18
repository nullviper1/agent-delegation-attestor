import asyncio
import json
import sys
from pathlib import Path

import mcp
import pytest
from fastapi.testclient import TestClient
from pydantic import TypeAdapter

from attestor.api import app_for, factory
from attestor.cli import main
from attestor.contracts import Actor, Challenge, Inspect, Receipt, Reply, Signed, Withdraw
from attestor.crypto import Key, canonical, digest, public
from attestor.engine import Engine
from attestor.mcp_bridge import TOOL_NAME, build_server
from attestor.report import sarif
from attestor.store import Store
from scripts.lab import Clock, Lab


class HTTP:
    def __init__(self, api: TestClient):
        self.api = api

    def challenge(self, actor: Actor) -> Challenge:
        resp = self.api.post(
            "/v1/challenge", content=canonical(actor), headers={"Content-Type": "application/json"}
        )
        return Challenge.model_validate_json(resp.content)

    def apply(self, proof: Signed) -> Reply:
        resp = self.api.post(
            "/v1/apply", content=canonical(proof), headers={"Content-Type": "application/json"}
        )
        return Reply.model_validate_json(resp.content)


def test_real_mcp(tmp_path: Path) -> None:
    t = Clock()
    store = Store.create(tmp_path)
    with TestClient(app_for(Engine(store, t))) as api:
        lab = Lab(store, HTTP(api))

        async def use(code: str, withdraw: bool) -> None:
            client, req = lab.build(code, 3, t())
            server = build_server(client.bind(req.chain), destination="dispatch")
            async with mcp.Client(server) as conn:
                if withdraw:
                    lab.client("manager").call(Withdraw(grant=digest(req.chain[1])))
                result = await conn.call_tool(
                    TOOL_NAME,
                    {"reference": "job-" + code, "code": code, "window": "pm", "revision": 0},
                )
                assert result.is_error == withdraw
                if not withdraw:
                    assert result.structured_content == {"status": "committed"}
                saved = lab.client("audit").call(Inspect(reference="job-" + code)).effect
                assert bool(saved) != withdraw

        asyncio.run(use("load1", True))
        asyncio.run(use("load2", False))


def test_api_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store.create(tmp_path)
    monkeypatch.setenv("ADA_STATE", str(tmp_path))
    with TestClient(factory()) as api:
        assert api.get("/healthz").json() == {"status": "ready"}
        for body in [
            b"[]",
            b'{"name":"q","name":"x","tenant":"t"}',
            b'{"key":"abc"}',
            b"0" * 32769,
        ]:
            res = api.post(
                "/v1/challenge", content=body, headers={"content-type": "application/json"}
            )
            assert res.status_code == 400 and res.json()["risk"] == 30
            assert b"abc" not in res.content
        assert api.post("/v1/challenge", content=b"{}").status_code == 400
        assert (
            api.post(
                "/v1/challenge", json={}, headers={"origin": "https://example.invalid"}
            ).status_code
            == 400
        )
        store.file.rename(tmp_path / "offline.db")
        assert api.get("/healthz").status_code == 503
        assert api.post("/v1/challenge", json={"tenant": "one", "name": "alice"}).status_code == 503


def test_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def run(*args: str) -> str:
        monkeypatch.setattr(sys, "argv", ["delegation", *args])
        main()
        return capsys.readouterr().out.strip()

    directory = str(tmp_path / "store")
    user = str(tmp_path / "owner.key")
    pub = run("keygen", user)
    assert len(pub) == 64
    meta = json.loads(run("init", directory))
    assert json.loads(run("info", directory)) == meta
    run("enroll", directory, "one", "manager", "owner", pub)
    run("stock", directory, "one", "manager", "x")
    with pytest.raises(SystemExit):
        run("keygen", user)
    archive = str(tmp_path / "snapshot.db")
    run("backup", directory, archive)
    new = json.loads(run("restore", str(tmp_path / "b"), archive))
    assert new["pin"] != meta["pin"]
    assert "withdrawn" in run("demo")
    assert "<table>" in run("demo", "--format", "html")
    data = run("demo", "--format", "json")
    rows = TypeAdapter(tuple[Receipt, ...]).validate_json(data)
    assert json.loads(run("demo", "--format", "sarif")) == sarif(rows)
    file = tmp_path / "events.json"
    file.write_text(data, encoding="utf8")
    with pytest.raises(SystemExit):
        run("verify", str(file), "--pin", public(Key.generate()))
