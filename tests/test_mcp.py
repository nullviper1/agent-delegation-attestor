"""Exercise the real MCP protocol in process with a deterministic host stand-in."""

import asyncio
from collections.abc import Callable

import mcp
import mcp_types as wire
import pytest
from pydantic import ValidationError

from attestor.contracts import Actor, Effect, Event, Order, Receipt, Resource, Result
from attestor.mcp_bridge import TOOL_NAME, build_server

ARGS: dict[str, object] = {
    "reference": "change-7",
    "code": "shipment-5",
    "revision": 2,
    "window": "am",
}
TARGET = "dispatch-west"
PRIVATE = "host-private"


def _reply(order: Order, decision: str = "committed", operation: str = "commit") -> Result:
    committed = decision == "committed"
    event = Event(
        sequence=42,
        generation="g" * 43,
        at=1_800_000_000,
        actor=Actor(tenant=PRIVATE, name="operator"),
        operation=operation,
        proof="a" * 64,
        path=("b" * 64,),
        reference=order.reference,
        decision=decision,
        rules=() if committed else ("r4",),
        risk=0 if committed else 20,
        writes=int(committed),
    )
    effect = (
        Effect(order=order, sequence=42, actor=event.actor.name, request="d" * 64)
        if committed
        else None
    )
    return Result(receipt=Receipt(event=event, signature="e" * 128), effect=effect)


def _assert_error(reply: wire.CallToolResult, code: str) -> None:
    assert reply.is_error
    assert reply.structured_content is None
    assert reply.content == [wire.TextContent(text=code)]
    assert PRIVATE not in reply.model_dump_json()


async def _call(execute: Callable[[Order], Result]) -> wire.CallToolResult:
    async with mcp.Client(build_server(execute, destination=TARGET)) as client:
        return await client.call_tool(TOOL_NAME, ARGS)


def test_discovery_and_one_bound_reschedule() -> None:
    orders: list[Order] = []

    def execute(order: Order) -> Result:
        orders.append(order)
        return _reply(order)

    async def session() -> None:
        async with mcp.Client(build_server(execute, destination=TARGET)) as client:
            (tool,) = (await client.list_tools()).tools
            assert tool.name == "reschedule_shipment"
            assert set(tool.input_schema["properties"]) == set(ARGS)
            assert set(tool.input_schema["required"]) == set(ARGS)
            assert tool.input_schema["additionalProperties"] is False
            assert TARGET not in tool.model_dump_json()
            reply = await client.call_tool(tool.name, ARGS)
            assert not reply.is_error
            assert reply.structured_content == {"status": "committed"}
            assert reply.content == [wire.TextContent(text="committed")]
            assert PRIVATE not in reply.model_dump_json()

    asyncio.run(session())
    assert orders == [
        Order(
            reference="change-7",
            resource=Resource(code="shipment-5", revision=2),
            destination=TARGET,
            action="reschedule",
            window="am",
        )
    ]


def test_reject_authority_fields_and_malformed_arguments_before_host_call() -> None:
    orders: list[Order] = []

    def execute(order: Order) -> Result:
        orders.append(order)
        return _reply(order)

    async def session() -> None:
        async with mcp.Client(build_server(execute, destination=TARGET)) as client:
            _assert_error(await client.call_tool("cancel_shipment", ARGS), "unknown_tool")
            _assert_error(await client.call_tool(TOOL_NAME), "invalid_arguments")
            for key in ("action", "chain", "tenant", "actor", "destination", "ticket", "key"):
                reply = await client.call_tool(TOOL_NAME, {**ARGS, key: PRIVATE})
                _assert_error(reply, "invalid_arguments")
            for change in (
                {"code": ""},
                {"reference": "x" * 49},
                {"window": "night"},
                {"revision": -1},
                {"revision": 2**53},
                {"revision": True},
                {"revision": "2"},
            ):
                _assert_error(
                    await client.call_tool(TOOL_NAME, {**ARGS, **change}), "invalid_arguments"
                )

    asyncio.run(session())
    assert orders == []


@pytest.mark.parametrize("operation", ["prepare", "commit"])
@pytest.mark.parametrize("decision,code", [("withdrawn", "denied"), ("duplicate", "duplicate")])
def test_domain_refusal_is_a_tool_error(operation: str, decision: str, code: str) -> None:
    _assert_error(asyncio.run(_call(lambda order: _reply(order, decision, operation))), code)


def test_host_failure_has_uncertain_outcome_and_no_exception_disclosure(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def fail(order: Order) -> Result:
        raise TimeoutError(PRIVATE)

    _assert_error(asyncio.run(_call(fail)), "outcome_unknown")
    assert PRIVATE not in caplog.text


@pytest.mark.parametrize("fault", ["missing", "sequence", "actor", "order", "prepared", "writes"])
def test_incomplete_or_unrelated_proof_never_reports_success(fault: str) -> None:
    def inconsistent(order: Order) -> Result:
        result = _reply(order)
        effect = result.effect
        assert effect is not None
        if fault == "missing":
            return result.model_copy(update={"effect": None})
        if fault == "prepared":
            return result.model_copy(update={"ticket": "x" * 43})
        if fault == "writes":
            event = result.receipt.event.model_copy(update={"writes": 0})
            return Result(receipt=result.receipt.model_copy(update={"event": event}), effect=effect)
        wrong = {
            "sequence": 41,
            "actor": "other",
            "order": order.model_copy(update={"window": "pm"}),
        }
        return result.model_copy(update={"effect": effect.model_copy(update={fault: wrong[fault]})})

    _assert_error(asyncio.run(_call(inconsistent)), "outcome_unknown")


def test_invalid_host_destination_fails_before_discovery() -> None:
    with pytest.raises(ValidationError):
        build_server(_reply, destination="")
