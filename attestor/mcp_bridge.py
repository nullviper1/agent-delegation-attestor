"""An in-process MCP server for a single host-bound dispatch principal."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Literal

from pydantic import TypeAdapter, ValidationError

from .contracts import Model, Name, Number, Order, Resource, Result

if TYPE_CHECKING:
    from mcp.server import Server, ServerRequestContext

TOOL_NAME = "reschedule_shipment"


class _Arguments(Model):
    reference: Name
    code: Name
    revision: Number
    window: Literal["am", "pm"]


class _Success(Model):
    status: Literal["committed"]


def _outcome(
    order: Order, result: Result
) -> Literal["committed", "duplicate", "denied", "outcome_unknown"]:
    """Project a verified host reply onto a closed vocabulary."""
    event = result.receipt.event
    effect = result.effect
    if (
        event.reference != order.reference
        or event.operation not in ("prepare", "commit")
        or result.ticket is not None
        or result.history
    ):
        return "outcome_unknown"
    if event.decision == "committed":
        if (
            event.operation == "commit"
            and event.writes == 1
            and not event.rules
            and event.risk == 0
            and effect is not None
            and effect.order == order
            and effect.sequence == event.sequence
            and effect.actor == event.actor.name
        ):
            return "committed"
        return "outcome_unknown"
    if event.writes or effect is not None or not event.rules:
        return "outcome_unknown"
    return "duplicate" if event.decision == "duplicate" else "denied"


def build_server(
    execute: Callable[[Order], Result], *, destination: str
) -> Server[dict[str, object]]:
    """Bind an authenticated, reply-verifying host callback to one private MCP server."""
    import mcp_types as wire
    from anyio import to_thread
    from mcp.server import Server

    target = TypeAdapter(Name).validate_python(destination, strict=True)
    tool = wire.Tool(
        name=TOOL_NAME,
        description=(
            "Change a shipment appointment to am or pm at its current revision. "
            "Reuse the same reference for the same business request. "
            "Reconcile duplicate or uncertain outcomes with the operator."
        ),
        input_schema=_Arguments.model_json_schema(),
        output_schema=_Success.model_json_schema(),
        annotations=wire.ToolAnnotations(read_only_hint=False, destructive_hint=True),
    )

    async def discover(
        ctx: ServerRequestContext[dict[str, object]], params: wire.PaginatedRequestParams | None
    ) -> wire.ListToolsResult:
        return wire.ListToolsResult(tools=[tool])

    def error(code: str) -> wire.CallToolResult:
        return wire.CallToolResult(content=[wire.TextContent(text=code)], is_error=True)

    async def invoke(
        ctx: ServerRequestContext[dict[str, object]], params: wire.CallToolRequestParams
    ) -> wire.CallToolResult:
        if params.name != TOOL_NAME:
            return error("unknown_tool")
        try:
            args = _Arguments.model_validate(params.arguments)
        except ValidationError:
            return error("invalid_arguments")
        order = Order(
            reference=args.reference,
            destination=target,
            resource=Resource(code=args.code, revision=args.revision),
            action="reschedule",
            window=args.window,
        )
        try:
            result = await to_thread.run_sync(execute, order)
            status = _outcome(order, result)
        except Exception:
            # A lost acknowledgement can follow a real write. Never echo backend details.
            return error("outcome_unknown")
        if status != "committed":
            return error(status)
        return wire.CallToolResult(
            content=[wire.TextContent(text=status)],
            structured_content=_Success(status=status).model_dump(),
        )

    return Server[dict[str, object]]("dispatch", on_list_tools=discover, on_call_tool=invoke)
