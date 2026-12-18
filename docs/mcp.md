# Rescheduling a shipment over MCP

The optional bridge exposes a single tool, `reschedule_shipment`, inside the trusted agent host. The host selects a dispatch identity, signing key, service pin, generation, destination and grant chain before it accepts a request. Build a separate server for each authenticated context. Anyone allowed to call a server can use its bound authority.

Install the Python 3.12 package with the MCP extra from the repository root.

```sh
python -m pip install ".[mcp]"
```

## Bind the host

Pass an initialized `attestor.sdk.Client` for the final actor and a tuple of signed grants in root-to-leaf order. This example uses the [official Python SDK's in-process connection](https://py.sdk.modelcontextprotocol.io/get-started/testing/). The bridge opens no listening socket. The dispatch client still uses its configured transport.

```python
import mcp
from mcp_types import CallToolResult

from attestor.contracts import Link
from attestor.mcp_bridge import TOOL_NAME, build_server
from attestor.sdk import Client


async def reschedule(
    client: Client,
    chain: tuple[Link, ...],
    reference: str,
    code: str,
    revision: int,
    window: str,
) -> CallToolResult:
    server = build_server(client.bind(chain), destination=client.destination)
    async with mcp.Client(server) as session:
        return await session.call_tool(
            TOOL_NAME,
            {
                "reference": reference,
                "code": code,
                "revision": revision,
                "window": window,
            },
        )
```

`bind` closes over the chain. The synchronous host callback runs on a worker thread. It performs prepare and commit, checks the service signatures and matches the proof to the command. A custom `Callable[[Order], Result]` must provide the same verification and be safe to invoke from worker threads. Set finite transport timeouts. Keep signed replies and operator diagnostics inside the host.

## Tool boundary

All four arguments are required. The reference and shipment code start with a lowercase ASCII letter, followed by up to 47 lowercase letters, digits, underscores or hyphens. The revision must be an integer between zero and 9,007,199,254,740,991 inclusive. The window is `am` or `pm`. The bridge rejects extra fields before calling the host. It sets the action to `reschedule` and uses the fixed destination. It never returns a key, ticket, grant, actor identity, receipt or backend exception to the caller.

Check both `reply.is_error` and `reply.structured_content`. On success the latter is `{"status": "committed"}`. The bridge checks the reference, operation, write count and recorded effect against the order, actor and event sequence. This confirms one local dispatch effect. An external carrier booking needs separate confirmation.

| Tool error text | Meaning | Operator action |
| --- | --- | --- |
| `unknown_tool` or `invalid_arguments` | No call reached dispatch. | Correct the request against the discovered schema. |
| `denied` | Dispatch refused this attempt with no write. | Review the signed audit event outside the model. |
| `duplicate` | The reference has a prior effect. This attempt wrote nothing. | Compare the prior effect with the intended order. |
| `outcome_unknown` | The host failed or returned incomplete evidence. A write may have occurred. | Reconcile by reference before taking further action. |

The host should assign and enforce a stable business reference across retries. A different reference may permit a second write. A cancelled or timed-out MCP session can leave a worker running. Treat this as an uncertain outcome too. Use the trusted operator path to inspect the reference. Keep inspection, cancellation and administration outside the model's tool catalogue.

## Verify locally

```sh
python -m pip install ".[server,dev]"
python -m pytest -q tests/test_mcp.py tests/test_service.py
```

The adapter tests use the real SDK with a deterministic dispatch callback. The service tests connect that SDK to FastAPI and a temporary SQLite store, then confirm the stored effect. The Compose smoke test exercises the loopback HTTP path to a two-worker service. A shared network deployment would need independent caller authentication, per-caller grant binding, admission limits and transport protection.
