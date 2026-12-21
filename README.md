# Agent Delegation Attestor

[![Verify](https://github.com/nullviper1/agent-delegation-attestor/actions/workflows/ci.yml/badge.svg)](https://github.com/nullviper1/agent-delegation-attestor/actions/workflows/ci.yml)

A dispatch planner hands a shipment to a routing agent. The routing agent queues a change with a scheduler. The dispatcher then withdraws approval. **Can the scheduler still change the appointment?**

The included service verifies every signed handoff inside the transaction that updates the shipment. An operator can withdraw one branch while another continues. A signed receipt identifies the decision, grant references and transaction sequence. A separate inspection reads the saved effect by business reference.

## Try it offline

Install the package with Python 3.12. The demo creates temporary identities, two scheduling requests and a local SQLite database. It makes no network calls.

```sh
python -m pip install .
delegation demo
delegation demo --format html > history.html
```

![Actual local demo output. A three-grant branch is withdrawn before commit. A separate two-grant branch changes one shipment.](docs/session.png)

In events 01–04 the scheduler holds a valid ticket when the operator withdraws the middle grant. The scheduler's next attempt returns `withdrawn`. The auditor finds no effect. Events 05–07 confirm that an unaffected branch still works. [HTML history](reports/history.html) · [Review findings in SARIF](reports/example.sarif) · [Runnable Python example](attestor/demo.py)

**Deployment scope** is a single trusted dispatch database on one host. External destinations need their own transaction integration. A preflight decision alone cannot authorize a later write.

## What happens at the appointment change

```mermaid
flowchart LR
    A["Dispatcher · 3 shipments"] -->|"signs root"| B["Planner"]
    B -->|"2 shipments + parent hash"| C["Router"]
    C -->|"1 shipment + parent hash"| D["Scheduler"]
    D -->|"Python SDK or bound MCP tool"| E["Prepare · ticket up to 60 s"]
    E --> F["Commit · recheck all actors and links"]
    G["Owner or admin withdraws"] --> H[("SQLite writer transaction")]
    F --> H
    H --> I["Shipment revision + effect + signed receipt"]
    H --> J["Denied attempt + signed receipt"]
    K["Auditor"] -->|"inspect business reference"| H
```

Every handoff must remove at least one resource or action. An Ed25519 signature binds the actor, destination, tenant, database generation, parent, shipment revisions and deadline. A fresh single-use challenge protects each service command. Only the last enrolled actor can apply the final grant. Withdrawal, revision checks and the shipment change share one database writer lock. A change committed before withdrawal stays committed.

Use this when an identity system already admits the agent and a queue separates admission from the actual write. See the [design, comparable systems and API](docs/design.md) for ordering, authorization limits and the evidence contract.

## Results

Python 3.12.16 on Windows 11. Each row compares the same admission decision with two ways of handling a delayed command. The gateway model reuses admission until expiry. The destination row shows actual database outcomes. The positive class is a required denial.

| Workload and decision | False allows | False denials | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Policy suite · gateway model | 250 / 600 | 0 / 600 | 1.000 | 0.583 | 0.737 |
| Policy suite · destination | 0 / 600 | 0 / 600 | 1.000 | 1.000 | 1.000 |
| Trace-shaped replay · gateway model | 483 / 805 | 0 / 483 | 1.000 | 0.400 | 0.571 |
| Trace-shaped replay · destination | 0 / 805 | 0 / 483 | 1.000 | 1.000 | 1.000 |

The 1,200 policy requests expand [20 frozen scenarios](docs/oracle.md). The second study uses 103 patterns derived from 81,536 held-out tool-bearing rounds from [UW TraceLab](docs/data.md). The 1,288 replayed requests use modeled approvals and timing. Neither study contains customer authorization decisions. These results cannot establish production error rates.

| Measured locally | Policy suite | Trace-shaped replay |
| --- | ---: | ---: |
| Preflight p95 | 61.007 ms | 63.054 ms |
| Commit phase p95 including persistence | 66.228 ms | 58.980 ms |
| Recorded writes after withdrawal | 0 / 100 | 0 / 644 |
| Confirmed changes retried without another effect | 600 | 483 |

The trade-off is visible in the queue. Of 644 current requests in the timing replay, **161 needed a fresh ticket** because their modeled delay reached 60 seconds. Acquire tickets close to the write. A separate eight-way concurrency test against two Docker workers recorded one effect. The deployment test also checked signed history after container recreation. [Full JSON](reports/benchmark.json) · [Protocol and reproduction](docs/measurement.md)

## Deployment

Use the [release assets](https://github.com/nullviper1/agent-delegation-attestor/releases) or build from a checkout. The Python wheel includes a CLI, SDK and optional extras for the FastAPI service and the official MCP Python SDK. Docker supplies the destination service. The MCP tool runs inside the workflow host.

```sh
docker compose build
docker compose run --rm -T dispatch delegation init /state
docker compose up -d --no-build --wait
curl -fsS http://127.0.0.1:8787/healthz
```

Initialize only an empty volume. Record the public pin and generation. The service starts without customer identities. Follow [enrollment, deployment and recovery](docs/operations.md), then [bind one MCP tool to a trusted host identity](docs/mcp.md). For a complete isolated integration test, run the documented Compose smoke test in a disposable project.

## Threat model

| Failure | Control | Remaining boundary |
| --- | --- | --- |
| Agent requests excess authority | Strict set narrowing, issuer signatures and revision checks | An authorized issuer can still misuse its own scope |
| Withdrawn branch remains queued | Destination rechecks every grant under the writer lock | Prior commits require separate remediation |
| Replayed proof or duplicate job | Single-use challenge and ticket, unique reference and revision | Reconcile a lost response before retrying |
| Model chooses another identity or endpoint | Tool accepts only shipment arguments, host binds identity and destination | The host authenticates the caller and guards its keys |
| Recovery revives old authority | New service key and generation, disabled identities and cleared tickets | Restore requires independent reconciliation of later writes |
| Incomplete or false evidence | Signed receipts, separate effect lookup and explicit unknown outcomes | Host administrators and database integrity remain trusted |

Local verification covered 62 tests with 93.76% statement coverage, strict mypy, Ruff, Bandit, a pinned SARIF schema, service interruption and a pre-withdrawal snapshot restore. CI runs on pushes and pull requests. See [security and support](SECURITY.md) before any staging pilot.

Code is under the [PolyForm Noncommercial license](LICENSE). The derived [workload aggregate](fixtures/trace_shapes.json) is adapted from SyFI Lab, University of Washington, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). [Source, modifications and exclusions](docs/data.md).

## Commercial use

The code is free for personal, research, educational and other noncommercial use under the [PolyForm Noncommercial License 1.0.0](LICENSE). Using it inside a company, a paid product or a paid service needs a commercial licence: message [@nullviperad](https://x.com/nullviperad) on X. Earlier releases stay under MIT.
