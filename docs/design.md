# What the destination proves

A dock coordinator delegates three shipments to a planner. The planner hands two to a route optimizer. The scheduler receives one and requests a new time. The route can lose approval while the scheduler is waiting. The operator needs to know whether a change reached the appointment record.

## Choose the right boundary

[C.H. Robinson](https://www.chrobinson.com/en-us/about-us/newsroom/news/2025/ch-robinson-scales-fleet-of-ai-agents-past-30/) reported more than 3,000 daily agent-scheduled appointments. [DHL Supply Chain](https://group.dhl.com/en/media-relations/press-releases/2025/dhl-boosts-operational-efficiency-and-customer-communications-with-happyrobots-ai-agents.html) describes scheduling and warehouse coordination. These are operating examples. Neither operator has reported the modeled failure here.

| Existing approach | What it provides | Question to take to a pilot |
| --- | --- | --- |
| [Auth0 with Common Room](https://auth0.com/case-studies/common-room) | An identity provider and an MCP token exchange workflow | What revokes a job already queued under the old grant? |
| [AgentCore Policy](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-getting-started.html) | Central business policy at the gateway across tools | Can the destination order withdrawals after admission against its own commit? |
| [Saviynt agent identity authority](https://saviynt.com/products/agent-identity-authority) | Delegation and cascading withdrawal across agents | What happens to an already admitted command before the next exchange? |
| [Biscuit](https://www.biscuitsec.org/docs/guides/revocation/) | Flexible offline attenuation with explicit revocation identifiers | How current is the receiver's withdrawal list? |
| [Taskbound](https://github.com/nullviper1/taskbound) and [Boundary Receipts](https://github.com/nullviper1/boundary-receipts) | A task-specific resource check and downstream effect reconciliation | Can an operator withdraw exactly one intermediate branch while a sibling keeps working? |

Use an existing identity or policy system when its integration already provides the necessary ordering. This repository supplies a narrow, inspectable reference implementation. No commercial product was benchmarked. [RFC 8693 §4.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1) makes earlier actors in nested OAuth actor claims informational. This design uses a separate chain of signed decisions. It implements neither OAuth token exchange nor the Biscuit wire format.

## Authority

1. The host provisions a unique public key for each tenant identity. The trusted issuer owns the current shipment at the requested revision. Every grant includes a random serial, database generation, destination, dispatch purpose, absolute times, maximum chain length, subject and issuer. A root has no parent.
2. A child signs the complete parent link's SHA-256 reference within its own scope. Each issuer is the previous subject. A link has one signature and verification proceeds from the root. No actor may reappear. Grant references include the signature. Delegates can issue fresh sibling branches while their parents remain active. Withdraw the root to cancel all of them.
3. For each edge, child resource pairs and actions must be subsets of the parent sets. At least one set must become strictly smaller. Every grant permits the Cartesian product of its resource and action sets. Split approvals when that product is too broad. Time and depth limits can only narrow. The maximum is five grants inclusive, with a 900-second root lifetime. An approval authorizes either window for rescheduling. Pin a tighter business choice in a customer integration when necessary.
4. The leaf actor signs the exact request, including the selected window. An opaque ticket is valid for up to 60 seconds for one actor and one request hash. A grant can prepare several tickets. Expiry and current authority are always checked again. The database also requires a fresh signed challenge and matching shipment revision. A transfer or update advances the revision. Cancellation is terminal.
5. The host supplies a stable order reference. The unique key is tenant plus reference. An exact repeat after success produces a duplicate result. A different request on the same reference produces a conflict. Neither produces another write. Retrying with a different reference still requires a current signed revision. There is no deduplication of semantically related new approvals.

## Wire contract

[Models](../attestor/contracts.py) define the exact JSON envelopes. [The SDK](../attestor/sdk.py) handles serialization, proof creation and receipt verification. All signatures use Ed25519 over the ASCII prefix `ada.v1/<model class>/` and sorted compact ASCII JSON of the validated model including defaults. Identifiers have a restricted alphabet, times are integer UTC seconds and ordered lists retain their order. Link and request references are lowercase SHA-256 hex of the canonical JSON without a prefix. Keys and signatures use lowercase hex. Keep private key material outside JSON.

| Route | Input | Successful transport response |
| --- | --- | --- |
| GET /healthz | None | A successful SQLite writer-lock check |
| POST /v1/challenge | Actor | 30-second challenge bound to actor, instance and destination |
| POST /v1/apply | Signed message | Signed reply with signed receipt, optional ticket, effect or history |

Send a JSON content type and Content-Length of at most 32 KiB. Duplicate object keys, invalid types and extra fields are rejected. A 200 can carry a denial. Check the receipt. A 400 describes bad input. On a 503, invalid proof of response, connection error or timeout, treat the outcome as unknown. Reconcile the original reference with a trusted auditor before retry. Do not infer prevention from a transport failure. The API deliberately has no public enrollment route. Never pass an upstream access token to the sidecar. Follow [MCP audience rules](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) for any external host.

## Ordering

```mermaid
stateDiagram-v2
    [*] --> Submitted
    Submitted --> Rejected: Admission fails
    Submitted --> Prepared: Single use ticket issued
    Prepared --> Refused: Expired, withdrawn or scope changed
    Prepared --> Applied: Live chain valid and revision matches
    Applied --> Applied: Same reference returns duplicate
    Applied --> Reconciled: Auditor reads stored effect
    Prepared --> Unknown: Caller loses response
    Unknown --> Reconciled: Read original reference
```

All writers use [SQLite BEGIN IMMEDIATE](https://www.sqlite.org/isolation.html) against the same local file. The sequence number orders events across both workers. The clock is sampled after the lock is held. Expiry applies at this authorization instant. A later fsync can finish beyond that wall-clock time. A withdrawal recorded first prevents the descendant write. An already committed write stays committed if withdrawal happens second. Database failures roll back the ticket deletion, shipment change, receipt and effect together. A connection failure can still conceal a completed transaction.

The effect lookup is separate from the decision but shares the database and its trust boundary. An audit receipt authenticates a service statement. It cannot prove the absence of hidden writes by a host administrator. Sequence gaps can reflect other tenants or history requests. History returns at most 50 non-history receipts after a sequence. Keep an external signed checkpoint if completeness matters. An absent inspection means no visible matching effect at the instant of that read. Quiesce pending retries before concluding a case is settled.

## Risk and evidence

The first failing check determines the rule set. Add its weights and cap at 100. Any failure denies irrespective of score. A high number prioritizes human review. It carries no statistical meaning.

| Rule | Weight | Evidence |
| --- | ---: | --- |
| R1 | 35 | Actor, role and signature |
| R2 | 25 | Parent continuity, chain depth and narrowing |
| R3 | 20 | Destination, current owner and requested change |
| R4 | 20 | Time window, revocation and replay |
| R5 | 30 | Unavailable or incomplete evidence |

For example a missing parent scores 55 under R2 and R5. An unknown reason scores 100. A missing effect is a review condition. Raw keys, tickets, challenge values, signed caller messages and scope payloads stay out of the event log. The actor on a failed authentication event is an asserted name. Restrict access to references, public IDs and timing. The SARIF export projects review events and includes the first applicable rule plus the complete rule list in properties. It does not claim a source-code defect.
