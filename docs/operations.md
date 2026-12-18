# Run a dispatch pilot

## Pick a deployment

| Workload | Entry point | Trust boundary |
| --- | --- | --- |
| Individual evaluation | `delegation demo` in a Python 3.12 environment | One disposable local database and ephemeral keys |
| Small dispatch team | Compose on one protected host with a local SDK client | Two workers, one writer at a time and one local volume |
| Enterprise staging | One isolated instance per business boundary beside a customer-controlled workflow host | Retain enterprise identity, enrollment approval, transport protection, network controls, monitored storage and off-host log retention |

The tested reference is a single-host destination, including the MCP adapter and multi-process service. It cannot serialize writes to a separate transportation management system over HTTP. Put the chain check, latest withdrawal state, revision fence, idempotency key, audit event and actual write in one destination transaction. Make every writer use that boundary. Run in observation mode until the customer proves this invariant. Do not share a WAL file across hosts or scale the Compose stack across independent volumes.

## Install and check

Use Python 3.12 and Docker Compose v2. From the checkout in a new environment, install the pinned dependencies and project. The development lock also includes the official MCP client and test tools.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation .
delegation demo
docker compose build
docker compose run --rm -T dispatch delegation init /state
docker compose up -d --no-build --wait
curl -fsS http://127.0.0.1:8787/healthz
docker compose exec -T dispatch delegation info /state
```

On Windows activate with `.venv\Scripts\Activate.ps1`. Choose an unused port with `ADA_PORT` before starting and use the same port for every client. The service deliberately refuses to initialize missing state on startup. Run init once, save the generation and public pin via a trusted channel, and keep the state volume private. Never trust a pin fetched via the data-plane API. To use the Linux amd64 release image, verify SHA256SUMS and run `docker load -i agent-delegation-attestor-0.1.0-linux-amd64.tar.gz` instead of building. Run the offline demo after import.

```sh
docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp:size=16m agent-delegation-attestor:0.1.0 delegation demo
```

## Identity and workflow

Provision identities from a trusted host. Each key holder runs `delegation keygen` in a private folder outside the checkout. It writes a raw 32-byte Ed25519 private key once and prints only the public hex. Transfer public keys through an authenticated enrollment process, confirm possession and verify identity and tenant out of band. The following POSIX example places an auditor and owner together solely to show the procedure on a disposable machine. Set the private directory first.

```sh
umask 077
PRIVATE="$(mktemp -d)"
REVIEW=$(delegation keygen "$PRIVATE/review.key")
OWNER=$(delegation keygen "$PRIVATE/owner.key")
docker compose exec -T dispatch delegation enroll /state depot auditor auditor "$REVIEW"
docker compose exec -T dispatch delegation enroll /state depot dispatcher owner "$OWNER"
docker compose exec -T dispatch delegation stock /state depot dispatcher load-71
docker compose exec -T dispatch delegation info /state
```

Use unique keys for each agent and admin. Authorize the owner role to sign root scopes for the current revision, the agent role to delegate or apply, an auditor to reconcile and an admin for retirement, transfers and branch withdrawal. An owner can sign withdrawal of their own root. Administrators can remove an agent's role with Unassign or permanently disable a key with Retire. Enrollment and stock changes require filesystem access. Log them externally. Use a different name and key after retirement. There is no role reactivation command. Transfer ownership with a signed Transfer specifying the latest revision. Transfers also invalidate previous revision approvals.

See [the offline workflow](../attestor/demo.py) for exact approvals, [the MCP host](mcp.md) for the bound tool and [the two-worker integration](../scripts/smoke.py) for enrollment and authenticated HTTP. Set PIN and GENERATION from the trusted info output. Audit output may contain operational identifiers. Protect exported files.

```sh
delegation audit depot auditor --key "$PRIVATE/review.key" --pin "$PIN" --generation "$GENERATION" --format html > "$PRIVATE/history.html"
delegation audit depot auditor --key "$PRIVATE/review.key" --pin "$PIN" --generation "$GENERATION" --format json > "$PRIVATE/receipts.json"
```

Use `--after` with the last returned sequence to page. A nonempty single-generation page can be checked with `delegation verify "$PRIVATE/receipts.json" --pin "$PIN"`. For older generations, separate receipts by generation and verify against archived pins. Pin verification covers each record individually. It cannot detect omissions, order changes or state rollback. Archive exports and checkpoint the last observed sequence in a separate trusted system.

## Test a clean deployment

Use a **dedicated** project name beginning with `ada-check-`. This exercise enrolls temporary identities, changes synthetic shipments and recreates containers. Select an unused port. The final command removes the disposable test volume only.

```sh
export COMPOSE_PROJECT_NAME=ada-check-staging ADA_PORT=18787
docker compose build
docker compose run --rm -T dispatch delegation init /state
docker compose up -d --no-build --wait
python -m scripts.smoke
docker compose down -v
```

Expected outcomes include no change on the withdrawn branch, a committed MCP update, a single write from eight contenders, continued refusal after recreation and an inactive retired worker. A customer acceptance run also needs independently adjudicated dispatch decisions, redacted logs, live service latency budgets and a realistic recovery exercise.

## Failure, backup and recovery

- Monitor health, latency, 400 and 503 rates, clock drift, disk capacity, increasing denial counts and aged unreconciled references. There are up to 64 outstanding challenges and 64 tickets per actor. Use a trusted local gateway for caller authentication, admission rates, timeouts and request size. Challenges can be exhausted by untrusted local peers. Loopback alone cannot isolate users. Compose permits outbound networking by default. Apply the customer's egress policy.
- No remote HTTP client is included. For external users terminate mutual TLS at a customer-controlled agent host, enforce enterprise SSO and authorization there, and bind the host's selected authority to its individual caller. Never publish the sidecar port. Encrypt host storage, restrict Docker access and segregate state by client.
- A failed state read, rolled-back clock or unavailable writer prevents new approvals. Resolve the cause. Before retrying, reconcile the original reference with an auditor. Quiesce pending work when the commit order is uncertain. If the write committed, use a separately approved compensating action where possible.
- Create a consistent [SQLite backup](https://www.sqlite.org/backup.html) with `docker compose exec -T dispatch delegation backup /state/snapshot.db` using a fresh filename. Copy it out with `docker compose cp dispatch:/state/snapshot.db ./snapshot.db`. Store outside the checkout with restrictive permissions, encrypted and integrity-protected. Archive service public pins separately. Do not copy an active database file alone.
- Stop every old writer. Check the trusted backup and compare the last effect and withdrawal sequence against the external log. A snapshot omits later updates. Reconcile them with the destination owner before reopening. With the CLI installed, use `delegation restore ./recovered ./snapshot.db` in an access-controlled folder. Supply the original destination if customized. It creates a new signer and generation, drops outstanding nonces and tickets, and disables all identities. Use fresh names and keys for approved actors. Transfer previously owned shipments to the verified replacements. Keep the original service offline.
- On the recovery host run `ADA_STATE="$PWD/recovered" uvicorn attestor.api:factory --factory --host 127.0.0.1 --port 8787 --no-access-log --no-proxy-headers` only after reconciling storage and access. Check the new pins, rejection of old grants, a previous effect lookup and one fresh approved update. Never restore by rolling back the live volume or simply copying its service key.
- For an upgrade, drain, back up, record image digests, verify the candidate against a staging copy and confirm schema support before replacing the service. A schema version mismatch stops startup. The current test covers same-version recreation and same-schema restore. Cross-version upgrade, HA and disaster recovery time objectives need separate verification. Roll back code only with a compatible schema. Never roll back withdrawal state.
- Stop with `docker compose down` to retain the volume. Remove Python installations with `python -m pip uninstall agent-delegation-attestor`. Preserve audit evidence for the authorized retention period and dispose of keys, exports, snapshots and volumes under customer policy. There is no automatic retention or log rotation.
