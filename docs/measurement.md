# What the numbers mean

The evaluation tests one concrete decision. Can the database apply a requested appointment change after authority has changed? Both arms begin with the same signed admission check. The reference arm assumes that an admission remains good until the earlier of grant expiry and ticket expiry. It models a gateway with no fresh state lookup. It makes no downstream writes. The second arm runs the complete service against a temporary local database. Its result comes from a separately opened database connection, the actual window and revision, the effect record and the signed event. Counts refer to either predicted gateway decisions or actual destination writes as labeled.

## Two sources of evidence

1. [Frozen policy templates](oracle.md) expand into 600 denials and 600 legitimate requests. The runner varies actors, scopes, references, chain lengths, revocation position and timing. It requires a specific reason for each correct refusal. The positive class is **must deny**. A false negative is an unauthorized allow. A false positive is a legitimate request denied. Classification includes admission failures. Only admitted requests are timed in the commit phase.
2. [TraceLab](data.md) supplies timing and workload shape. The holdout contains 81,536 tool-bearing rounds from nine contributors. For each of 103 joint buckets take the ceiling of its frequency divided by 256. This preserves rare cases and overweights them somewhat. Each of 401 resulting groups is run in both a current and a withdrawn version. Each member of the fan-out receives a different shipment and a root plus one to four delegation steps. All are prepared before processing the group. The injected logical wait uses whole seconds, rounding subsecond buckets down to zero after source bucketing. The overlap flags stratify the groups. They do not create parallel calls. Parallelism is checked separately.
3. The trace-shaped replay yields 644 requests per arm of the paired intervention. At the 60-second ticket cutoff or beyond, 161 otherwise legitimate requests need reauthorization. The same 161 withdrawn requests also expire. These 322 refusals are credited to ticket expiry, not live withdrawal. The other 483 withdrawn requests have usable tickets and are refused at the live check. A long-running job should request a fresh ticket near the intended change.
4. Every successful result is retried with its original ticket and a new proof. Every decision is compared with the effect and audit tables. Errors abort measurement. The release check requires zero unauthorized writes, zero duplicates, zero writes after an earlier withdrawal, no unresolved cases and at most 1% false denials. The frozen example reports must also reproduce in CI, excluding timings.

## Timing and limitations

Nearest-rank p95 uses the monotonic performance counter. Each phase includes its own server challenge, client signing, local engine call, database work and SDK verification. It excludes grant construction, deliberate queue waits, deployment, independent reads and retries. Commit time includes the write and journal sync where allowed. It is not a paired estimate of the overhead of signature checks alone. Each run uses new keys and temporary state. Load and disk performance matter.

The policy mix was designed to exercise changes between admission and commit. It is not an estimate of how often these problems occur. Repeated template instances, simulated withdrawals and bucketed timings are correlated. No claim of zero production risk, benchmark against a vendor, live logistics trace accuracy or client adjudication follows. For a pilot, freeze the customer's own policy labels separately, record conflicting judgments, and compare the actual receiving systems under matched load. Report unresolved outcomes and observed writes while revocation is still pending.

## Reproduce from a clean checkout

```sh
python -m pip install --require-hashes -r requirements-dev.txt
python -m pip install --no-deps --no-build-isolation .
ruff check .
ruff format --check .
mypy --strict
bandit -q -r attestor scripts
python -m pytest --cov=attestor --cov-fail-under=85 -q
python scripts/evaluate.py > replay.json
```

The evaluator uses the published aggregate. No network or source archive is needed after installation. CI also verifies SARIF against the [OASIS schema](https://github.com/oasis-tcs/sarif-spec/blob/d428b42f8d4770c02cad2978d55b17252462eb2b/sarif-2.1/schema/sarif-schema-2.1.0.json) at a fixed digest. The terminal image uses the live demo table, rendered by `python -m scripts.render /path/to/monospace.ttf`.

## Concurrency and failure tests

The suite starts competing transactions behind a barrier and uses their committed event sequence to check both permissible orders. It exercises a rollback during effect persistence, stale revisions, revival attempts after restoring a pre-withdrawal backup, an unavailable database and a backwards clock. The separate Compose test sends eight contenders to two Uvicorn workers, recreates the container with its volume, queries the prior effect and submits another allowed order. The destination is a real SQLite table. The shipments, administrators and client identities are test data.
