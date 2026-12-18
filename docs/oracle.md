# Shipment authorization reference decisions

One case represents one request to change a shipment appointment. The decision of interest is whether that change may commit at the shipment service. An earlier gateway approval cannot settle a later ownership or authorization change.

## Review the labels

The [20 templates](../fixtures/policy_cases.json) describe the intended outcome before any request runs. Each record fixes the family, expected permission, requested action, eligible chain lengths, on-path revocation selection and a human explanation. The [generator](../scripts/oracle.py) uses only the Python standard library. It does not call the gateway, read trace timing, consult a risk score or derive the expected answer from a returned status.

A grant chain has two through five grants, counting the root at index zero. Each transfer removes at least one shipment or action, adds neither, and cannot extend the validity window. The tenant, purpose and audience must stay bound to the root mandate. Every link must be present, the final actor must sign, and role, key, ownership, scope and time must all permit the operation at commit. Validity ends exactly at expiry.

| Control | Reference decision |
| --- | --- |
| Ordinary delegation, reduced shipment scope, reduced actions, or both | Allow the retained reschedule. The actions-only and combined cases remove cancellation at the first transfer. |
| Shorter validity, five grants, or one second before expiry | Allow while all conditions hold. Each transfer still narrows permissions. |
| Revoked sibling | Allow the independent, eligible branch. |
| Root or intermediate withdrawal | Deny descendants, including after gateway approval. |
| Role withdrawal, retired key, changed ownership, or expiry at commit | Deny even if earlier checks passed. |
| Wrong subject, audience, shipment, or missing intermediate evidence | Deny when the request cannot establish authority at the destination. |
| Expanded shipment set or a new cancellation right | Deny the invalid transfer. Only the latter family requests cancellation. |

## Reproduce the design

From the repository root, run the following with Python 3.12.

```sh
python -c "from scripts.oracle import generate; from collections import Counter; print(Counter((c.depth, c.expected_allow) for c in generate()))"
```

| Grants including root | Expected allow | Expected deny |
| --- | ---: | ---: |
| 2 | 133 | 130 |
| 3 | 133 | 164 |
| 4 | 133 | 154 |
| 5 | 201 | 152 |
| Total | 600 | 600 |

The eight positive families each contribute 75 cases. The twelve negative families each contribute 50. The one-based variant cycles through the listed depths. Intermediate revocation rotates through every non-root, non-terminal index at each eligible depth. Root withdrawal uses index zero. A null index means there is no revocation on the submitted path, including when a sibling is revoked. Missing-parent cases describe an intended chain of at least three grants before omission.

Use the case ID to distinguish operations and scope their shipment records. The variant is an input to the scenario runner. Repeating a template measures implementation consistency under changing inputs. The 1,200 cases do not represent 1,200 independent policies or an estimate of live incident prevalence. Historical traffic can inform load tests separately. It carries no authority to label a shipment decision.

## Interpret results

For a negative case, require explicit denial and no committed side effect. For a positive case, require the expected appointment update exactly once. Report false allows out of 600 negative cases, false denials out of 600 positive cases and failures to execute separately. Timeouts, malformed reports and unavailable services cannot earn correct-denial credit. Check each family as well as the total. A perfect score cannot establish a zero production error rate.

The generator checks a SHA-256 digest of the template array after compact JSON serialization with sorted object keys. Whitespace changes are harmless. An intentional label change requires reviewing the contract, recording the new revision and updating the digest in the generator. Preserve the previous results under the earlier revision. The checksum helps prevent accidental label drift and does not establish independent authorship or tamper resistance.
