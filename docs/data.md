# Workload evidence

The [joint counts](../fixtures/trace_shapes.json) describe **305,751 retained tool-bearing rounds** from real coding sessions. They provide the timing and branching patterns for a modeled dispatch workload. [Policy cases](../fixtures/policy_cases.json) supply the expected shipment decisions independently. TraceLab contains no shipment permissions, revocations or outcomes. These counts cannot establish authorization accuracy, incident prevalence or customer performance.

## Source and reuse

Adapted from [TraceLab](https://tracelab.cs.washington.edu/) by **SyFI Lab, University of Washington**, [release v0.0.1](https://github.com/uw-syfi/TraceLab/releases/tag/v0.0.1), accessed 18 December 2026. The [dataset terms](https://github.com/uw-syfi/TraceLab/blob/main/LICENSE-DATASET.md) and the distributed aggregate use [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Credit the lab and state changes when reusing the data. No endorsement is implied.

Changes include duplicate filtering, contributor partitioning, time bucketing and joint aggregation. The fixture contains no source rows, contributor or session identifiers, absolute times, tool names, paths, text or arguments. Keep raw downloads outside the repository. Respect the source's request to avoid reidentification.

## Reproduce offline

Download the [official JSONL gzip asset](https://github.com/uw-syfi/TraceLab/releases/download/v0.0.1/syfi_coding_trace.jsonl.gz) into a private sibling directory named `traces`. Run from the repository root with Python 3.12. The [stdlib importer](../scripts/trace_shapes.py) accepts either the file or its containing directory. It verifies the compressed bytes before parsing and refuses to overwrite any existing output.

```sh
python scripts/trace_shapes.py ../traces -o ../traces/rebuilt.json
python -c "from pathlib import Path as P; import sys; sys.exit(P('../traces/rebuilt.json').read_bytes() != P('fixtures/trace_shapes.json').read_bytes())"
python -m pytest -q tests/test_shapes.py
```

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `syfi_coding_trace.jsonl.gz` | 53,601,226 | `9d265eae69a31cae203848bea936f018148eed7ca8bf56050c5abe96da0b4e6b` |
| `trace_shapes.json` with LF endings | 45,060 | `692b8bc391b84ef98ec73c189da65f969cb78c9660240b789c41ac4c546122fe` |

## Frozen population

All 357,161 rounds and 432,510 tool records in the release enter preprocessing. Rank distinct contributor pseudonyms by ascending SHA-256 digest of their UTF-8 bytes. Assign the first nine to holdout and the rest to train. Each contributor stays entirely in one split. The holdout evaluates workload variation across contributors. Both histograms are public, so this is an inspectable split and cannot support a claim of blinded evaluation.

| Count | Train | Holdout |
| --- | ---: | ---: |
| Contributors | 34 | 9 |
| Sessions | 3,707 | 558 |
| Input rounds | 262,988 | 94,173 |
| Input tool records | 315,958 | 116,552 |
| Excluded rounds without tools | 28,332 | 9,034 |
| Excluded ambiguous rounds | 954 | 0 |
| Excluded rounds with repeated calls | 9,007 | 3,573 |
| Excluded rounds missing a result timestamp | 480 | 30 |
| Retained rounds | 224,215 | 81,536 |
| Retained tool records | 304,429 | 112,520 |
| Distinct joint shapes | 144 | 103 |
| Within-round overlaps | 36,396 | 15,916 |
| Cross-round overlaps | 83 | 0 |

Exclusions apply in table order, counting each round once. Group sessions by contributor, provider and session ID. Flag any repeated round index or round ID within a session as ambiguous. Reject every round containing a repeated combination of provider, tool call ID and emission time anywhere in the archive. This conservative rule can exclude valid retries. Include completed calls even when the tool reports an error.

## Read the shapes

Sort each session by round index. Each retained round contributes one observation. Use `count` as the sampling weight of the whole row to preserve dependencies. Uniform selection over distinct rows would overweight rare combinations.

| Field | Calculation |
| --- | --- |
| `depth` | Position within a run of consecutive retained rounds, starting at 1 and capped at 4. A gap in indices or a backwards first emission starts a fresh run. One train round triggered a clock restart. |
| `fanout` | Number of tool records in this round, capped at 4. Several tools can execute sequentially. |
| `gap_ms` | Elapsed time between first emissions of adjacent rounds, rounded up to 0, 100, 500, 1,000, 5,000, 15,000, 60,000 or 300,000 ms. Run starts have zero gap. The ceiling clips 2,124 train and 106 holdout gaps. |
| `overlap` | First emission occurs strictly before the previous round's final result in the same run. |
| `sibling_overlap` | At least two tool intervals in the same round intersect for positive time. Ties at endpoints and zero-duration calls do not count. |

The depth proxy measures sustained activity. It has no information about actual parent grants. Tool timing can reflect queuing, batching or clock precision. The aggregate loses exact sequences, long tails and per-user variation. Repeated observations within a session are correlated, and high-volume contributors carry more weight. A controlled withdrawal during a write is an imposed test condition. No such label can be inferred from an overlap flag.
