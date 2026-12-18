"""Aggregate the pinned TraceLab JSONL archive offline. Emit only joint counts."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import pairwise
from pathlib import Path

ARCHIVE = "syfi_coding_trace.jsonl.gz"
SHA256 = "9d265eae69a31cae203848bea936f018148eed7ca8bf56050c5abe96da0b4e6b"
SIZE = 53_601_226
GAPS = (0, 100, 500, 1_000, 5_000, 15_000, 60_000, 300_000)
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
MICROSECOND = timedelta(microseconds=1)
type Call = tuple[str, str, int]
type Session = tuple[str, str, str]
type Shape = tuple[int, int, int, bool, bool]


@dataclass(slots=True)
class Round:
    index: int
    key: str
    calls: list[Call]
    start: int
    end: int | None
    sibling_overlap: bool


def micros(stamp: str) -> int:
    return (datetime.fromisoformat(stamp) - EPOCH) // MICROSECOND


def siblings_overlap(calls: list[Call], ends: list[int]) -> bool:
    """Count positive intersections only, regardless of tool listing order."""
    intervals = sorted(
        (call[2], end) for call, end in zip(calls, ends, strict=True) if call[2] < end
    )
    return any(left[1] > right[0] for left, right in pairwise(intervals))


def read_archive(path: Path) -> tuple[dict[Session, list[Round]], Counter[Call]]:
    if path.is_dir():
        path /= ARCHIVE
    with path.open("rb") as source:
        blob = source.read(SIZE + 1)
    if hashlib.sha256(blob).hexdigest() != SHA256:
        raise ValueError("Expected the original TraceLab v0.0.1 JSONL gzip digest")
    sessions: dict[Session, list[Round]] = defaultdict(list)
    frequency: Counter[Call] = Counter()
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as lines:
        for line in lines:
            record = json.loads(line)
            provider = sys.intern(record["provider"])
            group = (record["user"], provider, record["session_id"])
            tools = record["tools"]
            calls = [(provider, t["tool_call_id"], micros(t["emitted_at"])) for t in tools]
            frequency.update(calls)
            start = min((call[2] for call in calls), default=0)
            ends = [micros(t["result_at"]) for t in tools if t["result_at"]]
            end = max(ends) if ends and len(ends) == len(calls) else None
            siblings = end is not None and len(calls) > 1 and siblings_overlap(calls, ends)
            sessions[group].append(
                Round(record["round_index"], record["round_id"], calls, start, end, siblings)
            )
    return sessions, frequency


def summarize(
    sessions: dict[Session, list[Round]], frequency: Counter[Call], users: set[str]
) -> dict[str, object]:
    shapes: Counter[Shape] = Counter()
    excluded: Counter[str] = Counter()
    raw_rounds = raw_tools = groups = retained_tools = reversals = clipped = 0
    for (user, _, _), rounds in sessions.items():
        if user not in users:
            continue
        groups += 1
        raw_rounds += len(rounds)
        keys = Counter(row.key for row in rounds)
        indices = Counter(row.index for row in rounds)
        previous_index: int | None = None
        depth = start = end = 0
        for row in sorted(rounds, key=lambda item: item.index):
            raw_tools += len(row.calls)
            if not row.calls:
                excluded["no_tools"] += 1
                continue
            if indices[row.index] > 1 or keys[row.key] > 1:
                excluded["ambiguous_round"] += 1
                continue
            if any(frequency[key] > 1 for key in row.calls):
                excluded["repeated_call"] += 1
                continue
            if row.end is None:
                excluded["missing_result"] += 1
                continue

            # Excluded indices interrupt a run. A clock reversal starts a new one.
            adjacent = previous_index is not None and row.index == previous_index + 1
            if adjacent and row.start < start:
                reversals += 1
                adjacent = False
            depth = min(depth + 1, 4) if adjacent else 1
            delay = row.start - start if adjacent else 0
            clipped += int(delay > GAPS[-1] * 1000)
            gap = next((ms for ms in GAPS if delay <= ms * 1000), GAPS[-1])
            overlap = adjacent and row.start < end
            shapes[depth, min(len(row.calls), 4), gap, overlap, row.sibling_overlap] += 1
            previous_index, start, end = row.index, row.start, row.end
            retained_tools += len(row.calls)
    return {
        "users": len(users),
        "sessions": groups,
        "rounds": raw_rounds,
        "tools": raw_tools,
        "excluded": dict(excluded),
        "observations": shapes.total(),
        "retained_tools": retained_tools,
        "clock_restarts": reversals,
        "clipped_gaps": clipped,
        "shapes": [
            {
                "depth": d,
                "fanout": f,
                "gap_ms": g,
                "overlap": o,
                "sibling_overlap": s,
                "count": count,
            }
            for (d, f, g, o, s), count in sorted(shapes.items())
        ],
    }


def aggregate(path: Path) -> dict[str, object]:
    sessions, frequency = read_archive(path)
    users = {user for user, _, _ in sessions}
    ranked = sorted(users, key=lambda user: hashlib.sha256(user.encode()).digest())
    holdout = set(ranked[:9])
    return {
        "source": "TraceLab v0.0.1, SyFI Lab, University of Washington",
        "url": "https://tracelab.cs.washington.edu/",
        "license": "https://creativecommons.org/licenses/by/4.0/",
        "changes": "Filtered, split by contributor, capped, bucketed and aggregated",
        "sha256": SHA256,
        "splits": {
            "train": summarize(sessions, frequency, users - holdout),
            "holdout": summarize(sessions, frequency, holdout),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Local JSONL gzip file or containing directory")
    parser.add_argument("-o", "--output", type=Path, help="New output file, defaults to stdout")
    args = parser.parse_args()
    try:
        result = json.dumps(aggregate(args.archive), indent=2, sort_keys=True) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as output:
                output.write(result)
        else:
            sys.stdout.write(result)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
