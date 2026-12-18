"""Check the frozen aggregate without requiring the original private archive."""

import hashlib
import json
from pathlib import Path

import pytest

from scripts.trace_shapes import GAPS, SHA256, aggregate, siblings_overlap

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "trace_shapes.json"


def test_frozen_shape_distribution() -> None:
    raw = FIXTURE.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(raw).hexdigest() == (
        "692b8bc391b84ef98ec73c189da65f969cb78c9660240b789c41ac4c546122fe"
    )
    data = json.loads(raw)
    assert data["sha256"] == SHA256
    splits = data["splits"]
    assert sum(split["tools"] for split in splits.values()) == 432_510
    assert sum(split["rounds"] for split in splits.values()) == 357_161
    for name, users, kept, parallel in (
        ("train", 34, 224_215, 36_396),
        ("holdout", 9, 81_536, 15_916),
    ):
        split = splits[name]
        rows = split["shapes"]
        assert split["users"] == users
        assert split["rounds"] == kept + sum(split["excluded"].values())
        assert split["observations"] == kept == sum(row["count"] for row in rows)
        assert sum(row["count"] for row in rows if row["sibling_overlap"]) == parallel
        for row in rows:
            assert row["count"] > 0 and row["gap_ms"] in GAPS
            assert 1 <= row["fanout"] <= 4 and 1 <= row["depth"] <= 4
            assert not row["sibling_overlap"] or row["fanout"] > 1
            if row["depth"] == 1:
                assert not row["overlap"] and row["gap_ms"] == 0


def test_call_windows_must_intersect_for_positive_duration() -> None:
    calls = [("p", "a", 10), ("p", "b", 0), ("p", "c", 5)]
    assert siblings_overlap(calls, [20, 11, 5])
    assert not siblings_overlap(calls, [20, 10, 5])


def test_modified_archive_rejected_before_decompression(tmp_path: Path) -> None:
    path = tmp_path / "invalid.gz"
    path.write_bytes(b"incorrect archive")
    with pytest.raises(ValueError, match="digest"):
        aggregate(path)
