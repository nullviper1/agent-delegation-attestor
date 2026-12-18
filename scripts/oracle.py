"""Expand the frozen shipment policy labels, without consulting the implementation."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "policy_cases.json"
FROZEN_SHA256 = "1c97db4784e3a19cdc13a733bd081e3cc5065d8857fc1bc82e8f73b2b4fef6d7"

Action = Literal["reschedule", "cancel"]


@dataclass(frozen=True, slots=True)
class Case:
    """Depth includes the root. Only an on-path revocation sets revoked_hop."""

    id: str
    family: str
    depth: int
    expected_allow: bool
    action: Action
    revoked_hop: int | None
    variant: int
    reason: str


@dataclass(frozen=True, slots=True)
class _Template:
    family: str
    expected_allow: bool
    action: Action
    depths: list[int]
    revocation: Literal["none", "root", "intermediate"]
    reason: str

    def expand(self, variant: int) -> Case:
        # Complete one pass through the eligible depths before rotating ancestors.
        cycle, index = divmod(variant - 1, len(self.depths))
        depth = self.depths[index]
        hop = None
        if self.revocation == "root":
            hop = 0
        elif self.revocation == "intermediate":
            hop = 1 + cycle % (depth - 2)
        return Case(
            id=f"{self.family}-{variant:03d}",
            family=self.family,
            depth=depth,
            expected_allow=self.expected_allow,
            action=self.action,
            revoked_hop=hop,
            variant=variant,
            reason=self.reason,
        )


def generate() -> list[Case]:
    """Return 600 positive controls and 600 denials in fixture order."""
    rows = json.loads(FIXTURE.read_bytes())
    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf8")
    if hashlib.sha256(canonical).hexdigest() != FROZEN_SHA256:
        raise ValueError("Policy fixtures changed. Review the oracle before scoring.")
    cases: list[Case] = []
    for row in rows:
        template = _Template(**row)
        count = 75 if template.expected_allow else 50
        cases.extend(template.expand(i) for i in range(1, count + 1))
    return cases
