"""Validate pinned SARIF, release invariants and timing-independent replay results."""

import hashlib
import json
import sys
from pathlib import Path

import jsonschema

from attestor.demo import walkthrough
from attestor.report import sarif
from scripts.evaluate import require


def main() -> None:
    raw = Path(sys.argv[1]).read_bytes()
    require(
        hashlib.sha256(raw).hexdigest()
        == "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
    )
    validator = jsonschema.Draft4Validator(json.loads(raw))
    example = sarif(walkthrough())
    validator.validate(example)
    require(not validator.is_valid({"runs": []}))
    require(example == json.loads(Path("reports/example.sarif").read_bytes()))
    reports = [
        json.loads(f.read_bytes()) for f in [Path("reports/benchmark.json"), Path(sys.argv[2])]
    ]
    for data in reports:
        require(data["confirmed_effects"] == 1083)
        for section in ("policy", "trace_shaped"):
            block = data[section]
            for timing in ("additional_commit_p95_ms", "preflight_p95_ms"):
                require(block.pop(timing) > 0)
            require(block["writes_after_withdrawal"] == 0)
            require(block["requests"] == sum(block["outcomes"].values()))
            require(block["retry_checks"] == block["denial_positive"]["tn"])
    require(reports[0] == reports[1])
    print("Verified published counts, replay decisions and OASIS SARIF 2.1.0")


if __name__ == "__main__":
    main()
