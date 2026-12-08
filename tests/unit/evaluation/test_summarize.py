"""eviSeal's A3 in the SAE-8 summary (#72).

summarize.py scores eviSeal's A3 from the outcome eviseal_export.py records,
not from an exit code.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 section 5.1, issue #72
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "evaluation" / "scripts"))

from summarize import eviseal_decision


def test_eviseals_a3_is_scored_from_the_recorded_outcome() -> None:
    sender = {"status": "ran", "stage": "sender"}
    assert eviseal_decision(sender, {"outcome": "Release blocked"}) == ("Release blocked", "ran")
    assert eviseal_decision(sender, {"outcome": "Released"}) == ("Released", "ran")
    assert eviseal_decision(sender, {}) == (None, "export error")
