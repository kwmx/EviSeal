"""The SAE-8 summary: A3-condition table, sender decision and PF records (#72, #75, #76).

summarize.py lists the twelve scenarios A4 Appendix B.3 made from A3's ten
mismatches, with what ran and whether each matched its label, and scores
eviSeal's A3 from the outcome eviseal_export.py records. These tests feed it
decisions as collect() builds them. They also check the #75 records: a
small-input verify miss comes with its measured cause, and the one cost
optimization states its own effect apart from the verify times before and
after both #75 changes.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 sections 5.1 and 5.4 and Appendix B.3, issues #72 and #76
"""

import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "evaluation" / "scripts"))

from summarize import (
    A3_CONDITIONS,
    START_UP,
    a3_conditions,
    condition_lines,
    eviseal_decision,
    optimization_lines,
    perf_checks,
)

P2B_REASON = "Not run for the pilot (#41): no format proves supersession"
PT_REASON = "ProofTrail takes no supersession reference"


def entry(expected: str, *runs: str, reasons: dict[str, str] | None = None) -> dict[str, Any]:
    found: dict[str, Any] = {"stage": "s", "expected": expected, "runs": dict(enumerate(runs, 1))}
    if reasons:
        found["reasons"] = reasons
    return found


def conditions() -> list[dict[str, Any]]:
    decisions = {
        ("P1", "eviSeal"): entry("Reject", "Reject", "Reject"),
        ("P1", "B0"): entry("Reject", "Accept", "Accept"),
        ("P1", "B2"): entry("Reject", "Reject", "Accept"),
        ("P2b", "eviSeal"): entry("Reject", "no input", reasons={"no input": P2B_REASON}),
        ("P2b", "B1"): entry("Reject", "unsupported", reasons={"unsupported": PT_REASON}),
    }
    return a3_conditions(decisions, dict.fromkeys(A3_CONDITIONS, "Reject"))


def test_the_table_lists_the_twelve_in_appendix_b3_order() -> None:
    assert [row["scenario"] for row in conditions()] == list(A3_CONDITIONS)
    assert len(A3_CONDITIONS) == 12


def test_each_cell_says_what_ran_and_whether_it_matched() -> None:
    p1, p2b = conditions()[:3:2]
    assert p1["eviSeal"] == {"result": "Reject", "matched": True, "reason": None}
    assert p1["B0"] == {"result": "Accept", "matched": False, "reason": None}
    assert p1["B2"] == {"result": "varies", "matched": False, "reason": None}
    assert p1["B1"]["result"] == "Not run"
    assert p2b["eviSeal"] == {"result": "Not run", "matched": None, "reason": P2B_REASON}
    assert p2b["B1"] == {"result": "Not run", "matched": None, "reason": PT_REASON}


def test_the_markdown_gives_each_cell_and_the_counts() -> None:
    text = "\n".join(condition_lines(conditions()))
    assert "| P1 | Reject | Reject, matched | Accept, not matched |" in text
    assert f"| P2b | Reject | Not run: {P2B_REASON} |" in text
    assert "- eviSeal: 1 of 12 ran, 1 matched their label" in text
    assert "- ProofTrail B0: 1 of 12 ran, 0 matched their label" in text


def test_eviseals_a3_is_scored_from_the_recorded_outcome() -> None:
    sender = {"status": "ran", "stage": "sender"}
    assert eviseal_decision(sender, {"outcome": "Release blocked"}) == ("Release blocked", "ran")
    assert eviseal_decision(sender, {"outcome": "Released"}) == ("Released", "ran")
    assert eviseal_decision(sender, {}) == (None, "export error")


def perf(eviseal_verify: float) -> dict[str, Any]:
    return {"1K": {"eviseal": {"verify": eviseal_verify}, "prooftrail": {"verify": 0.01}}}


def test_a_small_input_verify_miss_is_reported_with_its_cause() -> None:
    (line,) = perf_checks(perf(0.25))
    assert "MISSED" in line
    assert line.endswith(f"Budget miss; cause: {START_UP}")


def test_a_met_verify_carries_no_cause() -> None:
    (line,) = perf_checks(perf(0.015))
    assert line.endswith("met. Scope: like for like: both are CLI runs")


def test_the_optimization_keeps_its_own_effect_apart_from_both_fixes() -> None:
    text = "\n".join(optimization_lines())
    assert "The one cost optimization A4 section 5.4 allows before the freeze (#75)." in text
    assert "Its own effect: A new container's CLI start fell from about 0.6 s to 0.28 s" in text
    assert "include both #75 changes" in text
    assert "the work-file fix, which is a measurement fix, not this optimization" in text
    assert "| 1K | 0.828 s | 0.258 s |" in text
    assert "| cfreds | 6.910 s | 1.519 s |" in text
