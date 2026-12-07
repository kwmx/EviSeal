"""Tests for the B0, B1 and B2 readers of ProofTrail runs (SAE-8, issue #46).

Each rule gets a small report. The last test reads A3's saved pt-verify JSON
from the a3-submission checkout that evaluation/scripts/baseline.py makes, and
checks the false accepts #46 states: B0 = 10, B1 = 6 and B2 = 4, under A3's
labels. It is skipped where that checkout is absent, as in CI.

Owner: Saeed Alzahrani (@salza93), task SAE-8
Design: A4 Appendix B.4, issue #46 (the rules comment)
"""

import csv
import json
import os
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "evaluation" / "scripts"))

from readers import (
    ACCEPT,
    HOLD,
    REJECT,
    ProofTrailRun,
    b0,
    b1,
    b2,
    package_case,
    unsigned_events,
)


def report(*statuses: str, result: str = "passed", unsigned: str = "0") -> dict[str, Any]:
    checks = [{"id": f"check_{n}", "status": status} for n, status in enumerate(statuses)]
    checks.append(
        {
            "id": "event_signatures",
            "status": "pass",
            "summary": f"2/2 signed events valid, {unsigned} unsigned",
        }
    )
    return {"result": result, "exit_code": 0, "checks": checks}


def a_run(
    data: dict[str, Any] | None,
    *,
    exit_code: int | None = 0,
    package: str | None = "case-n1",
    expected: str = "case-n1",
) -> ProofTrailRun:
    return ProofTrailRun(exit_code, data, package, expected)


def test_b0_is_the_exit_code_rule() -> None:
    assert b0(a_run(report("warn"), exit_code=0)) == ACCEPT
    assert b0(a_run(report("fail"), exit_code=1)) == REJECT
    assert b0(a_run(None, exit_code=2)) == REJECT


def test_b1_rejects_a_failed_check_or_result() -> None:
    assert b1(a_run(report("pass", "fail", "warn"))) == REJECT
    assert b1(a_run(report("pass", result="failed"))) == REJECT


@pytest.mark.parametrize("status", ["warn", "skip"])
def test_b1_holds_a_warning_or_a_skip(status: str) -> None:
    assert b1(a_run(report("pass", status))) == HOLD


def test_b1_accepts_when_every_check_passes() -> None:
    assert b1(a_run(report("pass", "pass"))) == ACCEPT


def test_a_run_without_a_report_is_an_early_stop_for_b1_and_b2() -> None:
    stop = a_run(None, exit_code=2)
    assert (b1(stop), b2(stop)) == (None, None)


def test_b2_rejects_unsigned_events() -> None:
    assert b2(a_run(report("pass", unsigned="1"))) == REJECT


def test_b2_rejects_a_package_for_another_case() -> None:
    assert b2(a_run(report("pass"), package="case-p4")) == REJECT


def test_b2_holds_when_the_case_or_the_count_cannot_be_read() -> None:
    assert b2(a_run(report("pass"), package=None)) == HOLD
    unreadable = report("pass")
    unreadable["checks"][-1]["summary"] = "events checked"
    assert unsigned_events(unreadable) is None
    assert b2(a_run(unreadable)) == HOLD


def test_b2_keeps_b1s_reject_and_hold() -> None:
    assert b2(a_run(report("fail"), package=None)) == REJECT
    assert b2(a_run(report("warn"))) == HOLD
    assert b2(a_run(report("pass"))) == ACCEPT


def test_package_case_reads_the_manifest(tmp_path: Path) -> None:
    package = tmp_path / "p.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("manifest.json", json.dumps({"case_id": "case-p4"}))
    assert package_case(package) == "case-p4"
    (tmp_path / "broken.zip").write_bytes(b"not a zip")
    assert package_case(tmp_path / "broken.zip") is None


A3_CHECKOUT = Path(os.environ.get("EVISEAL_EVAL_WORK", Path.home() / "eviseal-eval")) / "eviSeal-A3"


@pytest.mark.skipif(not A3_CHECKOUT.exists(), reason="no a3-submission checkout (baseline.py)")
def test_the_saved_a3_runs_give_the_false_accepts_on_46() -> None:
    with (A3_CHECKOUT / "harness" / "cases.csv").open(encoding="utf-8", newline="") as stream:
        labels = {row["case_id"]: row["expected_decision"] for row in csv.DictReader(stream)}
    saved = A3_CHECKOUT / "evidence" / "windows" / "raw" / "json"
    false_accepts = {"B0": [], "B1": [], "B2": []}
    for case, label in labels.items():
        path = saved / f"rep1_{case}.json"
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        data = json.loads(text) if text.strip() else None
        exit_code = data["exit_code"] if data else 2
        # The A3 harness made each package in its own case; P4's receiver expected case-n1.
        expected = "case-n1" if case == "P4" else f"case-{case.lower()}"
        run = ProofTrailRun(exit_code, data, f"case-{case.lower()}", expected)
        for name, reader in (("B0", b0), ("B1", b1), ("B2", b2)):
            if label != ACCEPT and reader(run) == ACCEPT:
                false_accepts[name].append(case)
    assert {name: len(cases) for name, cases in false_accepts.items()} == {
        "B0": 10,
        "B1": 6,
        "B2": 4,
    }, false_accepts
    assert sorted(false_accepts["B2"]) == ["A1", "A2", "A4", "I1"]
