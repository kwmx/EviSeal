"""Tests for the receiver decision rule in eviseal.cli.decision.

Owner: Saeed Alzahrani (@salza93), task SAE-5
Design: A4 view 03, docs/records.md (Checks in a report)
"""

import pytest

from eviseal.cli.decision import Outcome, decide
from eviseal.core.results import CheckResult, Decision

REQUIRED = ("archive_screen", "signature", "history", "image_claim")


def ok(check: str) -> CheckResult:
    return CheckResult.verified(check, "Fine.")


def failed(check: str, reason: str = "T3") -> CheckResult:
    return CheckResult.failed(check, reason, "Proven wrong.")


def unresolved(check: str, reason: str = "F0") -> CheckResult:
    return CheckResult.inconclusive(check, reason, "Not proven.")


def test_every_required_check_verified_is_accept() -> None:
    rows = [ok(check) for check in REQUIRED]
    assert decide(rows, REQUIRED) == Outcome(Decision.ACCEPT, ())


def test_a_failed_check_is_reject_and_only_failed_rows_are_reasons() -> None:
    rows = [
        ok("archive_screen"),
        failed("signature", "T3"),
        unresolved("history"),
        failed("image_claim", "I2"),
    ]
    assert decide(rows, REQUIRED) == Outcome(
        Decision.REJECT,
        ("signature T3: Proven wrong.", "image_claim I2: Proven wrong."),
    )


def test_an_inconclusive_check_is_hold() -> None:
    rows = [ok("archive_screen"), ok("signature"), unresolved("history"), ok("image_claim")]
    assert decide(rows, REQUIRED) == Outcome(Decision.HOLD, ("history F0: Not proven.",))


def test_a_required_check_with_no_row_is_hold() -> None:
    rows = [ok("archive_screen"), unresolved("signature", "T4")]
    assert decide(rows, REQUIRED) == Outcome(
        Decision.HOLD,
        (
            "signature T4: Not proven.",
            "history missing: The check reported no result.",
            "image_claim missing: The check reported no result.",
        ),
    )


def test_one_failed_row_among_verified_rows_of_a_check_is_reject() -> None:
    rows = [ok(check) for check in REQUIRED] + [failed("history", "F4")]
    assert decide(rows, REQUIRED).decision == Decision.REJECT


def test_inapplicable_checks_do_not_count() -> None:
    rows = [ok("archive_screen"), ok("signature"), ok("history")]
    assert decide(rows, REQUIRED, {"image_claim"}) == Outcome(Decision.ACCEPT, ())
    rows.append(failed("image_claim"))
    assert decide(rows, REQUIRED, {"image_claim"}) == Outcome(Decision.ACCEPT, ())


def test_checks_the_policy_does_not_require_do_not_count() -> None:
    rows = [ok(check) for check in REQUIRED] + [
        failed("export_actor"),
        unresolved("approval_leader"),
    ]
    assert decide(rows, REQUIRED) == Outcome(Decision.ACCEPT, ())


@pytest.mark.parametrize(
    ("status", "decision"),
    [("Failed", Decision.REJECT), ("Inconclusive", Decision.HOLD)],
)
def test_a_status_given_as_a_plain_string_still_counts(status: str, decision: Decision) -> None:
    # model_construct skips validation, so the status stays a str, not a CheckStatus.
    row = CheckResult.model_construct(check="history", status=status, reason="F5", message="M.")
    rows = [ok("archive_screen"), ok("signature"), row, ok("image_claim")]
    assert decide(rows, REQUIRED).decision == decision
