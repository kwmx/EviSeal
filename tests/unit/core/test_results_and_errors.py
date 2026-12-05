"""Tests for check results, decisions, exit codes and the shared error types.

Owner: Faisal Alhisan (@kwmx)
Design: A4 view 03, docs/conventions.md (errors and results)
"""

import pytest

from eviseal.core.errors import EvisealError, NotBuiltError
from eviseal.core.results import CheckResult, CheckStatus, Decision, ExitCode


@pytest.mark.parametrize(
    ("decision", "code"),
    [(Decision.ACCEPT, 0), (Decision.HOLD, 3), (Decision.REJECT, 4)],
)
def test_decision_exit_codes_match_a4(decision: Decision, code: int) -> None:
    assert decision.exit_code == code


def test_no_decision_exit_codes_are_distinct() -> None:
    decision_codes = {decision.exit_code for decision in Decision}
    assert ExitCode.SERVICE_ERROR not in decision_codes
    assert ExitCode.INPUT_ERROR not in decision_codes


def test_check_result_constructors() -> None:
    assert CheckResult.verified("package_root", "Root matches.").status is CheckStatus.VERIFIED
    failed = CheckResult.failed("signature", "T3", "Signature does not verify.")
    assert (failed.status, failed.reason) == (CheckStatus.FAILED, "T3")
    unresolved = CheckResult.inconclusive("signature", "T4", "No trusted key for this signer.")
    assert unresolved.status is CheckStatus.INCONCLUSIVE


def test_not_built_error_names_its_task() -> None:
    error = NotBuiltError("FAI-1", "codec.canonicalize")
    assert isinstance(error, EvisealError)
    assert isinstance(error, NotImplementedError)
    assert "FAI-1" in str(error)
    assert error.task_id == "FAI-1"
