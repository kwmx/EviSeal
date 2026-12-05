"""Scenarios R0 to R3: checking a detached receipt (A4 Appendix B.5).

Each test starts from the valid case R0 (tests/support/receipts.py), changes
one thing, runs eviseal check-receipt and compares the outcome with the
scenario catalogue. A failed receipt check never changes the earlier
transfer decision; these tests only judge the receipt.

Owner: Faisal Alhisan (@kwmx), task FAI-9
Design: A4 Appendix B.5, evaluation/expected/scenarios.csv
"""

import json
from pathlib import Path

import pytest

from eviseal.cli.main import main
from eviseal.core.keys import KeyRole, generate_signing_key
from eviseal.core.receipt import sign_receipt
from eviseal.core.results import ExitCode
from support.receipts import CASE_ID, RECEIVER_ID, TRANSFER_ID, ReceiptCase, write_receipt_case
from support.scenarios import expected_outcome

OUTCOME_BY_EXIT_CODE = {ExitCode.ACCEPT: "Valid receipt", ExitCode.REJECT: "Invalid receipt"}


@pytest.fixture
def case(tmp_path: Path) -> ReceiptCase:
    return write_receipt_case(tmp_path)


def outcome(case: ReceiptCase) -> str:
    return OUTCOME_BY_EXIT_CODE[ExitCode(main(case.cli_args()))]


@pytest.mark.scenario("R0")
def test_r0_matching_receipt_is_valid(case: ReceiptCase) -> None:
    assert outcome(case) == expected_outcome("R0")


@pytest.mark.scenario("R1")
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("decision", "Reject"),
        ("archive_length", 0),
        ("time", "2026-12-09T10:00:00Z"),
        ("case_id", "case-002"),
    ],
)
def test_r1_field_changed_after_signing_is_invalid(
    case: ReceiptCase, field: str, value: object
) -> None:
    receipt = json.loads(case.receipt_path.read_bytes())
    receipt[field] = value  # the signature stays as it was
    case.receipt_path.write_text(json.dumps(receipt))
    assert outcome(case) == expected_outcome("R1")


@pytest.mark.scenario("R2")
@pytest.mark.parametrize("key_id", ["receiver-test", "attacker-key"])
def test_r2_receipt_from_a_substituted_key_is_invalid(case: ReceiptCase, key_id: str) -> None:
    # The same key ID as the pinned key, and a different one.
    substitute = generate_signing_key(key_id, KeyRole.RECEIVER)
    case.write_receipt(
        sign_receipt(
            case.report,
            receipt_id="receipt-001",
            receiver_id=RECEIVER_ID,
            case_id=CASE_ID,
            transfer_id=TRANSFER_ID,
            time="2026-12-08T10:00:00Z",
            key=substitute,
        )
    )
    assert outcome(case) == expected_outcome("R2")


@pytest.mark.scenario("R3")
def test_r3_valid_receipt_for_another_archive_is_invalid(case: ReceiptCase) -> None:
    other = write_receipt_case(case.folder / "other", archive=b"another transfer's archive")
    # The other receipt and report are genuine, but this is not their ZIP.
    case.receipt_path.write_bytes(other.receipt_path.read_bytes())
    case.report_path.write_bytes(other.report_path.read_bytes())
    case.receiver_key_path.write_bytes(other.receiver_key_path.read_bytes())
    assert outcome(case) == expected_outcome("R3")
