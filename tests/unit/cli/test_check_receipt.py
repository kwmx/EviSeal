"""Tests for eviseal check-receipt: exit codes, output and input handling.

The four A4 receipt scenarios live in tests/scenarios/test_receipts.py; these
tests cover the command's own behaviour around them.

Owner: Faisal Alhisan (@kwmx), task FAI-9
Design: A4 Appendix B.5, src/eviseal/cli/check_receipt.py (exit codes)
"""

from pathlib import Path

import pytest

from eviseal.cli.main import main
from eviseal.core import codec
from eviseal.core.results import ExitCode
from support.receipts import CASE_ID, TRANSFER_ID, ReceiptCase, write_receipt_case


@pytest.fixture
def case(tmp_path: Path) -> ReceiptCase:
    return write_receipt_case(tmp_path)


def test_valid_receipt_exits_0_and_says_so(
    case: ReceiptCase, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(case.cli_args()) == ExitCode.ACCEPT
    assert capsys.readouterr().out.startswith("Valid receipt: Receipt receipt-001")


def test_invalid_receipt_exits_4_with_the_reason(
    case: ReceiptCase, capsys: pytest.CaptureFixture[str]
) -> None:
    case.zip_path.write_bytes(b"different archive")
    assert main(case.cli_args()) == ExitCode.REJECT
    assert "Invalid receipt (archive_mismatch)" in capsys.readouterr().out


def test_expected_case_and_transfer_are_checked(case: ReceiptCase) -> None:
    assert main(case.cli_args("--case-id", CASE_ID, "--transfer-id", TRANSFER_ID)) == 0
    assert main(case.cli_args("--case-id", "case-002")) == ExitCode.REJECT
    assert main(case.cli_args("--transfer-id", "transfer-002")) == ExitCode.REJECT


@pytest.mark.parametrize(
    "content",
    [b"not json", b"{}", b'{"type": "eviseal.receipt"}'],
)
def test_receipt_file_that_is_not_a_receipt_is_invalid(
    case: ReceiptCase, capsys: pytest.CaptureFixture[str], content: bytes
) -> None:
    case.receipt_path.write_bytes(content)
    assert main(case.cli_args()) == ExitCode.REJECT
    assert "is not a valid receipt" in capsys.readouterr().out


@pytest.mark.parametrize(
    "missing", ["receipt_path", "zip_path", "report_path", "receiver_key_path"]
)
def test_missing_input_exits_2(case: ReceiptCase, missing: str) -> None:
    getattr(case, missing).unlink()
    assert main(case.cli_args()) == ExitCode.INPUT_ERROR


def test_oversized_receipt_exits_2(case: ReceiptCase, capsys: pytest.CaptureFixture[str]) -> None:
    case.receipt_path.write_bytes(b" " * (1024 * 1024 + 1))
    assert main(case.cli_args()) == ExitCode.INPUT_ERROR
    assert "limit" in capsys.readouterr().err


def test_malformed_report_exits_2(case: ReceiptCase, capsys: pytest.CaptureFixture[str]) -> None:
    case.report_path.write_bytes(codec.canonicalize(case.receipt))
    assert main(case.cli_args()) == ExitCode.INPUT_ERROR
    assert "is not a verification report" in capsys.readouterr().err


def test_malformed_key_file_exits_2(case: ReceiptCase) -> None:
    case.receiver_key_path.write_text("{}")
    assert main(case.cli_args()) == ExitCode.INPUT_ERROR
