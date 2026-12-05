"""Build the files eviseal check-receipt reads: a ZIP, a report, a receipt and a key.

write_receipt_case writes one valid case (R0) to a folder. Receipt scenarios
and CLI tests then change one file, so each test differs from R0 in exactly
one way. The receiver key is generated fresh and kept in memory; only its
public half is written, as the receiving team would publish it.

The ZIP here is plain bytes: check-receipt only hashes it. Once the N1 helper
(tests/support/transfers.py, task FAI-7) is on main, receipt tests can sign
over a real N1 ZIP instead.

Owner: Faisal Alhisan (@kwmx), task FAI-9
Design: A4 Appendix B.5, docs/testing.md
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Final

from eviseal.core import codec
from eviseal.core.keys import KeyRole, SigningKey, generate_signing_key, save_public_key
from eviseal.core.receipt import report_digest, sign_receipt
from eviseal.core.records import Receipt, VerificationReport
from eviseal.core.results import CheckResult, Decision

CASE_ID: Final = "case-001"
TRANSFER_ID: Final = "transfer-001"
RECEIVER_ID: Final = "receiving-team"
ARCHIVE_BYTES: Final = b"PK\x05\x06" + bytes(18)  # an empty ZIP: only the end record


@dataclass(frozen=True)
class ReceiptCase:
    """Paths of the four inputs, and the records and key behind them."""

    folder: Path
    receipt_path: Path
    zip_path: Path
    report_path: Path
    receiver_key_path: Path
    key: SigningKey
    report: VerificationReport
    receipt: Receipt

    def cli_args(self, *extra: str) -> list[str]:
        """The eviseal check-receipt command line for these files."""
        return [
            "check-receipt",
            str(self.receipt_path),
            "--zip",
            str(self.zip_path),
            "--report",
            str(self.report_path),
            "--receiver-key",
            str(self.receiver_key_path),
            *extra,
        ]

    def write_receipt(self, receipt: Receipt) -> None:
        """Replace the receipt file with ``receipt``."""
        self.receipt_path.write_bytes(codec.canonicalize(receipt))


def build_report(archive: bytes, decision: Decision = Decision.ACCEPT) -> VerificationReport:
    """A finished report for ``archive``, with its report_sha256 filled in."""
    report = VerificationReport(
        archive_sha256=codec.digest_bytes(archive),
        archive_length=len(archive),
        policy_version="policy-1",
        roster_version="roster-1",
        checkpoint_sha256=None,
        checks=[CheckResult.verified("package_root", "The package root matches.")],
        inapplicable_checks=[],
        decision=decision,
        reasons=[],
    )
    return report.model_copy(update={"report_sha256": report_digest(report)})


def write_receipt_case(folder: Path, *, archive: bytes = ARCHIVE_BYTES) -> ReceiptCase:
    """Write a valid receipt case (R0) into ``folder`` and return it."""
    folder.mkdir(parents=True, exist_ok=True)
    key = generate_signing_key("receiver-test", KeyRole.RECEIVER)
    report = build_report(archive)
    receipt = sign_receipt(
        report,
        receipt_id="receipt-001",
        receiver_id=RECEIVER_ID,
        case_id=CASE_ID,
        transfer_id=TRANSFER_ID,
        time="2026-12-08T10:00:00Z",
        key=key,
    )
    case = ReceiptCase(
        folder=folder,
        receipt_path=folder / "receipt.json",
        zip_path=folder / "transfer.zip",
        report_path=folder / "report.json",
        receiver_key_path=folder / "receiver.pub.json",
        key=key,
        report=report,
        receipt=receipt,
    )
    case.zip_path.write_bytes(archive)
    case.report_path.write_bytes(codec.canonicalize(report))
    case.write_receipt(receipt)
    save_public_key(key, case.receiver_key_path)
    return case
