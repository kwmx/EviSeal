"""Detached receipts: binding a decision to the exact ZIP and report.

After the receiver decides, it signs a receipt with the receiving team's own key.
The receipt binds the ZIP's SHA-256 and length, the report's digest, the
decision, the reasons and the policy version (A4 view 09, +4). Anyone holding the
pinned receiver public key can later check that a receipt matches a given ZIP and
report (check_receipt, scenarios R0 to R3).

report_digest lives here because the receipt binding defines it. The receiver's
report module calls it rather than hashing the report a second way.

Owner: Faisal Alhisan (@kwmx), task FAI-9
Design: A4 section 3.5, views 03 and 09, docs/records.md (receipts)
"""

from eviseal.core.errors import NotBuiltError
from eviseal.core.keys import KeyRing, SigningKey
from eviseal.core.records import Receipt, VerificationReport
from eviseal.core.results import CheckResult


def report_digest(report: VerificationReport) -> str:
    """Return the SHA-256 of the canonical report without its report_sha256 field."""
    raise NotBuiltError("FAI-9", "receipt.report_digest")


def sign_receipt(
    report: VerificationReport,
    *,
    receipt_id: str,
    receiver_id: str,
    case_id: str | None,
    transfer_id: str | None,
    time: str,
    key: SigningKey,
) -> Receipt:
    """Build and sign the receipt for a finished report.

    ``case_id`` and ``transfer_id`` must be authenticated values or None.

    Raises:
        SigningError: If signing fails. The caller publishes nothing.
    """
    raise NotBuiltError("FAI-9", "receipt.sign_receipt")


def verify_binding(
    receipt: Receipt,
    *,
    archive_sha256: str,
    archive_length: int,
    report: VerificationReport,
    keys: KeyRing,
) -> CheckResult:
    """Check a receipt's signature and that it binds this ZIP and this report.

    Fails for a changed field (R1), a substituted receiver key (R2) or a receipt
    presented for another archive (R3).
    """
    raise NotBuiltError("FAI-9", "receipt.verify_binding")
