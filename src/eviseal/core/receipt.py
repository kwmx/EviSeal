"""Detached receipts: binding a decision to the exact ZIP and report.

After the receiver decides, it signs a receipt with the receiving team's own key.
The receipt binds the ZIP's SHA-256 and length, the report's digest, the
decision, the reasons and the policy version (A4 view 09, +4). Anyone holding the
pinned receiver public key can later check that a receipt matches a given ZIP and
report (verify_binding, scenarios R0 to R3).

report_digest lives here because the receipt binding defines it. The receiver's
report module calls it rather than hashing the report a second way.

A failed receipt check never changes the earlier transfer decision (A4
Appendix B.5). verify_binding only says whether this receipt can be trusted
for this ZIP and report.

Owner: Faisal Alhisan (@kwmx), task FAI-9
Design: A4 section 3.5, views 03 and 09, Appendix B.5, docs/records.md (receipts)
"""

from typing import Final

from pydantic import ValidationError

from eviseal.core import codec
from eviseal.core.errors import RecordFormatError
from eviseal.core.keys import KeyRing, SigningKey
from eviseal.core.records import Receipt, VerificationReport
from eviseal.core.results import CheckResult, CheckStatus

# Name of the check verify_binding reports.
RECEIPT_CHECK: Final = "receipt"
# The report field left out of its own digest.
REPORT_DIGEST_FIELD: Final = "report_sha256"
# Plain explanations for the reason codes codec.verify_with_ring returns.
SIGNATURE_PROBLEMS: Final = {
    "T3": "its signature does not match its contents under the pinned receiver key",
    "T4": "it was signed by a key other than the pinned receiver key",
    "T5": "its signing key is not trusted to sign receipts",
    "unsigned": "it carries no signature",
}


def report_digest(report: VerificationReport) -> str:
    """Return the SHA-256 of the canonical report without its report_sha256 field."""
    return codec.record_digest(report, exclude={REPORT_DIGEST_FIELD})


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

    The archive, decision, reasons and policy version are copied from the
    report, so the receipt cannot say something the report does not.
    ``case_id`` and ``transfer_id`` must be authenticated values or None.

    Raises:
        RecordFormatError: If the report's own report_sha256 is set but does not
            match its contents, or a receipt field breaks the record format.
        SigningError: If ``key`` is not a receiver key, or signing fails. The
            caller publishes nothing.
    """
    digest = report_digest(report)
    if report.report_sha256 is not None and report.report_sha256 != digest:
        raise RecordFormatError("The report's report_sha256 does not match its contents.")
    try:
        unsigned = Receipt(
            signer_key_id=key.key_id,
            receipt_id=receipt_id,
            receiver_id=receiver_id,
            time=time,
            case_id=case_id,
            transfer_id=transfer_id,
            archive_sha256=report.archive_sha256,
            archive_length=report.archive_length,
            report_sha256=digest,
            policy_version=report.policy_version,
            decision=report.decision,
            reasons=list(report.reasons),
        )
    except ValidationError as exc:
        raise RecordFormatError(codec.describe_validation_error(Receipt, exc)) from exc
    return codec.sign(unsigned, key)


def verify_binding(
    receipt: Receipt,
    *,
    archive_sha256: str,
    archive_length: int,
    report: VerificationReport,
    keys: KeyRing,
    case_id: str | None = None,
    transfer_id: str | None = None,
) -> CheckResult:
    """Check a receipt's signature and that it binds this ZIP and this report.

    ``keys`` holds the pinned receiver key. A receipt from any other key fails
    rather than staying inconclusive: nobody else may sign a receipt. Pass
    ``case_id`` or ``transfer_id`` to also require the receipt to name them, so
    a receipt cannot be replayed for another case (H5).

    Fails for a changed field (R1), a substituted receiver key (R2) or a receipt
    presented for another archive (R3). Returns the first problem found.
    """
    signature = codec.verify_with_ring(receipt, keys)
    if signature.status is not CheckStatus.VERIFIED:
        why = SIGNATURE_PROBLEMS.get(signature.reason, "its signature does not verify")
        return CheckResult.failed(
            RECEIPT_CHECK,
            signature.reason,
            f"The receipt cannot be trusted: {why}.",
        )

    digest = report_digest(report)
    for problem, reason, message in (
        (
            (receipt.archive_sha256, receipt.archive_length) != (archive_sha256, archive_length),
            "archive_mismatch",
            "The receipt names another archive than the one given.",
        ),
        (
            report.report_sha256 is not None and report.report_sha256 != digest,
            "report_altered",
            "The report was changed after its report_sha256 was computed.",
        ),
        (
            receipt.report_sha256 != digest,
            "report_mismatch",
            "The receipt names another report than the one given.",
        ),
        (
            (report.archive_sha256, report.archive_length) != (archive_sha256, archive_length),
            "report_archive_mismatch",
            "The report describes another archive than the one given.",
        ),
        (
            (receipt.decision, receipt.reasons, receipt.policy_version)
            != (report.decision, report.reasons, report.policy_version),
            "decision_mismatch",
            "The receipt's decision, reasons or policy version differ from the report.",
        ),
        (
            case_id is not None and receipt.case_id != case_id,
            "case_mismatch",
            "The receipt names another case than the one expected.",
        ),
        (
            transfer_id is not None and receipt.transfer_id != transfer_id,
            "transfer_mismatch",
            "The receipt names another transfer than the one expected.",
        ),
    ):
        if problem:
            return CheckResult.failed(RECEIPT_CHECK, reason, message)

    return CheckResult.verified(
        RECEIPT_CHECK,
        f"Receipt {receipt.receipt_id} is signed by receiver key {receipt.signer_key_id} "
        f"and binds this archive, this report and its {receipt.decision} decision.",
    )
