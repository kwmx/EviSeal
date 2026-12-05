"""Tests for report digests, receipt signing and the receipt binding check.

Owner: Faisal Alhisan (@kwmx), task FAI-9
Design: A4 section 3.5, Appendix B.5, docs/records.md (receiver records)
"""

import pytest

from eviseal.core import codec, receipt
from eviseal.core.errors import RecordFormatError, SigningError
from eviseal.core.keys import KeyRing, KeyRole, SigningKey, generate_signing_key
from eviseal.core.records import Receipt, VerificationReport
from eviseal.core.results import CheckStatus, Decision
from support.receipts import ARCHIVE_BYTES, CASE_ID, TRANSFER_ID, build_report

ARCHIVE_SHA256 = codec.digest_bytes(ARCHIVE_BYTES)


@pytest.fixture(scope="module")
def key() -> SigningKey:
    return generate_signing_key("receiver-test", KeyRole.RECEIVER)


@pytest.fixture
def report() -> VerificationReport:
    return build_report(ARCHIVE_BYTES)


def ring(key: SigningKey) -> KeyRing:
    return {key.key_id: key.verification_key()}


def signed(
    report: VerificationReport,
    key: SigningKey,
    *,
    case_id: str | None = CASE_ID,
    transfer_id: str | None = TRANSFER_ID,
) -> Receipt:
    return receipt.sign_receipt(
        report,
        receipt_id="receipt-001",
        receiver_id="receiving-team",
        case_id=case_id,
        transfer_id=transfer_id,
        time="2026-12-08T10:00:00Z",
        key=key,
    )


def check(
    candidate: Receipt,
    report: VerificationReport,
    key: SigningKey,
    *,
    archive: bytes = ARCHIVE_BYTES,
    **expected: str,
) -> tuple[CheckStatus, str]:
    result = receipt.verify_binding(
        candidate,
        archive_sha256=codec.digest_bytes(archive),
        archive_length=len(archive),
        report=report,
        keys=ring(key),
        **expected,  # type: ignore[arg-type]
    )
    return result.status, result.reason


# ---------------------------------------------------------------------------
# report_digest
# ---------------------------------------------------------------------------


def test_report_digest_leaves_out_only_report_sha256(report: VerificationReport) -> None:
    without = report.model_copy(update={"report_sha256": None})
    assert receipt.report_digest(report) == receipt.report_digest(without)
    assert receipt.report_digest(report) == codec.digest_bytes(
        codec.canonicalize(report, exclude={"report_sha256"})
    )
    # Every other field counts.
    changed = report.model_copy(update={"roster_version": "roster-2"})
    assert receipt.report_digest(changed) != receipt.report_digest(report)


# ---------------------------------------------------------------------------
# sign_receipt
# ---------------------------------------------------------------------------


def test_receipt_copies_the_report_and_names_its_digest(
    report: VerificationReport, key: SigningKey
) -> None:
    issued = signed(report, key)
    assert issued.signer_key_id == key.key_id
    assert (issued.archive_sha256, issued.archive_length) == (ARCHIVE_SHA256, len(ARCHIVE_BYTES))
    assert issued.report_sha256 == receipt.report_digest(report)
    assert (issued.decision, issued.reasons, issued.policy_version) == (
        report.decision,
        report.reasons,
        report.policy_version,
    )
    assert codec.verify_with_ring(issued, ring(key)).status is CheckStatus.VERIFIED


def test_unauthenticated_ids_stay_null(report: VerificationReport, key: SigningKey) -> None:
    issued = signed(report, key, case_id=None, transfer_id=None)
    assert (issued.case_id, issued.transfer_id) == (None, None)
    assert codec.canonicalize(issued).count(b'"case_id":null') == 1


def test_a_report_with_a_wrong_digest_is_not_signed(
    report: VerificationReport, key: SigningKey
) -> None:
    stale = report.model_copy(update={"decision": Decision.REJECT})
    with pytest.raises(RecordFormatError, match="does not match"):
        signed(stale, key)


def test_only_a_receiver_key_signs_receipts(report: VerificationReport) -> None:
    with pytest.raises(SigningError):
        signed(report, generate_signing_key("system-test", KeyRole.SYSTEM))


def test_bad_receipt_fields_are_a_format_error(report: VerificationReport, key: SigningKey) -> None:
    with pytest.raises(RecordFormatError, match="receipt_id"):
        receipt.sign_receipt(
            report,
            receipt_id="../receipt",
            receiver_id="receiving-team",
            case_id=None,
            transfer_id=None,
            time="2026-12-08T10:00:00Z",
            key=key,
        )


# ---------------------------------------------------------------------------
# verify_binding
# ---------------------------------------------------------------------------


def test_matching_receipt_is_verified(report: VerificationReport, key: SigningKey) -> None:
    assert check(signed(report, key), report, key) == (CheckStatus.VERIFIED, "ok")


def test_changed_receipt_field_fails_the_signature(
    report: VerificationReport, key: SigningKey
) -> None:
    changed = signed(report, key).model_copy(update={"decision": Decision.REJECT})
    assert check(changed, report, key) == (CheckStatus.FAILED, "T3")


def test_receipt_from_a_substituted_key_fails(report: VerificationReport, key: SigningKey) -> None:
    same_id = generate_signing_key(key.key_id, KeyRole.RECEIVER)
    assert check(signed(report, same_id), report, key) == (CheckStatus.FAILED, "T3")
    other_id = generate_signing_key("attacker", KeyRole.RECEIVER)
    # An unknown signer fails outright: only the pinned key may sign receipts.
    assert check(signed(report, other_id), report, key) == (CheckStatus.FAILED, "T4")


def test_unsigned_receipt_fails(report: VerificationReport, key: SigningKey) -> None:
    unsigned = signed(report, key).model_copy(update={"signature": None})
    assert check(unsigned, report, key) == (CheckStatus.FAILED, "unsigned")


def test_receipt_for_another_archive_fails(report: VerificationReport, key: SigningKey) -> None:
    assert check(signed(report, key), report, key, archive=b"another archive") == (
        CheckStatus.FAILED,
        "archive_mismatch",
    )


def test_receipt_for_another_report_fails(report: VerificationReport, key: SigningKey) -> None:
    issued = signed(report, key)
    other = build_report(ARCHIVE_BYTES, Decision.HOLD)
    assert check(issued, other, key) == (CheckStatus.FAILED, "report_mismatch")


def test_report_changed_after_hashing_fails(report: VerificationReport, key: SigningKey) -> None:
    issued = signed(report, key)
    edited = report.model_copy(update={"reasons": ["Added later."]})
    assert check(issued, edited, key) == (CheckStatus.FAILED, "report_altered")


def test_report_for_another_archive_fails(key: SigningKey) -> None:
    # A receipt and report that agree with each other, presented with the right
    # archive hash but a report that describes different bytes.
    other_report = build_report(b"other bytes")
    forged = signed(other_report, key).model_copy(
        update={"archive_sha256": ARCHIVE_SHA256, "archive_length": len(ARCHIVE_BYTES)}
    )
    resigned = codec.sign(forged, key)
    assert check(resigned, other_report, key) == (CheckStatus.FAILED, "report_archive_mismatch")


def test_receipt_that_disagrees_with_its_report_fails(
    report: VerificationReport, key: SigningKey
) -> None:
    forged = codec.sign(signed(report, key).model_copy(update={"decision": Decision.HOLD}), key)
    assert check(forged, report, key) == (CheckStatus.FAILED, "decision_mismatch")


def test_receipt_replayed_for_another_case_fails(
    report: VerificationReport, key: SigningKey
) -> None:
    issued = signed(report, key)
    assert check(issued, report, key, case_id=CASE_ID)[0] is CheckStatus.VERIFIED
    assert check(issued, report, key, case_id="case-002") == (CheckStatus.FAILED, "case_mismatch")
    assert check(issued, report, key, transfer_id="transfer-002") == (
        CheckStatus.FAILED,
        "transfer_mismatch",
    )
    # A receipt that could not authenticate its case never matches an expected one.
    anonymous = signed(report, key, case_id=None)
    assert check(anonymous, report, key, case_id=CASE_ID) == (CheckStatus.FAILED, "case_mismatch")


def test_failure_messages_stay_short_for_long_inputs(
    report: VerificationReport, key: SigningKey
) -> None:
    result = receipt.verify_binding(
        signed(report, key),
        archive_sha256=ARCHIVE_SHA256,
        archive_length=len(ARCHIVE_BYTES),
        report=report,
        keys=ring(key),
        case_id="x" * 5000,
    )
    assert result.reason == "case_mismatch"
    assert "x" * 50 not in result.message
