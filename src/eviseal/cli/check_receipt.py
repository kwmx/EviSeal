"""The eviseal check-receipt command: is this receipt valid for this ZIP and report?

    eviseal check-receipt <receipt> --zip <zip> --report <report>
                          --receiver-key <public key file>
                          [--case-id <id>] [--transfer-id <id>]

Anyone holding the receiving team's pinned public key can run it, offline and
long after the transfer. It hashes the ZIP exactly as given, reads the report
and receipt, and calls eviseal.core.receipt.verify_binding. A failed check
never changes the earlier transfer decision (A4 Appendix B.5).

Exit codes (eviseal.core.results.ExitCode):
    0  valid receipt
    4  invalid receipt, including a receipt file that is not a valid receipt
    2  a file is missing, unreadable or too large, or the report or key file
       is malformed, so the receipt could not be checked at all

Owner: Faisal Alhisan (@kwmx), task FAI-9
Design: A4 section 3.5, view 09, Appendix B.5 (R0 to R3)
"""

from pathlib import Path
from typing import Final

from eviseal.core import codec
from eviseal.core.errors import KeyMaterialError, RecordFormatError, UnsafeInputError
from eviseal.core.files import read_limited
from eviseal.core.keys import KeyRole, load_verification_key
from eviseal.core.receipt import verify_binding
from eviseal.core.records import Receipt, VerificationReport
from eviseal.core.results import CheckStatus, ExitCode

# A receipt is a few hundred bytes. A report holds one line per check, so even
# a long one stays far below this cap.
MAX_RECORD_FILE_BYTES: Final = 1024 * 1024


def run_check_receipt(
    receipt_path: Path,
    *,
    zip_path: Path,
    report_path: Path,
    receiver_key_path: Path,
    case_id: str | None = None,
    transfer_id: str | None = None,
) -> ExitCode:
    """Check the receipt, print the result and return the exit code.

    Raises:
        UnsafeInputError: If an input is missing, unreadable, too large or
            malformed in a way that stops the check (exit code 2).
    """
    try:
        receiver_key = load_verification_key(receiver_key_path, frozenset({KeyRole.RECEIVER}))
    except KeyMaterialError as exc:
        raise UnsafeInputError(str(exc)) from exc
    report_bytes = read_limited(report_path, MAX_RECORD_FILE_BYTES)
    try:
        report = codec.parse_record(report_bytes, VerificationReport)
    except RecordFormatError as exc:
        raise UnsafeInputError(f"{report_path} is not a verification report: {exc}") from exc
    receipt_bytes = read_limited(receipt_path, MAX_RECORD_FILE_BYTES)
    if not zip_path.is_file():
        raise UnsafeInputError(f"Could not read {zip_path}.")
    try:
        receipt = codec.parse_record(receipt_bytes, Receipt)
    except RecordFormatError as exc:
        # A tampered field can break the format; that is an invalid receipt, not bad input.
        print(f"Invalid receipt: {receipt_path} is not a valid receipt. {exc}")
        return ExitCode.REJECT

    # Hash the ZIP last: it can be many GiB, and the cheaper checks above may
    # already have settled the answer.
    try:
        with zip_path.open("rb") as archive:
            archive_sha256, archive_length = codec.digest_stream(archive)
    except OSError as exc:
        raise UnsafeInputError(f"Could not read {zip_path}.") from exc

    result = verify_binding(
        receipt,
        archive_sha256=archive_sha256,
        archive_length=archive_length,
        report=report,
        keys={receiver_key.key_id: receiver_key},
        case_id=case_id,
        transfer_id=transfer_id,
    )
    if result.status is CheckStatus.VERIFIED:
        print(f"Valid receipt: {result.message}")
        return ExitCode.ACCEPT
    print(f"Invalid receipt ({result.reason}): {result.message}")
    return ExitCode.REJECT
