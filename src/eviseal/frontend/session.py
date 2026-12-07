"""Sign-in, cases, evidence, requests, downloads, exports and the custody log, from the backend.

These functions call ``eviseal.client`` and turn its errors into the sentences
the screens show. They never import Streamlit, so tests drive them with a mock
transport.

None of the messages repeats what the backend or the network said, because a
raw error can carry the backend's internal address or a stack frame. Each
message tells the person what they can do next.

Owner: Adel Alrashdi (@adel14saad), task ADL-5
Design: A4 view 13, UI kit AGENTS.md section 5 (Wording), docs/security.md
"""

import re
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from eviseal.client.api_client import ApiError, BackendUnavailableError, EvisealClient
from eviseal.contracts.api import (
    ACQUISITION_DETAILS_MAX_LENGTH,
    MAX_EXPORT_ITEMS,
    REQUEST_NOTE_MAX_LENGTH,
    CaseSummary,
    CustodyLogResponse,
    ExportItemCreate,
    ExportResponse,
    IntakeResponse,
    ItemRequestView,
    ItemVersionDetail,
    ItemVersionView,
    RecipientSummary,
    SessionResponse,
    UploadTokenResponse,
)
from eviseal.core.errors import EvisealError
from eviseal.core.records import Checkpoint, GrantAction

# The sign-in request refuses longer values (contracts.api.LoginRequest), so the
# form stops people typing more.
MAX_USERNAME_LENGTH: Final = 128
MAX_PASSWORD_LENGTH: Final = 256

MISSING_CREDENTIALS: Final = "Enter your username and password."
WRONG_CREDENTIALS: Final = "That username and password don't match. Check both and try again."
SIGN_IN_FAILED: Final = (
    "eviSeal could not sign you in. Try again, and if it keeps happening, "
    "tell your case administrator."
)
BACKEND_DOWN: Final = (
    "eviSeal cannot reach its server right now. Try again in a minute, and if it "
    "keeps happening, tell your case administrator."
)
SESSION_ENDED: Final = "Your session has ended. Sign in again to carry on."
CASES_FAILED: Final = (
    "eviSeal could not load your cases. Try again, and if it keeps happening, "
    "tell your case administrator."
)
ITEMS_REFUSED: Final = (
    "You no longer have access to this case's evidence list. Open Cases to see the "
    "cases assigned to you."
)
ITEMS_FAILED: Final = (
    "eviSeal could not load this case's evidence. Try again, and if it keeps happening, "
    "tell your case administrator."
)

ITEM_NOT_FOUND: Final = (
    "That item version is no longer in this case. Open Evidence to see the list."
)
ITEM_FAILED: Final = (
    "eviSeal could not load this item. Try again, and if it keeps happening, tell your case "
    "administrator."
)
REQUEST_NEEDS_REASON: Final = "Give a reason so the team lead knows why you need it."
REFUSAL_NEEDS_REASON: Final = "Give a reason so the requester knows what to change."
WITHDRAWAL_NEEDS_REASON: Final = "Give a reason so the requester knows why the approval ended."
TEXT_TOO_LONG: Final = f"Keep it to {REQUEST_NOTE_MAX_LENGTH} characters or fewer."
TEXT_REFUSED: Final = (
    "eviSeal could not accept that text. Remove any special or control characters and try again."
)
REQUEST_PENDING: Final = (
    "You already asked for this, and the request is waiting for a team lead. "
    "Open Requests to see it."
)
ITEM_GONE: Final = "That item version is no longer in this case. Nothing was requested."
REQUEST_REFUSED: Final = (
    "eviSeal refused the request because you are no longer an investigator or team lead "
    "on this case. Nothing was released, and the attempt was logged."
)
REQUEST_FAILED: Final = (
    "eviSeal could not send your request. Try again, and if it keeps happening, "
    "tell your case administrator."
)
REQUESTS_REFUSED: Final = (
    "You no longer have access to this case's requests. Open Cases to see the cases "
    "assigned to you."
)
REQUESTS_FAILED: Final = (
    "eviSeal could not load this case's requests. Try again, and if it keeps happening, "
    "tell your case administrator."
)
DECISION_REFUSED: Final = (
    "eviSeal refused the decision because only another team lead on this case can make it. "
    "Nothing was released, and the attempt was logged."
)
DECISION_CONFLICT: Final = (
    "This request can't take that decision any more. Someone else may have decided it, or "
    "the requester may have left the case, in which case it can only be refused. "
    "The list now shows where it stands."
)
DECISION_FAILED: Final = (
    "eviSeal could not record your decision. Try again, and if it keeps happening, "
    "tell your case administrator."
)
WITHDRAWAL_REFUSED: Final = (
    "eviSeal refused to withdraw the approval because you are no longer a team lead on "
    "this case. The attempt was logged."
)
WITHDRAWAL_CONFLICT: Final = "This approval was already withdrawn. The list now shows it."
WITHDRAWAL_FAILED: Final = (
    "eviSeal could not withdraw the approval. Try again, and if it keeps happening, "
    "tell your case administrator."
)

RECIPIENTS_FAILED: Final = (
    "eviSeal could not load the receiving teams for this case. Try again, and if it keeps "
    "happening, tell your case administrator."
)
EXPORT_NEEDS_ITEMS: Final = "Choose at least one item to export."
EXPORT_TOO_MANY: Final = f"Export {MAX_EXPORT_ITEMS} items or fewer at a time."
EXPORT_NEEDS_RECIPIENT: Final = "Choose the receiving team."
EXPORT_REFUSED: Final = (
    "eviSeal refused the export. An approval may have been withdrawn, or the receiving team "
    "may not be allowed to read the full case log. No ZIP was built, and the attempt was logged."
)
EXPORT_CONFLICT: Final = (
    "eviSeal could not finish the export because the case changed while it ran. "
    "No ZIP was released. Check your approvals, then try again."
)
EXPORT_GONE: Final = "The case or the receiving team is no longer available. No ZIP was built."
EXPORT_INVALID: Final = (
    "eviSeal could not accept that list of items. Choose each item once and try again."
)
EXPORT_FAILED: Final = (
    "eviSeal could not build the export. No ZIP was released. Try again, and if it keeps "
    "happening, tell your case administrator."
)

LOG_REFUSED: Final = (
    "You no longer have access to this case's custody log. Open Cases to see the cases "
    "assigned to you."
)
LOG_FAILED: Final = (
    "eviSeal could not load the custody log. Try again, and if it keeps happening, "
    "tell your case administrator."
)
CHECKPOINT_REFUSED: Final = (
    "eviSeal refused to issue a checkpoint because only a team lead on this case can. "
    "Nothing was signed."
)
CHECKPOINT_FAILED: Final = (
    "eviSeal could not issue a checkpoint. Nothing was signed. Try again, and if it keeps "
    "happening, tell your case administrator."
)
UPLOAD_REFUSED: Final = (
    "Only a seizing officer on this case can upload evidence to it. Nothing was uploaded."
)
UPLOAD_NOT_READY: Final = (
    "eviSeal could not get the upload ready. Try again, and if it keeps happening, tell your "
    "case administrator."
)
SHA256_MALFORMED: Final = (
    "A SHA-256 is 64 characters, each 0 to 9 or a to f. Fix it or clear it to choose the file."
)
DETAILS_TOO_LONG: Final = (
    f"Keep the acquisition details to {ACQUISITION_DETAILS_MAX_LENGTH} bytes or fewer. "
    "Letters outside English take two bytes or more."
)
DOWNLOAD_MAX_BYTES: Final = 1024**3
"""The largest working copy the browser download takes. Streamlit holds the
whole copy in the frontend server's memory while it sends it (agreed on #19)."""
DOWNLOAD_NOT_APPROVED: Final = "Only an approved download request gives you a copy."
DOWNLOAD_TOO_LARGE: Final = (
    "This copy is over 1 GiB, too large to download through the browser. Nothing was released."
)
DOWNLOAD_SIZE_UNKNOWN: Final = (
    "The size of this item couldn't be read, so nothing was released. Try again in a moment."
)
DOWNLOAD_REFUSED: Final = (
    "The download was refused, so nothing was released, and the attempt was logged. "
    "The approval may have been withdrawn or have lapsed. Check Requests."
)
DOWNLOAD_GONE: Final = "That item version is no longer in this case. Nothing was released."
DOWNLOAD_FAILED: Final = (
    "The copy couldn't be downloaded, or it didn't match its intake certificate, so it was "
    "deleted. Try again, and if this keeps happening, tell your case administrator."
)
REGISTER_NEEDS_UPLOAD: Final = "Upload the file first."
REGISTER_REFUSED: Final = (
    "eviSeal refused to register the evidence because only a seizing officer on this case "
    "can. Nothing was registered, and the attempt was logged."
)
REGISTER_GONE: Final = (
    "The upload is no longer there. It may have expired or been cancelled. Choose the file "
    "again to upload it."
)
REGISTER_CONFLICT: Final = (
    "This upload is still receiving bytes or was already registered. Check the Evidence list "
    "before you try again."
)
REGISTER_MISMATCH: Final = (
    "Not registered: the file eviSeal stored is not the one described. If you entered a "
    "SHA-256, it is different from the one eviSeal computed. Check that you uploaded the "
    "right file, cancel this upload, and choose the file again. This attempt is in the log."
)
REGISTER_FAILED: Final = (
    "eviSeal could not register the evidence. Nothing was registered. Try again, and if it "
    "keeps happening, tell your case administrator."
)
# What a declared SHA-256 must look like (docs/uploads.md, Upload-Metadata keys).
_SHA256: Final = re.compile(r"[0-9a-f]{64}")


class FrontendError(Exception):
    """A problem to show on screen, with the sentence to show.

    Attributes:
        message: Text safe to show the person. It holds no API or network detail.
        session_ended: True if the person has to sign in again.
    """

    def __init__(self, message: str, *, session_ended: bool = False) -> None:
        """Keep the message and whether the session is over."""
        super().__init__(message)
        self.message = message
        self.session_ended = session_ended


def sign_in(client: EvisealClient, username: str, password: str) -> SessionResponse:
    """Sign in and return the new session.

    The username is trimmed of surrounding spaces; the password is sent as
    typed. ``client`` uses the new session for later requests.

    Raises:
        FrontendError: If a field is empty or too long, the backend refuses
            the details or the backend cannot be reached.
    """
    username = username.strip()
    if not username or not password:
        raise FrontendError(MISSING_CREDENTIALS)
    if len(username) > MAX_USERNAME_LENGTH or len(password) > MAX_PASSWORD_LENGTH:
        # The backend would refuse these anyway; this keeps them off the wire.
        raise FrontendError(WRONG_CREDENTIALS)
    try:
        return client.login(username, password)
    except BackendUnavailableError as exc:
        raise FrontendError(BACKEND_DOWN) from exc
    except ApiError as exc:
        if exc.status_code == 401:
            raise FrontendError(WRONG_CREDENTIALS) from exc
        raise FrontendError(SIGN_IN_FAILED) from exc


def sign_out(client: EvisealClient) -> None:
    """End the session on the backend, if it can still be reached.

    The frontend forgets the token whatever happens here, so a failure is
    not reported: the session expires on the backend by itself.
    """
    with suppress(EvisealError):
        client.logout()


def assigned_cases(client: EvisealClient) -> list[CaseSummary]:
    """Return the cases assigned to the signed-in person, sorted by title then ID.

    Raises:
        FrontendError: With ``session_ended`` set if the backend no longer
            accepts the session, otherwise if the list could not be loaded.
    """
    try:
        cases = client.cases()
    except BackendUnavailableError as exc:
        raise FrontendError(BACKEND_DOWN) from exc
    except ApiError as exc:
        if exc.status_code == 401:
            raise FrontendError(SESSION_ENDED, session_ended=True) from exc
        raise FrontendError(CASES_FAILED) from exc
    return sorted(cases, key=lambda case: (case.title.casefold(), case.case_id))


def case_items(client: EvisealClient, case_id: str) -> list[ItemVersionView]:
    """Return the case's stored item versions, oldest intake first.

    Raises:
        FrontendError: With ``session_ended`` set if the backend no longer
            accepts the session, otherwise if the list could not be loaded or
            the person may no longer see it.
    """
    try:
        return client.items(case_id)
    except BackendUnavailableError as exc:
        raise FrontendError(BACKEND_DOWN) from exc
    except ApiError as exc:
        if exc.status_code == 401:
            raise FrontendError(SESSION_ENDED, session_ended=True) from exc
        if exc.status_code == 403:
            raise FrontendError(ITEMS_REFUSED) from exc
        raise FrontendError(ITEMS_FAILED) from exc


def item_version(
    client: EvisealClient, case_id: str, item_id: str, version: int
) -> ItemVersionDetail:
    """Return one item version and its signed intake certificate.

    Raises:
        FrontendError: With ``session_ended`` set if the backend no longer
            accepts the session, otherwise if the item could not be loaded.
    """
    try:
        return client.item_version(case_id, item_id, version)
    except EvisealError as exc:
        raise _error_for(
            exc, refused=ITEMS_REFUSED, missing=ITEM_NOT_FOUND, failed=ITEM_FAILED
        ) from exc


def request_item(
    client: EvisealClient, item: ItemVersionView, action: GrantAction, reason: str
) -> ItemRequestView:
    """Ask a team lead for one action on one item version, with a reason.

    Raises:
        FrontendError: If the reason is empty or too long, or the backend
            refused or could not take the request.
    """
    text = _required_text(reason, REQUEST_NEEDS_REASON)
    try:
        return client.request_item(item.case_id, item.item_id, item.version, action, text)
    except EvisealError as exc:
        raise _error_for(
            exc,
            refused=REQUEST_REFUSED,
            conflict=REQUEST_PENDING,
            missing=ITEM_GONE,
            failed=REQUEST_FAILED,
        ) from exc


def case_requests(client: EvisealClient, case_id: str, view: str) -> list[ItemRequestView]:
    """Return one request list of the case: "mine", "waiting" or "decided".

    Raises:
        FrontendError: With ``session_ended`` set if the backend no longer
            accepts the session, otherwise if the list could not be loaded or
            the person may no longer see it.
    """
    try:
        return client.requests(case_id, view)
    except EvisealError as exc:
        raise _error_for(exc, refused=REQUESTS_REFUSED, failed=REQUESTS_FAILED) from exc


def decide_request(
    client: EvisealClient, request: ItemRequestView, *, approve: bool, note: str
) -> ItemRequestView:
    """Approve or refuse a pending request and return it as decided.

    An approval's note is optional; a refusal needs a reason, which the
    requester sees.

    Raises:
        FrontendError: If a refusal has no reason, the note is too long, or
            the backend refused or could not record the decision.
    """
    text = note.strip()
    if approve:
        _check_length(text)
    else:
        text = _required_text(note, REFUSAL_NEEDS_REASON)
    try:
        return client.decide_request(
            request.case_id, request.request_id, approve=approve, note=text or None
        ).request
    except EvisealError as exc:
        raise _error_for(
            exc,
            refused=DECISION_REFUSED,
            conflict=DECISION_CONFLICT,
            missing=DECISION_CONFLICT,
            failed=DECISION_FAILED,
        ) from exc


def withdraw_approval(
    client: EvisealClient, request: ItemRequestView, reason: str
) -> ItemRequestView:
    """Withdraw the grant of an approved request, with a reason the requester sees.

    Raises:
        FrontendError: If the reason is empty or too long, the request has no
            grant, or the backend refused or could not withdraw it.
    """
    text = _required_text(reason, WITHDRAWAL_NEEDS_REASON)
    if request.approval_id is None:
        raise FrontendError(WITHDRAWAL_CONFLICT)
    try:
        return client.revoke_approval(request.case_id, request.approval_id, text)
    except EvisealError as exc:
        raise _error_for(
            exc,
            refused=WITHDRAWAL_REFUSED,
            conflict=WITHDRAWAL_CONFLICT,
            missing=WITHDRAWAL_CONFLICT,
            failed=WITHDRAWAL_FAILED,
        ) from exc


def export_approvals(client: EvisealClient, case_id: str) -> list[ItemRequestView]:
    """Return the person's own approved export requests in the case.

    Only these can go into an export: the backend checks that each item's
    grant is for export and names the exporter as its requester.

    Raises:
        FrontendError: As for case_requests.
    """
    return [
        request
        for request in case_requests(client, case_id, "mine")
        if request.status == "approved"
        and request.action == GrantAction.EXPORT
        and request.approval_id is not None
    ]


def case_recipients(client: EvisealClient, case_id: str) -> list[RecipientSummary]:
    """Return the receiving teams named for the case, sorted by name.

    Raises:
        FrontendError: With ``session_ended`` set if the backend no longer
            accepts the session, otherwise if the list could not be loaded.
    """
    try:
        recipients = client.recipients(case_id)
    except EvisealError as exc:
        raise _error_for(exc, refused=REQUESTS_REFUSED, failed=RECIPIENTS_FAILED) from exc
    return sorted(
        recipients, key=lambda recipient: (recipient.name.casefold(), recipient.recipient_id)
    )


def export_items(
    client: EvisealClient,
    case_id: str,
    recipient: RecipientSummary | None,
    approvals: list[ItemRequestView],
) -> ExportResponse:
    """Export the approved item versions to ``recipient`` as one signed ZIP.

    Raises:
        FrontendError: If nothing or too much is chosen, no recipient is
            chosen, or the backend refused or could not build the export.
    """
    if not approvals:
        raise FrontendError(EXPORT_NEEDS_ITEMS)
    if len(approvals) > MAX_EXPORT_ITEMS:
        raise FrontendError(EXPORT_TOO_MANY)
    if recipient is None:
        raise FrontendError(EXPORT_NEEDS_RECIPIENT)
    items = [
        ExportItemCreate(item_id=request.item_id, version=request.version, approval_id=approval)
        for request in approvals
        if (approval := request.approval_id) is not None
    ]
    try:
        return client.export(case_id, recipient.recipient_id, items)
    except EvisealError as exc:
        raise _error_for(
            exc,
            refused=EXPORT_REFUSED,
            conflict=EXPORT_CONFLICT,
            missing=EXPORT_GONE,
            invalid=EXPORT_INVALID,
            failed=EXPORT_FAILED,
        ) from exc


@dataclass(frozen=True)
class ReleasedCopy:
    """A working copy the backend released, held in memory until the browser saves it."""

    data: bytes
    release_id: str
    sha256: str


def download_copy(
    client: EvisealClient, request: ItemRequestView, size: int | None
) -> ReleasedCopy:
    """Release a working copy under an approved download request and return its bytes.

    ``size`` is the item version's size from the evidence list. It is checked
    before anything is asked of the backend, so a copy the browser can't take
    is never released or logged. The client saves the copy in a temporary
    folder, checks its SHA-256 against the certificate, and the folder is
    deleted before this returns or raises, so no copy stays on disk.

    Raises:
        FrontendError: If the request is not an approved download, the copy
            is too large or of unknown size, or the backend refused it or
            the download failed.
    """
    approval_id = request.approval_id
    if request.action != GrantAction.DOWNLOAD or request.status != "approved" or not approval_id:
        raise FrontendError(DOWNLOAD_NOT_APPROVED)
    if size is None:
        raise FrontendError(DOWNLOAD_SIZE_UNKNOWN)
    if size > DOWNLOAD_MAX_BYTES:
        raise FrontendError(DOWNLOAD_TOO_LARGE)
    with tempfile.TemporaryDirectory(prefix="eviseal-copy-") as folder:
        # A fixed name: nothing from the request becomes part of the path.
        target = Path(folder) / "working-copy"
        try:
            copy = client.download_working_copy(
                request.case_id, request.item_id, request.version, approval_id, target
            )
        except EvisealError as exc:
            raise _error_for(
                exc,
                refused=DOWNLOAD_REFUSED,
                missing=DOWNLOAD_GONE,
                conflict=DOWNLOAD_REFUSED,
                invalid=DOWNLOAD_FAILED,
                failed=DOWNLOAD_FAILED,
            ) from exc
        # The certificate's size was checked above, and the client checked
        # the bytes against its SHA-256, so this read is bounded.
        if copy.size > DOWNLOAD_MAX_BYTES:
            raise FrontendError(DOWNLOAD_FAILED)
        return ReleasedCopy(copy.path.read_bytes(), copy.release_id, copy.sha256)


def custody_log(client: EvisealClient, case_id: str) -> CustodyLogResponse:
    """Return the case's whole signed custody log, its chain status and latest checkpoint.

    Raises:
        FrontendError: With ``session_ended`` set if the backend no longer
            accepts the session, otherwise if the log could not be loaded or
            the person may no longer see it.
    """
    try:
        return client.custody_log(case_id)
    except EvisealError as exc:
        raise _error_for(exc, refused=LOG_REFUSED, missing=LOG_REFUSED, failed=LOG_FAILED) from exc


def issue_checkpoint(client: EvisealClient, case_id: str) -> Checkpoint:
    """Have the backend sign a checkpoint for the log's newest entry (team leads only).

    Raises:
        FrontendError: If the backend refused or could not sign one.
    """
    try:
        return client.issue_checkpoint(case_id)
    except EvisealError as exc:
        raise _error_for(exc, refused=CHECKPOINT_REFUSED, failed=CHECKPOINT_FAILED) from exc


def backend_version(client: EvisealClient) -> str | None:
    """Return the backend's version, or None if it does not answer."""
    try:
        return client.health().version
    except EvisealError:
        return None


def upload_token(client: EvisealClient, case_id: str) -> UploadTokenResponse:
    """Ask for a token that lets the browser upload to this case, and nothing else.

    The browser's upload component gets this token. The session token stays
    on the frontend server (docs/security.md).

    Raises:
        FrontendError: With ``session_ended`` set if the backend no longer
            accepts the session, otherwise if no token was issued.
    """
    try:
        return client.issue_upload_token(case_id)
    except EvisealError as exc:
        raise _error_for(exc, refused=UPLOAD_REFUSED, failed=UPLOAD_NOT_READY) from exc


def declared_sha256(text: str) -> str | None:
    """Return the SHA-256 the officer typed, in lower case, or None if the field is empty.

    Raises:
        FrontendError: If it is not 64 hex characters.
    """
    text = text.strip().lower()
    if not text:
        return None
    if not _SHA256.fullmatch(text):
        raise FrontendError(SHA256_MALFORMED)
    return text


def register_upload(
    client: EvisealClient, case_id: str, upload_id: str | None, details: str
) -> IntakeResponse:
    """Register a finished upload as a new item and return its signed intake certificate.

    Raises:
        FrontendError: If there is no finished upload, the details are too
            long, or the backend refused or could not register it.
    """
    if upload_id is None:
        raise FrontendError(REGISTER_NEEDS_UPLOAD)
    text = details.strip()
    # The backend counts bytes, so Arabic text reaches the limit sooner.
    if len(text.encode("utf-8")) > ACQUISITION_DETAILS_MAX_LENGTH:
        raise FrontendError(DETAILS_TOO_LONG)
    try:
        return client.register_item(case_id, upload_id, text or None)
    except EvisealError as exc:
        raise _error_for(
            exc,
            refused=REGISTER_REFUSED,
            missing=REGISTER_GONE,
            conflict=REGISTER_CONFLICT,
            invalid=REGISTER_MISMATCH,
            failed=REGISTER_FAILED,
        ) from exc


def _required_text(text: str, missing: str) -> str:
    """Return ``text`` trimmed, refusing it with ``missing`` if empty or too long."""
    text = text.strip()
    if not text:
        raise FrontendError(missing)
    _check_length(text)
    return text


def _check_length(text: str) -> None:
    """Refuse a reason or note longer than the backend accepts."""
    if len(text) > REQUEST_NOTE_MAX_LENGTH:
        raise FrontendError(TEXT_TOO_LONG)


def _error_for(
    exc: EvisealError,
    *,
    refused: str,
    failed: str,
    conflict: str | None = None,
    missing: str | None = None,
    invalid: str = TEXT_REFUSED,
) -> FrontendError:
    """Turn a client error into the sentence for the screen.

    401 ends the session, 403 gives ``refused``, 409 ``conflict``, 404
    ``missing`` and 422 ``invalid`` (by default the text message). Anything
    else gives ``failed``.
    """
    if isinstance(exc, BackendUnavailableError):
        return FrontendError(BACKEND_DOWN)
    status = exc.status_code if isinstance(exc, ApiError) else None
    if status == 401:
        return FrontendError(SESSION_ENDED, session_ended=True)
    by_status = {403: refused, 409: conflict, 404: missing, 422: invalid}
    return FrontendError(by_status.get(status or 0) or failed)
