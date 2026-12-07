"""Typed client for the eviSeal backend HTTP API.

Each backend endpoint gets one method here that sends the request and returns the
matching model from eviseal.contracts.api. Callers never handle raw HTTP:
transport failures become BackendUnavailableError and error replies become
ApiError with the backend's error code and message.

Usage:
    with EvisealClient("http://127.0.0.1:8000") as client:
        session = client.login(username, password)
        cases = client.cases()

After login the client sends the session token as a bearer token on every
request; logout ends the session and forgets the token. The client never logs
the token or the password. A frontend that keeps the token between page loads
can pass it back in with ``token=`` when it creates the client.

upload_file sends a file with the tus resumable protocol (docs/uploads.md). It
asks the server how many bytes arrived before each chunk, so a dropped
connection costs at most one chunk. To resume after the program itself
restarts or gives up, save the upload ID that the on_created callback receives
and pass it back in as upload_id.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API)
"""

import base64
import hmac
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import BinaryIO, Final, Self
from urllib.parse import quote

import httpx
from pydantic import BaseModel, ValidationError

from eviseal.contracts.api import (
    API_PREFIX,
    CONTENT_SHA256_HEADER,
    RELEASE_ID_HEADER,
    TUS_VERSION,
    UPLOAD_ID_PATTERN,
    UPLOADS_PATH,
    CaseListResponse,
    CaseSummary,
    CustodyLogResponse,
    DecisionResponse,
    ErrorResponse,
    ExportItemCreate,
    ExportResponse,
    HealthResponse,
    IntakeResponse,
    ItemListResponse,
    ItemRequestListResponse,
    ItemRequestView,
    ItemVersionDetail,
    ItemVersionView,
    RecipientListResponse,
    RecipientSummary,
    SessionResponse,
    UploadTokenResponse,
    UserInfo,
)
from eviseal.core import codec
from eviseal.core.errors import EvisealError
from eviseal.core.records import Checkpoint

MIB: Final = 1024 * 1024
DEFAULT_CHUNK_BYTES: Final = 8 * MIB
# A chunk can take far longer than an ordinary request on a slow link.
UPLOAD_TIMEOUT_SECONDS: Final = 300.0
# Registering hashes and stores the file, then lists an image for up to a minute.
REGISTER_TIMEOUT_SECONDS: Final = 300.0
# Longest wait for each piece of a working-copy download.
DOWNLOAD_TIMEOUT_SECONDS: Final = 300.0
# The longest pause between upload retries; the pause doubles up to this.
MAX_RETRY_WAIT_SECONDS: Final = 30.0


class BackendUnavailableError(EvisealError):
    """The backend could not be reached or did not answer in time."""


class ApiError(EvisealError):
    """The backend answered with an error status.

    Attributes:
        status_code: HTTP status of the reply.
        error: Stable error code from the backend, such as "forbidden".
    """

    def __init__(self, status_code: int, error: str, message: str) -> None:
        """Keep the status and code for callers that branch on them."""
        super().__init__(message)
        self.status_code = status_code
        self.error = error


class UploadError(EvisealError):
    """An upload could not finish for a reason retrying will not fix.

    For example, the local file changed size, or the upload ID being resumed
    belongs to a file of a different length.
    """


class DownloadError(EvisealError):
    """A download could not be saved or did not match what the backend promised.

    Nothing is left at the destination when this is raised.
    """


@dataclass(frozen=True)
class DownloadedCopy:
    """A working copy saved by download_working_copy, after checking its SHA-256."""

    path: Path
    release_id: str
    size: int
    sha256: str


class EvisealClient:
    """Synchronous client for one backend base URL."""

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout_seconds: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """Open a connection pool to ``base_url``.

        Args:
            base_url: Backend address, for example the EVISEAL_API_URL setting.
            token: Session token from sign-in, or None before sign-in.
            timeout_seconds: Limit for each request. Uploads set their own.
            transport: Replacement transport for tests.
        """
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._http = httpx.Client(
            base_url=base_url, headers=headers, timeout=timeout_seconds, transport=transport
        )

    def __enter__(self) -> Self:
        """Return the client for use in a ``with`` block."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the connection pool when the ``with`` block ends."""
        self.close()

    def close(self) -> None:
        """Close the connection pool."""
        self._http.close()

    def health(self) -> HealthResponse:
        """Check that the backend is up. Needs no session."""
        return self._request("GET", "/health", HealthResponse)

    def login(self, username: str, password: str) -> SessionResponse:
        """Sign in and use the new session for every later request."""
        reply = self._request(
            "POST",
            f"{API_PREFIX}/sessions",
            SessionResponse,
            json={"username": username, "password": password},
        )
        self._http.headers["Authorization"] = f"Bearer {reply.token}"
        return reply

    def logout(self) -> None:
        """End the current session and forget its token."""
        try:
            self._send("DELETE", f"{API_PREFIX}/sessions/current")
        finally:
            self._http.headers.pop("Authorization", None)

    def me(self) -> UserInfo:
        """Return the signed-in user's account details."""
        return self._request("GET", f"{API_PREFIX}/me", UserInfo)

    def cases(self) -> list[CaseSummary]:
        """List the cases the signed-in user is assigned to."""
        return self._request("GET", f"{API_PREFIX}/cases", CaseListResponse).cases

    def custody_log(self, case_id: str, *, item_id: str | None = None) -> CustodyLogResponse:
        """Return a case's signed custody log, or only one item's entries.

        The signed entries are returned exactly as stored. To offer the log as
        a file, write ``package.encode_custody_log([e.entry for e in reply.entries])``.
        """
        return self._request(
            "GET",
            f"{self._case_path(case_id)}/custody",
            CustodyLogResponse,
            params={"item_id": item_id} if item_id is not None else None,
        )

    def issue_checkpoint(self, case_id: str) -> Checkpoint:
        """Have the backend sign a checkpoint for the case's current log tip.

        Only a team lead on the case may. Deliver the checkpoint apart from any
        ZIP; ``codec.canonicalize(checkpoint)`` gives the bytes to save.
        """
        return self._request("POST", f"{self._case_path(case_id)}/checkpoints", Checkpoint)

    def register_item(
        self, case_id: str, upload_id: str, acquisition_details: str | None = None
    ) -> IntakeResponse:
        """Register a finished upload as a new item and return its signed certificate.

        Call it once ``upload_file`` has sent every byte. ``acquisition_details``
        is recorded as the officer's statement; eviSeal does not check it.
        """
        return self._request(
            "POST",
            f"{self._case_path(case_id)}/items",
            IntakeResponse,
            json={"upload_id": upload_id, "acquisition_details": acquisition_details},
            timeout=REGISTER_TIMEOUT_SECONDS,
        )

    def item_version(self, case_id: str, item_id: str, version: int) -> ItemVersionDetail:
        """Return one item version and its signed intake certificate."""
        path = f"{self._case_path(case_id)}/items/{quote(item_id, safe='')}/versions/{int(version)}"
        return self._request("GET", path, ItemVersionDetail)

    def items(self, case_id: str) -> list[ItemVersionView]:
        """List the case's stored item versions, oldest intake first."""
        return self._request("GET", f"{self._case_path(case_id)}/items", ItemListResponse).items

    def request_item(
        self, case_id: str, item_id: str, version: int, action: str, reason: str
    ) -> ItemRequestView:
        """Ask for one action (access, download or export) on one item version.

        The request starts pending. A team lead of the case who did not make it
        approves or refuses it.
        """
        return self._request(
            "POST",
            f"{self._case_path(case_id)}/requests",
            ItemRequestView,
            json={"item_id": item_id, "version": version, "action": action, "reason": reason},
        )

    def requests(self, case_id: str, view: str = "mine") -> list[ItemRequestView]:
        """Return one request list: "mine", or "waiting" or "decided" for a team lead."""
        return self._request(
            "GET",
            f"{self._case_path(case_id)}/requests",
            ItemRequestListResponse,
            params={"view": view},
        ).requests

    def decide_request(
        self, case_id: str, request_id: str, *, approve: bool, note: str | None = None
    ) -> DecisionResponse:
        """Approve or refuse a pending request as a team lead of the case.

        Refusing needs a reason in ``note``. An approval's reply carries the
        signed grant.
        """
        return self._request(
            "POST",
            f"{self._case_path(case_id)}/requests/{quote(request_id, safe='')}/decision",
            DecisionResponse,
            json={"decision": "approve" if approve else "refuse", "note": note},
        )

    def revoke_approval(self, case_id: str, approval_id: str, reason: str) -> ItemRequestView:
        """Withdraw an approved grant as a team lead of the case, with a reason."""
        return self._request(
            "POST",
            f"{self._case_path(case_id)}/approvals/{quote(approval_id, safe='')}/revocation",
            ItemRequestView,
            json={"reason": reason},
        )

    def download_working_copy(
        self, case_id: str, item_id: str, version: int, approval_id: str, destination: Path
    ) -> DownloadedCopy:
        """Release a working copy under a download grant and save it at ``destination``.

        The backend checks the grant again and sends the copy with the SHA-256
        from the item's signed intake certificate. The saved file is hashed
        and compared with it. ``destination`` must not exist yet; nothing is
        ever overwritten, and nothing is left behind if the download fails.

        Raises:
            DownloadError: If ``destination`` exists or cannot be written, or
                the saved copy does not match the SHA-256 the backend sent.
            BackendUnavailableError: If the backend could not be reached.
            ApiError: If the backend refused the download.
        """
        path = (
            f"{self._case_path(case_id)}/items/{quote(item_id, safe='')}"
            f"/versions/{version}/download"
        )
        try:
            target = destination.open("xb")
        except FileExistsError as exc:
            raise DownloadError(f"{destination} already exists. Choose a new file name.") from exc
        except OSError as exc:
            raise DownloadError(f"Could not create {destination}.") from exc
        saved = False
        try:
            with target:
                release_id, expected = self._stream_into(path, {"approval_id": approval_id}, target)
            with destination.open("rb") as written:
                digest, size = codec.digest_stream(written)
            if not expected or not hmac.compare_digest(digest, expected):
                raise DownloadError(
                    "The downloaded copy does not match the SHA-256 the backend sent, "
                    "so it was deleted."
                )
            saved = True
            return DownloadedCopy(path=destination, release_id=release_id, size=size, sha256=digest)
        finally:
            if not saved:
                destination.unlink(missing_ok=True)

    def _stream_into(self, path: str, body: Mapping[str, str], target: BinaryIO) -> tuple[str, str]:
        """POST ``body`` and write the reply's bytes to ``target`` as they arrive.

        Returns the release ID and the promised SHA-256 from the reply headers.

        Raises:
            BackendUnavailableError: If the request could not be completed.
            ApiError: If the backend replied with an error status.
        """
        try:
            with self._http.stream(
                "POST", path, json=body, timeout=DOWNLOAD_TIMEOUT_SECONDS
            ) as response:
                if response.is_error:
                    response.read()
                    raise _api_error_from(response)
                for chunk in response.iter_bytes(DEFAULT_CHUNK_BYTES):
                    target.write(chunk)
                return (
                    response.headers.get(RELEASE_ID_HEADER, ""),
                    response.headers.get(CONTENT_SHA256_HEADER, ""),
                )
        except httpx.TransportError as exc:
            raise BackendUnavailableError(
                f"Could not reach the eviSeal backend at {self._http.base_url}."
            ) from exc

    def recipients(self, case_id: str) -> list[RecipientSummary]:
        """Return the receiving teams the case's exports may go to."""
        return self._request(
            "GET", f"{self._case_path(case_id)}/recipients", RecipientListResponse
        ).recipients

    def export(
        self, case_id: str, recipient_id: str, items: Sequence[ExportItemCreate]
    ) -> ExportResponse:
        """Export item versions to a named recipient as one signed ZIP.

        Each item needs the caller's own export grant. The reply names the
        transfer, the ZIP's SHA-256 and where it was placed, and carries the
        signed checkpoint to deliver apart from the ZIP.
        """
        return self._request(
            "POST",
            f"{self._case_path(case_id)}/exports",
            ExportResponse,
            json={
                "recipient_id": recipient_id,
                "items": [item.model_dump(mode="json") for item in items],
            },
            timeout=DOWNLOAD_TIMEOUT_SECONDS,
        )

    def issue_upload_token(self, case_id: str) -> UploadTokenResponse:
        """Get an upload token for the browser's upload component, for one case.

        Call this from the frontend server, signed in with the session. Give
        the browser only ``reply.token``, never the session token; it works on
        the upload routes for this case only and expires when unused.
        """
        return self._request(
            "POST", f"{self._case_path(case_id)}/upload-tokens", UploadTokenResponse
        )

    @staticmethod
    def _case_path(case_id: str) -> str:
        """Return a case's address. The ID is percent-encoded, so it cannot change the path."""
        return f"{API_PREFIX}/cases/{quote(case_id, safe='')}"

    def upload_file(
        self,
        path: Path,
        case_id: str,
        *,
        file_name: str | None = None,
        declared_sha256: str | None = None,
        upload_id: str | None = None,
        chunk_bytes: int = DEFAULT_CHUNK_BYTES,
        max_retries: int = 3,
        retry_wait_seconds: float = 1.0,
        on_created: Callable[[str], None] | None = None,
    ) -> str:
        """Upload a file in resumable chunks and return its upload ID.

        To survive a crash or a give-up, pass ``on_created`` and save the ID it
        receives. Call upload_file again with ``upload_id=`` set to that ID to
        carry on from the last confirmed byte, or cancel_upload to discard it.

        Args:
            path: The local file to send. It must not change during the upload.
            case_id: The case the evidence belongs to. The signed-in user must
                be a seizing officer on it.
            file_name: The name to record; defaults to the file's own name.
            declared_sha256: Optional SHA-256 (lowercase hex) for intake to check.
            upload_id: An earlier upload of the same file to resume.
            chunk_bytes: Bytes per request. Keep it at or under the server's
                EVISEAL_UPLOAD_CHUNK_MAX_BYTES.
            max_retries: Failed attempts allowed in a row before giving up. A
                chunk that gets through resets the count.
            retry_wait_seconds: Pause before the first retry. Each further
                retry in a row waits twice as long, up to 30 seconds, so a short
                network drop does not use up every retry at once.
            on_created: Called with the new upload ID as soon as the backend
                creates the upload, before any bytes are sent. Not called when
                ``upload_id`` is given. An exception it raises stops the upload
                and reaches the caller; the upload then stays open until it
                expires or is cancelled.

        Raises:
            BackendUnavailableError: If the backend stayed unreachable.
            ApiError: If the backend refused the upload.
            UploadError: If the file changed or does not match ``upload_id``.
            OSError: If the local file cannot be read.
        """
        if chunk_bytes <= 0 or max_retries < 0 or retry_wait_seconds < 0:
            raise ValueError(
                "chunk_bytes must be positive; max_retries and retry_wait_seconds not negative."
            )
        size = path.stat().st_size
        if upload_id is None:
            upload_id = self._create_upload(
                size,
                {
                    "case_id": case_id,
                    "filename": file_name if file_name is not None else path.name,
                    **({"sha256": declared_sha256} if declared_sha256 else {}),
                },
            )
            if on_created is not None:
                on_created(upload_id)
        elif not UPLOAD_ID_PATTERN.fullmatch(upload_id):
            raise UploadError("That is not an upload ID this backend issues.")

        failures = 0
        with path.open("rb") as source:
            while True:
                try:
                    offset = self._upload_offset(upload_id, size)
                    if offset == size:
                        return upload_id
                    source.seek(offset)
                    chunk = source.read(min(chunk_bytes, size - offset))
                    if not chunk:
                        raise UploadError("The file got shorter while it was being uploaded.")
                    self._send_chunk(upload_id, offset, chunk)
                    failures = 0
                except BackendUnavailableError:
                    failures += 1
                    if failures > max_retries:
                        raise
                    _wait_before_retry(retry_wait_seconds, failures)
                except ApiError as exc:
                    # 409: the server holds a different offset, for example after
                    # an earlier attempt landed but its reply was lost, or it is
                    # still writing that attempt. Wait, then ask again.
                    failures += 1
                    if exc.status_code != 409 or failures > max_retries:
                        raise
                    _wait_before_retry(retry_wait_seconds, failures)

    def cancel_upload(self, upload_id: str) -> None:
        """Cancel an upload and have the server delete its bytes."""
        self._send("DELETE", self._upload_path(upload_id), headers={"Tus-Resumable": TUS_VERSION})

    def _create_upload(self, size: int, metadata: Mapping[str, str]) -> str:
        """Open an upload session and return the ID from its Location header."""
        encoded = ",".join(
            f"{key} {base64.b64encode(value.encode('utf-8')).decode('ascii')}"
            for key, value in metadata.items()
        )
        response = self._send(
            "POST",
            UPLOADS_PATH,
            headers={
                "Tus-Resumable": TUS_VERSION,
                "Upload-Length": str(size),
                "Upload-Metadata": encoded,
            },
        )
        location = str(response.headers.get("Location", ""))
        upload_id = location.rstrip("/").rpartition("/")[2]
        if not UPLOAD_ID_PATTERN.fullmatch(upload_id):
            raise ApiError(
                response.status_code,
                "unexpected_response",
                "The backend did not return a usable upload address.",
            )
        return upload_id

    def _upload_offset(self, upload_id: str, size: int) -> int:
        """Ask how many bytes of the upload have arrived."""
        response = self._send(
            "HEAD", self._upload_path(upload_id), headers={"Tus-Resumable": TUS_VERSION}
        )
        offset = _header_int(response, "Upload-Offset")
        if _header_int(response, "Upload-Length") != size or offset > size:
            raise UploadError("The upload being resumed is for a file of a different size.")
        return offset

    def _send_chunk(self, upload_id: str, offset: int, chunk: bytes) -> None:
        """Send one chunk starting at ``offset``."""
        self._send(
            "PATCH",
            self._upload_path(upload_id),
            content=chunk,
            headers={
                "Tus-Resumable": TUS_VERSION,
                "Upload-Offset": str(offset),
                "Content-Type": "application/offset+octet-stream",
            },
            timeout=UPLOAD_TIMEOUT_SECONDS,
        )

    @staticmethod
    def _upload_path(upload_id: str) -> str:
        """Return the address of one upload, refusing IDs that could alter the path."""
        if not UPLOAD_ID_PATTERN.fullmatch(upload_id):
            raise UploadError("That is not an upload ID this backend issues.")
        return f"{UPLOADS_PATH}/{upload_id}"

    def _request[T: BaseModel](
        self,
        method: str,
        path: str,
        reply_model: type[T],
        *,
        json: object | None = None,
        params: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> T:
        """Send one request and return the reply parsed as ``reply_model``.

        Every endpoint method that expects a body goes through here, so all of
        them raise the same two error types and nothing else.

        Raises:
            BackendUnavailableError: If the request could not be completed.
            ApiError: If the backend replied with an error status, or with a
                body that does not match ``reply_model``.
        """
        response = self._send(method, path, json=json, params=params, timeout=timeout)
        try:
            return reply_model.model_validate_json(response.content)
        except ValidationError as exc:
            raise ApiError(
                response.status_code,
                "unexpected_response",
                "The backend sent a reply this client does not understand.",
            ) from exc

    def _send(
        self,
        method: str,
        path: str,
        *,
        json: object | None = None,
        content: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> httpx.Response:
        """Send one request and return the successful response.

        ``timeout`` replaces the client's default for this request only.

        Raises:
            BackendUnavailableError: If the request could not be completed.
            ApiError: If the backend replied with an error status.
        """
        try:
            response = self._http.request(
                method,
                path,
                json=json,
                content=content,
                headers=headers,
                params=params,
                timeout=timeout if timeout is not None else httpx.USE_CLIENT_DEFAULT,
            )
        except httpx.TransportError as exc:
            raise BackendUnavailableError(
                f"Could not reach the eviSeal backend at {self._http.base_url}."
            ) from exc
        if response.is_error:
            raise _api_error_from(response)
        return response


def _wait_before_retry(first_wait: float, failures: int) -> None:
    """Sleep before retry number ``failures``: first_wait, then doubling, capped."""
    time.sleep(min(first_wait * 2 ** (failures - 1), MAX_RETRY_WAIT_SECONDS))


def _header_int(response: httpx.Response, name: str) -> int:
    """Read a byte-count header from a tus reply."""
    value = str(response.headers.get(name, ""))
    if not (value.isascii() and value.isdigit()):
        raise ApiError(
            response.status_code,
            "unexpected_response",
            f"The backend's reply has no usable {name} header.",
        )
    return int(value)


def _api_error_from(response: httpx.Response) -> ApiError:
    """Turn an error reply into ApiError, even when its body is not ErrorResponse."""
    try:
        body = ErrorResponse.model_validate_json(response.content)
    except ValidationError:
        return ApiError(
            response.status_code,
            "unexpected_response",
            f"The backend returned status {response.status_code}.",
        )
    return ApiError(response.status_code, body.error, body.message)
