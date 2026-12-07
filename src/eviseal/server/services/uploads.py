"""Resumable upload sessions for large evidence files.

A seizing officer opens a session for one case, sends the file in chunks, and
can resume from the last confirmed byte after a break. Intake then claims the
finished upload (task ADL-2). docs/uploads.md is the protocol contract; the
HTTP layer is eviseal.server.api.routes.uploads.

Rules this module enforces:
    Only a seizing officer assigned to the case may open a session, and only the
    session's owner may send to it, check it or cancel it. Anyone else gets
    NotFoundError, so a session's existence is not revealed.
    A chunk must start exactly at the confirmed offset, fit within
    EVISEAL_UPLOAD_CHUNK_MAX_BYTES and not run past the declared length.
    A chunk is flushed to disk before its new offset is recorded, so a
    confirmed byte survives a restart.
    Bytes are staged under Settings.upload_dir in a file named after the
    random upload ID, never after the uploaded file's name.
    A new session is refused unless the disk keeps
    EVISEAL_UPLOAD_FREE_SPACE_MARGIN_BYTES free after every open upload
    finishes. Two sessions opened at the same instant can both pass; the
    margin absorbs that.
    Idle sessions expire after EVISEAL_UPLOAD_SESSION_TTL_SECONDS and their
    bytes are deleted. Each chunk restarts that clock in the database when it
    starts and again when it finishes, so cleanup run from another process
    never removes an upload with a chunk in progress.

One writer per upload: a process-wide registry refuses a second chunk for an
upload while one is being written. The pilot runs one backend process; the
offset check in the final UPDATE is the backstop if that ever changes.

Upload sessions are operational state, not evidence, so they write no custody
entries. The custody chain starts when intake registers the item.

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md, docs/security.md (uploads and evidence storage)
"""

import logging
import os
import re
import secrets
import shutil
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, BinaryIO, Final, cast

from sqlalchemy import CursorResult, delete, func, select, update
from sqlalchemy.orm import Session

from eviseal.contracts.api import UPLOAD_ID_PATTERN
from eviseal.core.clock import Clock
from eviseal.core.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    InsufficientStorageError,
    InvalidRequestError,
    NotFoundError,
    StorageError,
    TooLargeError,
)
from eviseal.core.files import write_new_file
from eviseal.core.records import IDENTIFIER_RULE, Role, is_identifier
from eviseal.server.config import Settings
from eviseal.server.db.models.identity import UploadToken, User, UserSession
from eviseal.server.db.models.uploads import UploadSession
from eviseal.server.db.session import Database
from eviseal.server.services.cases import roles_on_case
from eviseal.server.services.context import Actor, RequestContext
from eviseal.server.services.identity import token_hash

logger = logging.getLogger(__name__)

# token_urlsafe(24) gives 32 characters from A-Z, a-z, 0-9, '-' and '_'.
UPLOAD_ID_BYTES: Final = 24

# An upload token starts with this, so the upload routes can tell it from a
# session token. The rest is 32 random bytes, URL-safe. The prefix and the
# message below are not secrets.
UPLOAD_TOKEN_PREFIX: Final = "upl_"  # noqa: S105
UPLOAD_TOKEN_BYTES: Final = 32
MAX_UPLOAD_TOKEN_LENGTH: Final = 128
UPLOAD_TOKEN_INVALID_MESSAGE: Final = (
    "This upload token is unknown, expired or no longer valid. Ask the frontend for a new one."  # noqa: S105
)
FILE_NAME_MAX_LENGTH: Final = 255
SHA256_PATTERN: Final = re.compile(r"^[0-9a-f]{64}$")
NOT_FOUND_MESSAGE: Final = "No such upload."


class UploadStatus(StrEnum):
    """Where an upload is in its life. It only ever moves forward."""

    RECEIVING = "receiving"
    COMPLETE = "complete"
    CONSUMED = "consumed"


@dataclass(frozen=True)
class UploadView:
    """What a caller may know about an upload."""

    upload_id: str
    case_id: str
    file_name: str
    length: int
    received_bytes: int
    status: UploadStatus
    expires_at: datetime


@dataclass(frozen=True)
class CompletedUpload:
    """A finished upload handed to intake, which moves the staged file away."""

    upload_id: str
    case_id: str
    owner: str
    file_name: str
    length: int
    declared_sha256: str | None
    staged_path: Path


# ---------------------------------------------------------------------------
# Opening, checking and cancelling
# ---------------------------------------------------------------------------


def create_upload(
    db: Database,
    ctx: RequestContext,
    settings: Settings,
    *,
    case_id: str,
    file_name: str,
    length: int,
    declared_sha256: str | None,
) -> UploadView:
    """Open an upload session for a seizing officer on an assigned case.

    Raises:
        InvalidRequestError: If the case ID, file name, length or digest breaks a rule.
        TooLargeError: If the length is over EVISEAL_UPLOAD_MAX_BYTES.
        AuthorizationError: If the caller is not a seizing officer on the case.
        InsufficientStorageError: If accepting it could fill the disk.
    """
    if not is_identifier(case_id):
        raise InvalidRequestError(f"Case IDs use {IDENTIFIER_RULE}.")
    _check_file_name(file_name)
    if length < 0:
        raise InvalidRequestError("The upload length cannot be negative.")
    if length > settings.upload_max_bytes:
        raise TooLargeError(
            f"The file is larger than the {settings.upload_max_bytes}-byte upload limit."
        )
    if declared_sha256 is not None and not SHA256_PATTERN.fullmatch(declared_sha256):
        raise InvalidRequestError("A declared SHA-256 must be 64 lowercase hex characters.")

    now = ctx.clock.now()
    upload_dir = _ensure_upload_dir(settings)
    upload_id = secrets.token_urlsafe(UPLOAD_ID_BYTES)
    staged = staged_path(settings, upload_id)
    try:
        with db.scope() as session:
            _require_uploader(session, ctx, case_id)
            expired_files = _purge_expired(session, settings, now)
            _check_free_space(session, upload_dir, settings, length)
            write_new_file(staged, b"", mode=0o600)
            row = UploadSession(
                upload_id=upload_id,
                owner=ctx.actor.username,
                case_id=case_id,
                file_name=file_name,
                declared_sha256=declared_sha256,
                length=length,
                received_bytes=0,
                status=UploadStatus.COMPLETE if length == 0 else UploadStatus.RECEIVING,
                created_at=now,
                updated_at=now,
                expires_at=now + timedelta(seconds=settings.upload_session_ttl_seconds),
            )
            session.add(row)
            view = _view(row)
    except BaseException:
        # The row was rolled back, so a staging file made for it must go too.
        staged.unlink(missing_ok=True)
        raise
    # Expired files go only once their rows are deleted for good.
    _delete_staged_files(expired_files)
    logger.info("Upload %s opened by %s for case %s.", upload_id, ctx.actor.username, case_id)
    return view


@dataclass(frozen=True)
class IssuedUploadToken:
    """A new upload token. ``token`` is shown once and stored only as its hash."""

    token: str
    case_id: str
    expires_at: datetime


def is_upload_token(token: str) -> bool:
    """Say whether a bearer token is an upload token rather than a session token."""
    return token.startswith(UPLOAD_TOKEN_PREFIX)


def issue_upload_token(
    db: Database, settings: Settings, ctx: RequestContext, *, session_token: str, case_id: str
) -> IssuedUploadToken:
    """Issue an upload token for the caller and one case, tied to the caller's session.

    The frontend server asks for it with the session token and hands only the
    upload token to the browser's upload component (docs/uploads.md). The same
    rule as opening an upload applies: only a seizing officer on the case.

    Raises:
        InvalidRequestError: If the case ID is malformed.
        AuthorizationError: If the caller is not a seizing officer on the case,
            or the case does not exist.
    """
    if not is_identifier(case_id):
        raise InvalidRequestError(f"Case IDs use {IDENTIFIER_RULE}.")
    now = ctx.clock.now()
    token = UPLOAD_TOKEN_PREFIX + secrets.token_urlsafe(UPLOAD_TOKEN_BYTES)
    expires_at = now + timedelta(seconds=settings.upload_token_idle_seconds)
    with db.scope() as session:
        _require_uploader(session, ctx, case_id)
        # Drop this user's dead upload tokens so the table does not keep growing.
        session.execute(
            delete(UploadToken).where(
                UploadToken.username == ctx.actor.username, UploadToken.expires_at <= now
            )
        )
        session.add(
            UploadToken(
                token_hash=token_hash(token),
                session_hash=token_hash(session_token),
                username=ctx.actor.username,
                case_id=case_id,
                created_at=now,
                expires_at=expires_at,
            )
        )
    logger.info("Upload token issued to %s for case %s.", ctx.actor.username, case_id)
    return IssuedUploadToken(token=token, case_id=case_id, expires_at=expires_at)


def resolve_upload_token(
    db: Database, settings: Settings, clock: Clock, token: str
) -> RequestContext:
    """Turn an upload token into a request context limited to its case.

    The token must be live, its issuing session must still be live, and its
    user active. Each use extends it by EVISEAL_UPLOAD_TOKEN_IDLE_SECONDS, and
    so does each chunk that finishes (ChunkWriter.finish), so a slow chunk does
    not leave it expired. It never outlives the issuing session, so a long
    upload keeps working while an abandoned token soon stops. The context
    carries no admin rights.

    Raises:
        AuthenticationError: If the token is unknown or expired, its session
            ended, or its user is disabled.
    """
    if not is_upload_token(token) or len(token) > MAX_UPLOAD_TOKEN_LENGTH:
        raise AuthenticationError(UPLOAD_TOKEN_INVALID_MESSAGE)
    now = clock.now()
    with db.scope() as session:
        row = session.get(UploadToken, token_hash(token))
        if row is None or now >= row.expires_at:
            raise AuthenticationError(UPLOAD_TOKEN_INVALID_MESSAGE)
        issuing = session.get(UserSession, row.session_hash)
        if issuing is None or issuing.revoked_at is not None or now >= issuing.expires_at:
            raise AuthenticationError(UPLOAD_TOKEN_INVALID_MESSAGE)
        user = session.get(User, row.username)
        if user is None or not user.is_active:
            raise AuthenticationError(UPLOAD_TOKEN_INVALID_MESSAGE)
        _extend_upload_token(session, settings, row.token_hash, now)
        return RequestContext(
            actor=Actor(username=user.username, is_admin=False),
            clock=clock,
            upload_case_id=row.case_id,
            upload_token_hash=row.token_hash,
        )


def _extend_upload_token(session: Session, settings: Settings, hashed: str, now: datetime) -> None:
    """Keep an upload token alive for another idle period, never past its session.

    Does nothing if the token is gone or its issuing session has ended, and
    never shortens a token's life.
    """
    row = session.get(UploadToken, hashed)
    if row is None:
        return
    issuing = session.get(UserSession, row.session_hash)
    if issuing is None or issuing.revoked_at is not None or now >= issuing.expires_at:
        return
    extended = min(now + timedelta(seconds=settings.upload_token_idle_seconds), issuing.expires_at)
    row.expires_at = max(row.expires_at, extended)


def get_upload(db: Database, ctx: RequestContext, upload_id: str) -> UploadView:
    """Return the caller's own upload, for resuming.

    Raises:
        NotFoundError: If there is no such live upload owned by the caller.
    """
    with db.scope() as session:
        return _view(_owned_row(session, ctx, upload_id))


def cancel_upload(db: Database, ctx: RequestContext, settings: Settings, upload_id: str) -> None:
    """Delete the caller's unfinished or unclaimed upload and its staged bytes.

    Raises:
        NotFoundError: If there is no such upload, or intake already claimed it.
    """
    with db.scope() as session:
        row = _owned_row(session, ctx, upload_id)
        if row.status == UploadStatus.CONSUMED:
            raise NotFoundError(NOT_FOUND_MESSAGE)
        session.delete(row)
    staged_path(settings, upload_id).unlink(missing_ok=True)
    logger.info("Upload %s cancelled by %s.", upload_id, ctx.actor.username)


# ---------------------------------------------------------------------------
# Receiving chunks
# ---------------------------------------------------------------------------


class ChunkWriter:
    """Writes one chunk at a fixed offset. Made by open_chunk.

    Call ``write`` for each piece of the request body, then ``finish`` exactly
    once, even if writing failed or the client went away: ``finish`` keeps the
    bytes that arrived so the client can resume after them.
    """

    def __init__(
        self,
        upload_id: str,
        handle: BinaryIO,
        start: int,
        max_bytes: int,
        length: int,
        *,
        token_hash: str | None = None,
    ) -> None:
        """Hold an open staging file positioned at ``start``. Use open_chunk instead."""
        self.upload_id = upload_id
        # The upload token the chunk was sent with, if any, kept alive on finish.
        self._token_hash = token_hash
        self._handle = handle
        self._start = start
        self._max_bytes = max_bytes
        self._length = length
        self._written = 0
        self._finished = False

    def write(self, data: bytes) -> None:
        """Append ``data`` to the staging file.

        Raises:
            TooLargeError: If the chunk grows past what was declared for it.
        """
        if self._written + len(data) > self._max_bytes:
            raise TooLargeError("The chunk is longer than its declared Content-Length.")
        self._handle.write(data)
        self._written += len(data)

    def finish(self, db: Database, clock: Clock, settings: Settings) -> int:
        """Flush to disk, record the new offset and release the upload. Returns the offset.

        Raises:
            ConflictError: If the stored offset moved while this chunk was written.
            StorageError: If the bytes cannot be flushed to disk.
        """
        if self._finished:
            raise RuntimeError("finish was already called for this chunk.")
        self._finished = True
        try:
            try:
                self._handle.flush()
                os.fsync(self._handle.fileno())
            finally:
                self._handle.close()
            new_offset = self._start + self._written
            now = clock.now()
            with db.scope() as session:
                result = session.execute(
                    update(UploadSession)
                    .where(
                        UploadSession.upload_id == self.upload_id,
                        UploadSession.received_bytes == self._start,
                    )
                    .values(
                        received_bytes=new_offset,
                        status=(
                            UploadStatus.COMPLETE
                            if new_offset == self._length
                            else UploadStatus.RECEIVING
                        ),
                        updated_at=now,
                        expires_at=now + timedelta(seconds=settings.upload_session_ttl_seconds),
                    )
                    .execution_options(synchronize_session=False)
                )
                # An UPDATE returns a CursorResult, which reports matched rows.
                changed = cast(CursorResult[Any], result).rowcount
                if changed == 1 and self._token_hash is not None:
                    # The chunk may have taken longer than the idle time, but
                    # the upload was never idle: keep its token alive.
                    _extend_upload_token(session, settings, self._token_hash, now)
            if changed != 1:
                raise ConflictError("The upload offset changed while this chunk was written.")
            return new_offset
        finally:
            _release_writer(self.upload_id)


def open_chunk(
    db: Database,
    ctx: RequestContext,
    settings: Settings,
    upload_id: str,
    *,
    offset: int,
    content_length: int,
) -> ChunkWriter:
    """Check a chunk against the session and open the staging file at ``offset``.

    Raises:
        NotFoundError: If there is no such live upload owned by the caller.
        ConflictError: If another chunk is being written, the offset is not the
            confirmed one, or the upload is already complete.
        TooLargeError: If the chunk is over the chunk limit or runs past the
            declared length.
    """
    if content_length > settings.upload_chunk_max_bytes:
        raise TooLargeError(f"Send chunks of at most {settings.upload_chunk_max_bytes} bytes.")
    if not UPLOAD_ID_PATTERN.fullmatch(upload_id):
        raise NotFoundError(NOT_FOUND_MESSAGE)
    # Claim the upload before reading its offset, so no other chunk can move the
    # offset between this check and the write.
    if not _claim_writer(upload_id):
        raise ConflictError("Another chunk for this upload is being written. Try again shortly.")
    try:
        with db.scope() as session:
            row = _owned_row(session, ctx, upload_id)
            if row.status != UploadStatus.RECEIVING:
                raise ConflictError("This upload is already complete.")
            if offset != row.received_bytes:
                raise ConflictError(
                    f"The upload continues at byte {row.received_bytes}, not {offset}."
                )
            if offset + content_length > row.length:
                raise TooLargeError("The chunk runs past the declared length of the upload.")
            length = row.length
            # Restart the expiry clock as the chunk starts, in the database, so
            # cleanup in any process, including the cleanup command, leaves this
            # chunk alone unless it runs for a whole TTL. finish() restarts it again.
            now = ctx.clock.now()
            row.updated_at = now
            row.expires_at = now + timedelta(seconds=settings.upload_session_ttl_seconds)
        handle = staged_path(settings, upload_id).open("r+b")
        # Drop any bytes past the confirmed offset, left by a write that stopped
        # before its offset was recorded.
        handle.truncate(offset)
        handle.seek(offset)
    except BaseException:
        _release_writer(upload_id)
        raise
    return ChunkWriter(
        upload_id, handle, offset, content_length, length, token_hash=ctx.upload_token_hash
    )


# ---------------------------------------------------------------------------
# Handing over to intake, and cleaning up
# ---------------------------------------------------------------------------


def claim_completed_upload(
    session: Session, ctx: RequestContext, settings: Settings, upload_id: str
) -> CompletedUpload:
    """Mark the caller's finished upload as taken by intake and describe it.

    Call this inside intake's unit of work. If intake fails and the unit of
    work rolls back, the upload is complete and unclaimed again. Move the
    staged file only after everything else in that unit of work has succeeded.

    Raises:
        NotFoundError: If there is no such live upload owned by the caller.
        ConflictError: If the upload is still receiving or already claimed.
    """
    if not UPLOAD_ID_PATTERN.fullmatch(upload_id):
        raise NotFoundError(NOT_FOUND_MESSAGE)
    row = session.get(UploadSession, upload_id, with_for_update=True, populate_existing=True)
    if row is None or row.owner != ctx.actor.username or row.expires_at <= ctx.clock.now():
        raise NotFoundError(NOT_FOUND_MESSAGE)
    if row.status != UploadStatus.COMPLETE:
        raise ConflictError(f"Upload {upload_id} is {row.status}, not complete.")
    row.status = UploadStatus.CONSUMED
    row.updated_at = ctx.clock.now()
    return CompletedUpload(
        upload_id=row.upload_id,
        case_id=row.case_id,
        owner=row.owner,
        file_name=row.file_name,
        length=row.length,
        declared_sha256=row.declared_sha256,
        staged_path=staged_path(settings, row.upload_id),
    )


def purge_expired(db: Database, settings: Settings, clock: Clock) -> int:
    """Delete expired, unclaimed uploads and their staged bytes. Returns how many."""
    with db.scope() as session:
        expired_files = _purge_expired(session, settings, clock.now())
    _delete_staged_files(expired_files)
    return len(expired_files)


def staged_path(settings: Settings, upload_id: str) -> Path:
    """Return the staging file of an upload. Built only from the random upload ID."""
    return settings.upload_dir / f"{upload_id}.part"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Upload IDs with a chunk being written right now, in this process.
_writers: set[str] = set()
_writers_guard = threading.Lock()


def _claim_writer(upload_id: str) -> bool:
    """Reserve an upload for one chunk writer. False if it is already reserved."""
    with _writers_guard:
        if upload_id in _writers:
            return False
        _writers.add(upload_id)
        return True


def _release_writer(upload_id: str) -> None:
    """Release an upload reserved by _claim_writer."""
    with _writers_guard:
        _writers.discard(upload_id)


def _owned_row(session: Session, ctx: RequestContext, upload_id: str) -> UploadSession:
    """Return a live upload owned by the caller, or raise NotFoundError.

    An upload token reaches only uploads of its own case.
    """
    row = session.get(UploadSession, upload_id) if UPLOAD_ID_PATTERN.fullmatch(upload_id) else None
    if row is None or row.owner != ctx.actor.username or row.expires_at <= ctx.clock.now():
        raise NotFoundError(NOT_FOUND_MESSAGE)
    if ctx.upload_case_id is not None and row.case_id != ctx.upload_case_id:
        raise NotFoundError(NOT_FOUND_MESSAGE)
    return row


def _require_uploader(session: Session, ctx: RequestContext, case_id: str) -> None:
    """Refuse anyone but a seizing officer on the case, and an upload token for another case.

    The reply is the same whether or not the case exists, so it reveals nothing.

    Raises:
        AuthorizationError: If the caller may not upload to ``case_id``.
    """
    if ctx.upload_case_id is not None and ctx.upload_case_id != case_id:
        logger.warning(
            "Refused: %s used an upload token for case %s to upload to case %s.",
            ctx.actor.username,
            ctx.upload_case_id,
            case_id,
        )
        raise AuthorizationError(f"This upload token is not for case {case_id}.")
    if Role.SEIZING_OFFICER not in roles_on_case(session, ctx.actor.username, case_id):
        logger.warning(
            "Refused: %s tried to upload to case %s without the seizing officer role.",
            ctx.actor.username,
            case_id,
        )
        raise AuthorizationError(
            f"Only a seizing officer assigned to case {case_id} can upload evidence to it."
        )


def _check_file_name(file_name: str) -> None:
    """Refuse an empty, overlong or control-character file name."""
    if not 1 <= len(file_name) <= FILE_NAME_MAX_LENGTH:
        raise InvalidRequestError(f"Use a file name of 1 to {FILE_NAME_MAX_LENGTH} characters.")
    if any(ord(character) < 32 or ord(character) == 127 for character in file_name):
        raise InvalidRequestError("The file name contains control characters.")


def _ensure_upload_dir(settings: Settings) -> Path:
    """Create the staging folder, private to the server, if it is missing."""
    try:
        settings.upload_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise StorageError("The upload staging folder cannot be created.") from exc
    return settings.upload_dir


def _check_free_space(session: Session, upload_dir: Path, settings: Settings, length: int) -> None:
    """Refuse a new upload if finishing every open upload could fill the disk."""
    still_expected = session.scalar(
        select(
            func.coalesce(func.sum(UploadSession.length - UploadSession.received_bytes), 0)
        ).where(UploadSession.status == UploadStatus.RECEIVING)
    )
    free = shutil.disk_usage(upload_dir).free
    if free - int(still_expected or 0) - length < settings.upload_free_space_margin_bytes:
        raise InsufficientStorageError(
            "The server does not have enough free space for this upload. Try again later."
        )


def _purge_expired(session: Session, settings: Settings, now: datetime) -> list[Path]:
    """Delete expired, unclaimed sessions inside ``session``; return their staging files.

    The caller deletes the files once ``session`` commits, so a rollback never
    leaves a row whose bytes are already gone.
    """
    expired = session.scalars(
        select(UploadSession).where(
            UploadSession.expires_at <= now, UploadSession.status != UploadStatus.CONSUMED
        )
    ).all()
    files: list[Path] = []
    for row in expired:
        with _writers_guard:
            if row.upload_id in _writers:
                # A chunk is arriving in this process. open_chunk already pushed
                # the expiry back in the database; this also covers a chunk that
                # has outrun a whole TTL.
                continue
        session.delete(row)
        files.append(staged_path(settings, row.upload_id))
    if files:
        logger.info("Removed %d expired upload sessions.", len(files))
    return files


def _delete_staged_files(files: list[Path]) -> None:
    """Delete staging files whose sessions are gone. Missing files are fine."""
    for path in files:
        path.unlink(missing_ok=True)


def _view(row: UploadSession) -> UploadView:
    """Copy the shareable fields of an upload row."""
    return UploadView(
        upload_id=row.upload_id,
        case_id=row.case_id,
        file_name=row.file_name,
        length=row.length,
        received_bytes=row.received_bytes,
        status=UploadStatus(row.status),
        expires_at=row.expires_at,
    )
