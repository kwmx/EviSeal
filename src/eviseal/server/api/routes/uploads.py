"""Resumable upload endpoints (tus 1.0.0 core, creation and termination).

    OPTIONS /api/v1/uploads         what this server supports (no session needed)
    POST    /api/v1/uploads         open an upload; replies 201 with Location
    HEAD    /api/v1/uploads/<id>    how many bytes have arrived (for resuming)
    PATCH   /api/v1/uploads/<id>    send the next chunk
    DELETE  /api/v1/uploads/<id>    cancel the upload and delete its bytes
    POST    /api/v1/cases/<case_id>/upload-tokens
            issue an upload token for the browser's upload component

Every upload request except OPTIONS needs the Tus-Resumable header and a bearer
token: a session token, or an upload token limited to one case. Issuing an
upload token needs the session token, so the frontend server asks for it and
the browser only ever holds the upload token (docs/uploads.md). The
PATCH body is streamed straight to the staging file in pieces, so a chunk never
sits in memory whole. If the client goes away mid-chunk, the bytes that
arrived are kept and the client resumes after them.

The rules (who may upload, limits, offsets, expiry) live in
eviseal.server.services.uploads; these routes only translate HTTP.

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md
"""

import logging
from typing import Annotated

from anyio import CancelScope
from fastapi import APIRouter, Header, HTTPException, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from eviseal.contracts.api import API_PREFIX, TUS_VERSION, UPLOADS_PATH, UploadTokenResponse
from eviseal.core.clock import format_timestamp
from eviseal.server.api.deps import (
    ContextDep,
    DatabaseDep,
    SettingsDep,
    TokenDep,
    UploadContextDep,
)
from eviseal.server.api.tus import (
    CHUNK_CONTENT_TYPE,
    TUS_EXTENSIONS,
    parse_byte_count,
    parse_metadata,
    require_tus_version,
)
from eviseal.server.services import uploads

logger = logging.getLogger(__name__)

router = APIRouter(prefix=UPLOADS_PATH, tags=["uploads"])

TusHeader = Annotated[str | None, Header(alias="Tus-Resumable")]


@router.options("")
def describe_uploads(settings: SettingsDep) -> Response:
    """Tell a tus client which version, extensions and maximum size are supported."""
    return Response(
        status_code=status.HTTP_204_NO_CONTENT,
        headers={
            "Tus-Version": TUS_VERSION,
            "Tus-Extension": TUS_EXTENSIONS,
            "Tus-Max-Size": str(settings.upload_max_bytes),
        },
    )


@router.post("", status_code=status.HTTP_201_CREATED)
def create_upload(
    ctx: UploadContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
    tus_resumable: TusHeader = None,
    upload_length: Annotated[str | None, Header(alias="Upload-Length")] = None,
    upload_metadata: Annotated[str | None, Header(alias="Upload-Metadata")] = None,
) -> Response:
    """Open an upload session and return its address in Location."""
    require_tus_version(tus_resumable)
    length = parse_byte_count(upload_length, "Upload-Length")
    metadata = parse_metadata(upload_metadata)
    if "case_id" not in metadata or "filename" not in metadata:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Upload-Metadata needs case_id and filename.",
        )
    view = uploads.create_upload(
        db,
        ctx,
        settings,
        case_id=metadata["case_id"],
        file_name=metadata["filename"],
        length=length,
        declared_sha256=metadata.get("sha256") or None,
    )
    return Response(
        status_code=status.HTTP_201_CREATED,
        headers={
            "Location": f"{UPLOADS_PATH}/{view.upload_id}",
            "Upload-Offset": str(view.received_bytes),
        },
    )


@router.head("/{upload_id}")
def upload_status(
    upload_id: str, ctx: UploadContextDep, db: DatabaseDep, tus_resumable: TusHeader = None
) -> Response:
    """Report how many bytes have arrived and how many are expected."""
    require_tus_version(tus_resumable)
    view = uploads.get_upload(db, ctx, upload_id)
    return Response(
        status_code=status.HTTP_200_OK,
        headers={"Upload-Offset": str(view.received_bytes), "Upload-Length": str(view.length)},
    )


@router.patch("/{upload_id}", status_code=status.HTTP_204_NO_CONTENT)
async def send_chunk(
    upload_id: str,
    request: Request,
    ctx: UploadContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
    tus_resumable: TusHeader = None,
    upload_offset: Annotated[str | None, Header(alias="Upload-Offset")] = None,
    content_type: Annotated[str | None, Header(alias="Content-Type")] = None,
    content_length: Annotated[str | None, Header(alias="Content-Length")] = None,
) -> Response:
    """Write the next chunk at Upload-Offset and return the new offset."""
    require_tus_version(tus_resumable)
    if content_type != CHUNK_CONTENT_TYPE:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"Send chunks with Content-Type: {CHUNK_CONTENT_TYPE}.",
        )
    if content_length is None:
        raise HTTPException(
            status_code=status.HTTP_411_LENGTH_REQUIRED,
            detail="Send each chunk with a Content-Length header.",
        )
    offset = parse_byte_count(upload_offset, "Upload-Offset")
    length = parse_byte_count(content_length, "Content-Length")

    writer = await run_in_threadpool(
        uploads.open_chunk, db, ctx, settings, upload_id, offset=offset, content_length=length
    )
    try:
        async for piece in request.stream():
            if piece:
                await run_in_threadpool(writer.write, piece)
    except ClientDisconnect:
        # Nobody is left to answer. The client asks for the offset when it returns.
        logger.info("Client left during a chunk for upload %s.", upload_id)
    finally:
        # Runs even if the client disconnected or the request was cancelled,
        # keeping the bytes that arrived and releasing the upload for a resume.
        with CancelScope(shield=True):
            new_offset = await run_in_threadpool(writer.finish, db, ctx.clock, settings)
    return Response(
        status_code=status.HTTP_204_NO_CONTENT, headers={"Upload-Offset": str(new_offset)}
    )


@router.delete("/{upload_id}", status_code=status.HTTP_204_NO_CONTENT)
def cancel_upload(
    upload_id: str,
    ctx: UploadContextDep,
    db: DatabaseDep,
    settings: SettingsDep,
    tus_resumable: TusHeader = None,
) -> Response:
    """Cancel an upload and delete its staged bytes."""
    require_tus_version(tus_resumable)
    uploads.cancel_upload(db, ctx, settings, upload_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


tokens_router = APIRouter(prefix=f"{API_PREFIX}/cases", tags=["uploads"])


@tokens_router.post("/{case_id}/upload-tokens", status_code=status.HTTP_201_CREATED)
def issue_upload_token(
    case_id: str,
    ctx: ContextDep,
    token: TokenDep,
    db: DatabaseDep,
    settings: SettingsDep,
) -> UploadTokenResponse:
    """Issue an upload token for one case. Needs a session token, never an upload token."""
    issued = uploads.issue_upload_token(db, settings, ctx, session_token=token, case_id=case_id)
    return UploadTokenResponse(
        token=issued.token,
        case_id=issued.case_id,
        expires_at=format_timestamp(issued.expires_at),
        idle_seconds=settings.upload_token_idle_seconds,
    )
