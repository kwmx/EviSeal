"""The tus 1.0.0 resumable upload protocol: headers and metadata parsing.

eviSeal implements the tus core protocol with the creation and termination
extensions (docs/uploads.md), so browser clients such as tus-js-client or
Uppy work without custom code. This module holds the protocol details the
upload routes share; the rules about who may upload live in
eviseal.server.services.uploads.

Upload-Metadata is a comma-separated list of "key base64(value)" pairs. eviSeal
reads three keys:
    case_id   required; the case the evidence belongs to
    filename  required; the uploader's name for the file, kept as a claim
    sha256    optional; a digest the uploader declares, checked at intake

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md, https://tus.io/protocols/resumable-upload
"""

import base64
import binascii
from typing import Final

from fastapi import HTTPException, status
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from eviseal.contracts.api import TUS_VERSION

TUS_EXTENSIONS: Final = "creation,termination"
CHUNK_CONTENT_TYPE: Final = "application/offset+octet-stream"
# Upload-Metadata longer than this is refused before it is parsed.
MAX_METADATA_LENGTH: Final = 4096
METADATA_ERROR: Final = "The Upload-Metadata header is not valid tus metadata."


def require_tus_version(tus_resumable: str | None) -> None:
    """Refuse a request that does not speak tus 1.0.0, as the protocol requires.

    Raises:
        HTTPException: 412 with the supported version in Tus-Version.
    """
    if tus_resumable != TUS_VERSION:
        raise HTTPException(
            status_code=status.HTTP_412_PRECONDITION_FAILED,
            detail=f"Send the Tus-Resumable: {TUS_VERSION} header; it is the only version served.",
            headers={"Tus-Version": TUS_VERSION},
        )


def parse_byte_count(value: str | None, header: str) -> int:
    """Read a non-negative integer header such as Upload-Length or Upload-Offset.

    Raises:
        HTTPException: 400 if the header is missing or not a plain number.
    """
    # isascii() first: str.isdigit() also accepts digits such as "\u00b2" that int() refuses.
    if value is None or not (value.isascii() and value.isdigit()) or len(value) > 19:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"The {header} header must be a whole number of bytes.",
        )
    return int(value)


def parse_metadata(header: str | None) -> dict[str, str]:
    """Decode an Upload-Metadata header into text values.

    Raises:
        HTTPException: 400 if the header is too long, malformed, repeats a key,
            or holds a value that is not UTF-8 text.
    """
    if header is None or not header.strip():
        return {}
    if len(header) > MAX_METADATA_LENGTH:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=METADATA_ERROR)
    values: dict[str, str] = {}
    for pair in header.split(","):
        parts = pair.strip().split(" ")
        key = parts[0]
        if not key or len(parts) > 2 or key in values:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=METADATA_ERROR)
        try:
            values[key] = (
                base64.b64decode(parts[1], validate=True).decode("utf-8") if len(parts) == 2 else ""
            )
        except (binascii.Error, UnicodeDecodeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail=METADATA_ERROR
            ) from exc
    return values


class TusResumableHeaderMiddleware:
    """Add Tus-Resumable to every response under the upload API, errors included.

    The protocol requires the header on every response except OPTIONS
    discovery, where it is harmless. The one reply it cannot reach is the
    generic 500 that Starlette builds outside the middleware stack.
    """

    def __init__(self, app: ASGIApp, *, path_prefix: str) -> None:
        """Wrap ``app`` for ``path_prefix`` and the paths below it."""
        self.app = app
        self.path_prefix = path_prefix

    def _matches(self, path: str) -> bool:
        """True for the prefix itself or a path below it, not a lookalike name."""
        return path == self.path_prefix or path.startswith(f"{self.path_prefix}/")

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Pass the request through and add the header to matching responses."""
        if scope["type"] != "http" or not self._matches(scope["path"]):
            await self.app(scope, receive, send)
            return

        async def send_with_header(message: Message) -> None:
            if message["type"] == "http.response.start":
                message["headers"] = [
                    *message.get("headers", []),
                    (b"tus-resumable", TUS_VERSION.encode("latin-1")),
                ]
            await send(message)

        await self.app(scope, receive, send_with_header)
