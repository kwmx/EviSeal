"""Turn every error into an ErrorResponse reply that reveals nothing internal.

Services raise the exception types from eviseal.core.errors, and this module maps
each type to a status code and an ErrorResponse body, so routes never build error
replies by hand. It also takes over FastAPI's own replies:

    404 and 405 from routing get an ErrorResponse instead of Starlette's body.
    422 for a malformed request lists the bad field names but never echoes the
    submitted values, which could include a password.
    Any other exception is logged with its traceback on the server and answered
    with a generic 500 that carries the security headers.

Exception messages from eviseal.core.errors are written to be safe for users.
Server-only failures (storage, signing, keys) are logged and reported generically.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (errors and results), docs/security.md (HTTP API)
"""

import logging
from http import HTTPStatus
from typing import cast

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from eviseal.contracts.api import ErrorResponse
from eviseal.core.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    EvisealError,
    InsufficientStorageError,
    InvalidRequestError,
    NotBuiltError,
    NotFoundError,
    RecordFormatError,
    TooLargeError,
    UnsafeInputError,
)
from eviseal.server.api.security import SECURITY_HEADERS

logger = logging.getLogger(__name__)

# Order matters: the first matching class wins, so subclasses come first.
STATUS_BY_ERROR: tuple[tuple[type[EvisealError], int, str], ...] = (
    (AuthenticationError, 401, "unauthenticated"),
    (AuthorizationError, 403, "forbidden"),
    (NotFoundError, 404, "not_found"),
    (ConflictError, 409, "conflict"),
    (InvalidRequestError, 422, "invalid_request"),
    (TooLargeError, 413, "payload_too_large"),
    (UnsafeInputError, 422, "unsafe_input"),
    (InsufficientStorageError, 507, "insufficient_storage"),
    (RecordFormatError, 422, "invalid_record"),
    (NotBuiltError, 501, "not_built"),
)

CODE_BY_HTTP_STATUS = {
    400: "bad_request",
    401: "unauthenticated",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    411: "length_required",
    412: "precondition_failed",
    413: "payload_too_large",
    415: "unsupported_media_type",
}

GENERIC_FAILURE = "The server could not complete the request."

# A malformed request names at most this many fields in its error message.
MAX_REPORTED_FIELDS = 10


def register_error_handlers(app: FastAPI) -> None:
    """Install every handler on ``app``."""
    app.add_exception_handler(EvisealError, _handle_eviseal_error)
    app.add_exception_handler(StarletteHTTPException, _handle_http_error)
    app.add_exception_handler(RequestValidationError, _handle_validation_error)
    app.add_exception_handler(Exception, _handle_unexpected_error)


def _reply(status_code: int, code: str, message: str, **headers: str) -> JSONResponse:
    """Build an ErrorResponse reply."""
    body = ErrorResponse(error=code, message=message)
    return JSONResponse(status_code=status_code, content=body.model_dump(), headers=headers)


async def _handle_eviseal_error(request: Request, exc: Exception) -> JSONResponse:
    """Reply with the status and code that match the exception's type."""
    for error_type, status_code, code in STATUS_BY_ERROR:
        if isinstance(exc, error_type):
            if status_code == 401:
                # RFC 7235: a 401 names the scheme the client should use.
                return _reply(status_code, code, str(exc), **{"WWW-Authenticate": "Bearer"})
            return _reply(status_code, code, str(exc))

    # Storage, signing and key errors: keep the detail in the server log only.
    logger.error("%s on %s %s", type(exc).__name__, request.method, request.url.path, exc_info=exc)
    return _reply(500, "server_error", GENERIC_FAILURE)


async def _handle_http_error(_request: Request, exc: Exception) -> JSONResponse:
    """Replace HTTPException replies (routing errors, tus checks) with ErrorResponse.

    Starlette's own errors carry the bare status phrase, which becomes the
    message. A route that raises HTTPException with a full sentence as its
    detail, such as the tus header checks, gets that sentence instead. Never
    put request input in such a detail.
    """
    http_error = cast(StarletteHTTPException, exc)  # Registered for this type only.
    code = CODE_BY_HTTP_STATUS.get(http_error.status_code, "http_error")
    try:
        phrase = HTTPStatus(http_error.status_code).phrase
    except ValueError:  # A status Python does not know, such as 499.
        phrase = "Request failed"
    detail = http_error.detail
    message = detail if isinstance(detail, str) and detail.endswith(".") else f"{phrase}."
    return _reply(http_error.status_code, code, message, **(http_error.headers or {}))


async def _handle_validation_error(_request: Request, exc: Exception) -> JSONResponse:
    """Name the invalid fields without echoing what was submitted."""
    validation_error = cast(RequestValidationError, exc)  # Registered for this type only.
    fields = sorted(
        {".".join(str(part) for part in error["loc"]) for error in validation_error.errors()}
    )
    listed = ", ".join(fields[:MAX_REPORTED_FIELDS])
    return _reply(422, "invalid_request", f"The request is not valid. Check: {listed}.")


async def _handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    """Log an unexpected error and reply with a generic 500.

    Starlette builds this reply outside the middleware stack, so the security
    headers are added here directly.
    """
    logger.error("Unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
    return _reply(500, "server_error", GENERIC_FAILURE, **SECURITY_HEADERS)
