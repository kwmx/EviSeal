"""HTTP security middleware: response headers and a default request size limit.

Both classes are plain ASGI middleware rather than Starlette's BaseHTTPMiddleware,
so they never buffer streamed downloads or uploads.

SecurityHeadersMiddleware adds SECURITY_HEADERS to every response the app sends.
Replies for unexpected errors are built outside the middleware stack, so the
error handlers in eviseal.server.api.errors add the same headers themselves.

BodySizeLimitMiddleware refuses request bodies over EVISEAL_REQUEST_MAX_BYTES.
Paths under an exempt prefix (the resumable upload API) skip it because they
enforce their own per-chunk limit.

Owner: Faisal Alhisan (@kwmx)
Design: docs/security.md (HTTP API)
"""

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from eviseal.contracts.api import ErrorResponse
from eviseal.core.errors import UnsafeInputError

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    # API replies can describe evidence; browsers and proxies must not keep them.
    "Cache-Control": "no-store",
}

TOO_LARGE_MESSAGE = "The request body is larger than the server accepts."


class SecurityHeadersMiddleware:
    """Add SECURITY_HEADERS to the start of every HTTP response."""

    def __init__(self, app: ASGIApp) -> None:
        """Wrap ``app``."""
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Pass the request through and add headers to the response."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                existing = {name.lower() for name, _ in message.get("headers", [])}
                extra = [
                    (name.lower().encode("latin-1"), value.encode("latin-1"))
                    for name, value in SECURITY_HEADERS.items()
                    if name.lower().encode("latin-1") not in existing
                ]
                message["headers"] = [*message.get("headers", []), *extra]
            await send(message)

        await self.app(scope, receive, send_with_headers)


class BodySizeLimitMiddleware:
    """Refuse request bodies larger than ``max_bytes``.

    A body must declare its length: a chunked body with no Content-Length gets
    411, an unreadable length gets 400, and a length over the limit gets 413,
    all before the route runs. The body is still counted as it arrives, as a
    second line of defence; going over the limit then raises UnsafeInputError
    inside the route.
    """

    def __init__(self, app: ASGIApp, *, max_bytes: int, exempt_prefixes: tuple[str, ...]) -> None:
        """Wrap ``app`` with a limit of ``max_bytes`` outside ``exempt_prefixes``."""
        self.app = app
        self.max_bytes = max_bytes
        self.exempt_prefixes = exempt_prefixes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Check the declared length, then count the body as it is read."""
        if scope["type"] != "http" or scope["path"].startswith(self.exempt_prefixes):
            await self.app(scope, receive, send)
            return

        headers = dict(scope["headers"])
        declared = headers.get(b"content-length")
        refusal: tuple[int, str, str] | None = None
        if declared is None and b"transfer-encoding" in headers:
            refusal = (411, "length_required", "Send the request with a Content-Length header.")
        elif declared is not None and not declared.isdigit():
            refusal = (400, "invalid_request", "The Content-Length header is not a number.")
        elif declared is not None and int(declared) > self.max_bytes:
            refusal = (413, "payload_too_large", TOO_LARGE_MESSAGE)

        if refusal is not None:
            status_code, code, message = refusal
            body = ErrorResponse(error=code, message=message)
            await JSONResponse(status_code=status_code, content=body.model_dump())(
                scope, receive, send
            )
            return

        received = 0

        async def counted_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise UnsafeInputError(TOO_LARGE_MESSAGE)
            return message

        await self.app(scope, counted_receive, send)
