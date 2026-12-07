"""FastAPI application factory for the backend.

``create_app`` wires settings, middleware, error handlers and routers into one
app. Uvicorn calls it through ``eviseal-server serve``; tests call it directly
with their own settings.

Security defaults set here (details in eviseal.server.api.security and errors):
    Every response carries headers that stop MIME sniffing, framing and caching.
    Request bodies are capped at EVISEAL_REQUEST_MAX_BYTES, except on the
    resumable upload API, which enforces its own chunk limit.
    CORS allows only the origins listed in EVISEAL_ALLOWED_ORIGINS.
    Interactive docs can be switched off with EVISEAL_API_DOCS_ENABLED=false.
    Errors return an ErrorResponse with no traceback and no echoed input.

Owner: Faisal Alhisan (@kwmx)
Design: docs/architecture.md (HTTP API), docs/security.md (HTTP API)
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from eviseal import __version__
from eviseal.contracts.api import UPLOADS_PATH
from eviseal.core.clock import Clock, SystemClock
from eviseal.server.api.errors import register_error_handlers
from eviseal.server.api.routes import (
    cases,
    custody,
    downloads,
    exports,
    health,
    items,
    requests,
    sessions,
    uploads,
)
from eviseal.server.api.security import BodySizeLimitMiddleware, SecurityHeadersMiddleware
from eviseal.server.api.tus import TusResumableHeaderMiddleware
from eviseal.server.config import Settings, get_settings
from eviseal.server.db.session import Database
from eviseal.server.services import identity

# The resumable upload API checks each chunk against its own, larger limit. The
# trailing slash keeps lookalike paths such as /api/v1/uploads-report under the cap.
BODY_LIMIT_EXEMPT_PREFIXES = (f"{UPLOADS_PATH}/",)


def create_app(
    settings: Settings | None = None,
    *,
    database: Database | None = None,
    clock: Clock | None = None,
) -> FastAPI:
    """Build the backend app.

    Args:
        settings: Settings to use; read from the environment when None.
        database: Database to use; connected from the settings when None.
        clock: Clock for every request; the system clock when None. Tests pass
            a FixedClock.
    """
    settings = settings or get_settings()
    database = database or Database.from_settings(settings)
    docs_on = settings.api_docs_enabled

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        identity.prepare(settings)
        yield
        database.dispose()

    app = FastAPI(
        title="eviSeal backend",
        version=__version__,
        docs_url="/docs" if docs_on else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_on else None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.database = database
    app.state.clock = clock or SystemClock()

    # Starlette runs the middleware added last first. The order below means
    # security headers wrap everything, and CORS headers also reach 413 replies.
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.request_max_bytes,
        exempt_prefixes=BODY_LIMIT_EXEMPT_PREFIXES,
    )
    app.add_middleware(TusResumableHeaderMiddleware, path_prefix=UPLOADS_PATH)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=False,
        # PATCH, HEAD and the Upload-* headers let a browser tus client send
        # evidence straight to the backend (docs/uploads.md).
        allow_methods=["GET", "POST", "PATCH", "HEAD", "DELETE"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Tus-Resumable",
            "Upload-Length",
            "Upload-Offset",
            "Upload-Metadata",
        ],
        expose_headers=[
            "Location",
            "Upload-Offset",
            "Upload-Length",
            "Tus-Resumable",
            "Tus-Version",
            "Tus-Extension",
            "Tus-Max-Size",
        ],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    register_error_handlers(app)

    app.include_router(health.router)
    app.include_router(sessions.router)
    app.include_router(cases.router)
    app.include_router(custody.router)
    app.include_router(items.router)
    app.include_router(requests.router)
    app.include_router(downloads.router)
    app.include_router(exports.router)
    app.include_router(uploads.router)
    app.include_router(uploads.tokens_router)
    return app
