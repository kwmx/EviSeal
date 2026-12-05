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

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from eviseal import __version__
from eviseal.contracts.api import API_PREFIX
from eviseal.server.api.errors import register_error_handlers
from eviseal.server.api.routes import health
from eviseal.server.api.security import BodySizeLimitMiddleware, SecurityHeadersMiddleware
from eviseal.server.config import Settings, get_settings

# The resumable upload API checks each chunk against its own, larger limit. The
# trailing slash keeps lookalike paths such as /api/v1/uploads-report under the cap.
BODY_LIMIT_EXEMPT_PREFIXES = (f"{API_PREFIX}/uploads/",)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build the backend app. Uses the environment's settings when none are given."""
    settings = settings or get_settings()
    docs_on = settings.api_docs_enabled

    app = FastAPI(
        title="eviSeal backend",
        version=__version__,
        docs_url="/docs" if docs_on else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_on else None,
    )
    app.state.settings = settings

    # Starlette runs the middleware added last first. The order below means
    # security headers wrap everything, and CORS headers also reach 413 replies.
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=settings.request_max_bytes,
        exempt_prefixes=BODY_LIMIT_EXEMPT_PREFIXES,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type"],
    )
    app.add_middleware(SecurityHeadersMiddleware)
    register_error_handlers(app)

    app.include_router(health.router)
    return app
