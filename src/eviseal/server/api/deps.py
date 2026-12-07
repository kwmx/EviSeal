"""FastAPI dependencies: settings, database, clock and the signed-in caller.

Routes declare what they need with the Annotated aliases at the bottom, for
example ``ctx: ContextDep``. ``get_request_context`` is the only place a bearer
token becomes a RequestContext, so every protected route checks the session the
same way. A missing, malformed, expired or revoked token gives 401 with
``WWW-Authenticate: Bearer`` (eviseal.server.api.errors).

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: docs/architecture.md (HTTP API), docs/security.md (authentication)
"""

from typing import Annotated, cast

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from eviseal.core.clock import Clock
from eviseal.core.errors import AuthenticationError
from eviseal.server.config import Settings
from eviseal.server.db.session import Database
from eviseal.server.services import identity, uploads
from eviseal.server.services.context import RequestContext

# auto_error=False lets a missing or non-bearer header reach our own 401 reply,
# which uses the ErrorResponse shape, instead of FastAPI's default 403.
_bearer_scheme = HTTPBearer(auto_error=False)


def get_settings_from_app(request: Request) -> Settings:
    """Return the settings the app was created with."""
    return cast(Settings, request.app.state.settings)


def get_database(request: Request) -> Database:
    """Return the app's database."""
    return cast(Database, request.app.state.database)


def get_clock(request: Request) -> Clock:
    """Return the app's clock. Tests replace it with a FixedClock."""
    return cast(Clock, request.app.state.clock)


def get_bearer_token(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
) -> str:
    """Return the bearer token from the Authorization header.

    Raises:
        AuthenticationError: If there is no bearer token.
    """
    if credentials is None:
        raise AuthenticationError("Sign in to continue.")
    return credentials.credentials


def get_request_context(
    request: Request, token: Annotated[str, Depends(get_bearer_token)]
) -> RequestContext:
    """Turn the caller's session token into a RequestContext.

    Raises:
        AuthenticationError: If the session is unknown, ended or expired.
    """
    clock = get_clock(request)
    actor = identity.resolve_session(get_database(request), clock, token)
    return RequestContext(actor=actor, clock=clock)


def get_upload_request_context(
    request: Request, token: Annotated[str, Depends(get_bearer_token)]
) -> RequestContext:
    """Turn a session token or an upload token into a RequestContext.

    Only the upload routes use this. An upload token gives a context limited
    to its case; every other route takes session tokens only, so an upload
    token there gets 401.

    Raises:
        AuthenticationError: If the token is unknown, ended or expired.
    """
    if uploads.is_upload_token(token):
        return uploads.resolve_upload_token(
            get_database(request), get_settings_from_app(request), get_clock(request), token
        )
    return get_request_context(request, token)


SettingsDep = Annotated[Settings, Depends(get_settings_from_app)]
DatabaseDep = Annotated[Database, Depends(get_database)]
ClockDep = Annotated[Clock, Depends(get_clock)]
TokenDep = Annotated[str, Depends(get_bearer_token)]
ContextDep = Annotated[RequestContext, Depends(get_request_context)]
UploadContextDep = Annotated[RequestContext, Depends(get_upload_request_context)]
