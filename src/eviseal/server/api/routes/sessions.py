"""Sign-in, sign-out and the current user.

    POST   /api/v1/sessions          sign in, get a bearer token (no session needed)
    DELETE /api/v1/sessions/current  sign out, ending the caller's session
    GET    /api/v1/me                the caller's account details

All checks live in eviseal.server.services.identity; these routes only translate
between HTTP and the service.

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: docs/architecture.md (HTTP API), docs/security.md (authentication)
"""

from fastapi import APIRouter, Response, status

from eviseal.contracts.api import API_PREFIX, LoginRequest, SessionResponse, UserInfo
from eviseal.core.clock import format_timestamp
from eviseal.server.api.deps import ClockDep, ContextDep, DatabaseDep, SettingsDep, TokenDep
from eviseal.server.services import identity

router = APIRouter(prefix=API_PREFIX, tags=["sessions"])


@router.post("/sessions", status_code=status.HTTP_201_CREATED)
def sign_in(
    body: LoginRequest, db: DatabaseDep, settings: SettingsDep, clock: ClockDep
) -> SessionResponse:
    """Check a username and password and return a new session token."""
    issued = identity.authenticate(
        db, settings, clock, body.username, body.password.get_secret_value()
    )
    return SessionResponse(
        token=issued.token,
        expires_at=format_timestamp(issued.expires_at),
        user=UserInfo(
            username=issued.user.username,
            display_name=issued.user.display_name,
            is_admin=issued.user.is_admin,
        ),
    )


@router.delete("/sessions/current", status_code=status.HTTP_204_NO_CONTENT)
def sign_out(ctx: ContextDep, token: TokenDep, db: DatabaseDep) -> Response:
    """End the caller's session. The token stops working at once."""
    identity.revoke_session(db, ctx.clock, token)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me")
def get_me(ctx: ContextDep, db: DatabaseDep) -> UserInfo:
    """Return the signed-in user's account details."""
    user = identity.current_user(db, ctx)
    return UserInfo(username=user.username, display_name=user.display_name, is_admin=user.is_admin)
