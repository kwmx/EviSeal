"""Who is acting and when: the context passed to every service call.

The API builds a RequestContext from the authenticated session; the admin
commands build one for the operator. Services read the actor's identity and
roles from here and take the current time from ``clock``, never from
datetime.now(), so tests can fix the time.

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: docs/architecture.md (services), docs/conventions.md (time)
"""

import logging
from dataclasses import dataclass, field
from uuid import uuid4

from eviseal.core.clock import Clock, SystemClock
from eviseal.core.errors import AuthorizationError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Actor:
    """An authenticated user.

    ``is_admin`` allows managing users and cases and nothing else. Permission
    to act on a case comes only from the user's current case assignments,
    which services look up for each request (eviseal.server.services.cases).
    """

    username: str
    is_admin: bool = False


@dataclass(frozen=True)
class RequestContext:
    """Everything a service needs to know about the current call."""

    actor: Actor
    clock: Clock = field(default_factory=SystemClock)
    # Set only when the caller signed the request with an upload token: the
    # one case it may upload to. Only the upload routes accept such a token,
    # and eviseal.server.services.uploads keeps it to this case.
    upload_case_id: str | None = None
    # The SHA-256 of that upload token, so a chunk that finishes can keep the
    # token alive. Never the token itself.
    upload_token_hash: str | None = None
    # Correlates log lines from one request. Not a secret and not a record ID.
    request_id: str = field(default_factory=lambda: uuid4().hex)


def require_admin(ctx: RequestContext, action: str) -> None:
    """Refuse ``action`` unless the actor is an administrator, and log a refusal.

    Admin actions such as creating users concern no single case, so a refusal
    goes to the server log rather than a case's custody chain.

    Args:
        ctx: The current request.
        action: What the actor tried, for messages, for example "create users".

    Raises:
        AuthorizationError: If the actor is not an administrator.
    """
    if not ctx.actor.is_admin:
        logger.warning("Refused: %s tried to %s without admin rights.", ctx.actor.username, action)
        raise AuthorizationError(f"Only an administrator can {action}.")
