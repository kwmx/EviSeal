"""Who is acting and when: the context passed to every service call.

The API builds a RequestContext from the authenticated session; the admin
commands build one for the operator. Services read the actor's identity and
roles from here and take the current time from ``clock``, never from
datetime.now(), so tests can fix the time.

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: docs/architecture.md (services), docs/conventions.md (time)
"""

from dataclasses import dataclass, field
from uuid import uuid4

from eviseal.core.clock import Clock, SystemClock
from eviseal.core.records import Role


@dataclass(frozen=True)
class Actor:
    """An authenticated user.

    ``roles`` are the user's system-wide roles. Case-level permission still
    depends on the user's current case assignment, which services look up for
    each request.
    """

    username: str
    roles: frozenset[Role]


@dataclass(frozen=True)
class RequestContext:
    """Everything a service needs to know about the current call."""

    actor: Actor
    clock: Clock = field(default_factory=SystemClock)
    # Correlates log lines from one request. Not a secret and not a record ID.
    request_id: str = field(default_factory=lambda: uuid4().hex)
