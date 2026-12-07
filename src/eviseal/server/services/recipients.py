"""Named recipients: the receiving teams a case's exports may go to.

An administrator names each recipient for a case and says whether it may
receive the full case log. Every export ZIP carries the full log from entry 1,
so the export service refuses a recipient without that permission (A4 views 04
and 08). Any case member may list a case's recipients, for the export screen.

Owner: Faisal Alhisan (@kwmx), task FAI-8
Design: A4 views 04 and 08, docs/architecture.md (formal export)
"""

import logging
from dataclasses import dataclass
from typing import Final

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from eviseal.core.errors import (
    AuthorizationError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
)
from eviseal.server.db.models.cases import Case
from eviseal.server.db.models.transfers import CaseRecipient
from eviseal.server.db.session import Database
from eviseal.server.services.approvals import check_identifier
from eviseal.server.services.cases import roles_on_case
from eviseal.server.services.context import RequestContext, require_admin

logger = logging.getLogger(__name__)

NAME_MAX_LENGTH: Final = 200


@dataclass(frozen=True)
class RecipientView:
    """A named recipient as the export screen shows it."""

    recipient_id: str
    name: str
    full_log_allowed: bool


def add_recipient(
    db: Database,
    ctx: RequestContext,
    *,
    case_id: str,
    recipient_id: str,
    name: str,
    full_log_allowed: bool,
) -> RecipientView:
    """Name a recipient for a case. Only an administrator may do this.

    Raises:
        AuthorizationError: If the actor is not an administrator.
        InvalidRequestError: If an ID or the name breaks a rule.
        NotFoundError: If the case does not exist.
        ConflictError: If the case already names this recipient.
    """
    require_admin(ctx, "name export recipients")
    check_identifier(case_id, "Case")
    check_identifier(recipient_id, "Recipient")
    name = name.strip()
    if not 1 <= len(name) <= NAME_MAX_LENGTH or any(ord(char) < 32 for char in name):
        raise InvalidRequestError(
            f"Use a recipient name of 1 to {NAME_MAX_LENGTH} characters, without control "
            "characters."
        )
    try:
        with db.scope() as session:
            if session.get(Case, case_id) is None:
                raise NotFoundError(f"Case {case_id} does not exist.")
            if session.get(CaseRecipient, (case_id, recipient_id)) is not None:
                raise ConflictError(f"Case {case_id} already names recipient {recipient_id}.")
            session.add(
                CaseRecipient(
                    case_id=case_id,
                    recipient_id=recipient_id,
                    name=name,
                    full_log_allowed=full_log_allowed,
                    added_by=ctx.actor.username,
                    added_at=ctx.clock.now(),
                )
            )
    except IntegrityError as exc:
        raise ConflictError(f"Case {case_id} already names recipient {recipient_id}.") from exc
    logger.info(
        "%s named recipient %s for case %s (full log: %s).",
        ctx.actor.username,
        recipient_id,
        case_id,
        full_log_allowed,
    )
    return RecipientView(recipient_id=recipient_id, name=name, full_log_allowed=full_log_allowed)


def list_recipients(db: Database, ctx: RequestContext, case_id: str) -> list[RecipientView]:
    """Return a case's named recipients, for anyone assigned to the case.

    Raises:
        InvalidRequestError: If the case ID is malformed.
        AuthorizationError: If the caller holds no role on the case, or it does
            not exist.
    """
    check_identifier(case_id, "Case")
    with db.scope() as session:
        if not roles_on_case(session, ctx.actor.username, case_id):
            raise AuthorizationError(f"You are not assigned to case {case_id}.")
        rows = session.scalars(
            select(CaseRecipient)
            .where(CaseRecipient.case_id == case_id)
            .order_by(CaseRecipient.recipient_id)
        ).all()
        return [
            RecipientView(
                recipient_id=row.recipient_id, name=row.name, full_log_allowed=row.full_log_allowed
            )
            for row in rows
        ]
