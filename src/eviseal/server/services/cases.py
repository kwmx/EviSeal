"""Cases, team assignments and the role lookups every other service relies on.

An administrator creates cases and assigns users to them as seizing officer,
investigator or leader. A user may hold several roles on one case. Everything
else in eviSeal asks ``roles_on_case`` at the moment of an action, so a removed
assignment takes effect on the next request (A4 view 14).

Being assigned to a case lets a user see it in their list. It never grants
access to an item's content: that needs an approved grant (task FAI-5).

Two kinds of function live here. Entry points (create_case, assign_role,
remove_role, assigned_cases) take a Database and open their own unit of work.
``roles_on_case`` takes the Session of a unit of work that is already open, so
another service can check roles inside the same transaction as its change.

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: A1 section 3 (case and team assignment), A4 views 13 and 14
"""

import logging
from dataclasses import dataclass
from typing import Final

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from eviseal.core.errors import ConflictError, InvalidRequestError, NotFoundError
from eviseal.core.records import IDENTIFIER_RULE, Role, is_identifier
from eviseal.server.db.models.cases import Case, CaseAssignment
from eviseal.server.db.models.identity import User
from eviseal.server.db.session import Database
from eviseal.server.services.context import RequestContext, require_admin

logger = logging.getLogger(__name__)

# Roles that can be held on a case. Admin is an account setting, not a case role.
ASSIGNABLE_ROLES: Final = frozenset({Role.SEIZING_OFFICER, Role.INVESTIGATOR, Role.LEADER})
TITLE_MAX_LENGTH: Final = 200


@dataclass(frozen=True)
class CaseView:
    """A case as one user sees it: its ID, title and that user's roles on it."""

    case_id: str
    title: str
    roles: frozenset[Role]


def create_case(db: Database, ctx: RequestContext, *, case_id: str, title: str) -> None:
    """Create a case. Only an administrator may do this.

    Raises:
        AuthorizationError: If the actor is not an administrator.
        InvalidRequestError: If the case ID or title breaks a rule.
        ConflictError: If the case ID is taken.
    """
    require_admin(ctx, "create cases")
    if not is_identifier(case_id):
        raise InvalidRequestError(f"Case IDs use {IDENTIFIER_RULE}.")
    title = title.strip()
    if not 1 <= len(title) <= TITLE_MAX_LENGTH:
        raise InvalidRequestError(f"Use a case title of 1 to {TITLE_MAX_LENGTH} characters.")
    try:
        with db.scope() as session:
            if session.get(Case, case_id) is not None:
                raise ConflictError(f"Case {case_id} already exists.")
            session.add(Case(case_id=case_id, title=title, created_at=ctx.clock.now()))
    except IntegrityError as exc:
        raise ConflictError(f"Case {case_id} already exists.") from exc
    logger.info("Case %s created by %s.", case_id, ctx.actor.username)


def assign_role(
    db: Database, ctx: RequestContext, *, case_id: str, username: str, role: Role
) -> None:
    """Give a user a role on a case. Only an administrator may do this.

    Raises:
        AuthorizationError: If the actor is not an administrator.
        InvalidRequestError: If the role cannot be held on a case.
        NotFoundError: If the case or the user does not exist.
        ConflictError: If the user already holds that role on the case.
    """
    require_admin(ctx, "assign case roles")
    if role not in ASSIGNABLE_ROLES:
        raise InvalidRequestError(f"The {role} role cannot be assigned on a case.")
    try:
        with db.scope() as session:
            if session.get(Case, case_id) is None:
                raise NotFoundError(f"Case {case_id} does not exist.")
            if session.get(User, username) is None:
                raise NotFoundError(f"User {username} does not exist.")
            if session.get(CaseAssignment, (case_id, username, role.value)) is not None:
                raise ConflictError(f"{username} is already {role} on case {case_id}.")
            session.add(
                CaseAssignment(
                    case_id=case_id,
                    username=username,
                    role=role.value,
                    assigned_at=ctx.clock.now(),
                )
            )
    except IntegrityError as exc:
        raise ConflictError(f"{username} is already {role} on case {case_id}.") from exc
    logger.info("%s assigned %s as %s on case %s.", ctx.actor.username, username, role, case_id)


def remove_role(
    db: Database, ctx: RequestContext, *, case_id: str, username: str, role: Role
) -> None:
    """Take a role on a case away from a user. Only an administrator may do this.

    Raises:
        AuthorizationError: If the actor is not an administrator.
        NotFoundError: If the user does not hold that role on the case.
    """
    require_admin(ctx, "remove case roles")
    with db.scope() as session:
        assignment = session.get(CaseAssignment, (case_id, username, role.value))
        if assignment is None:
            raise NotFoundError(f"{username} is not {role} on case {case_id}.")
        session.delete(assignment)
    logger.info("%s removed %s as %s on case %s.", ctx.actor.username, username, role, case_id)


def roles_on_case(session: Session, username: str, case_id: str) -> frozenset[Role]:
    """Return the roles ``username`` holds on ``case_id`` right now.

    Call this inside the unit of work that makes the change it guards, so the
    check and the change see the same assignments. An empty set means the user
    is not on the case.
    """
    rows = session.scalars(
        select(CaseAssignment.role).where(
            CaseAssignment.case_id == case_id, CaseAssignment.username == username
        )
    )
    return frozenset(Role(value) for value in rows)


def assigned_cases(db: Database, ctx: RequestContext) -> list[CaseView]:
    """List the cases the actor is assigned to, with the actor's roles on each."""
    with db.scope() as session:
        rows = session.execute(
            select(Case.case_id, Case.title, CaseAssignment.role)
            .join(CaseAssignment, CaseAssignment.case_id == Case.case_id)
            .where(CaseAssignment.username == ctx.actor.username)
            .order_by(Case.case_id)
        ).all()
    titles: dict[str, str] = {}
    roles: dict[str, set[Role]] = {}
    for case_id, title, role in rows:
        titles[case_id] = title
        roles.setdefault(case_id, set()).add(Role(role))
    return [
        CaseView(case_id=case_id, title=titles[case_id], roles=frozenset(roles[case_id]))
        for case_id in titles
    ]
