"""Tests for cases, role assignments and the role lookup other services use.

Owner: Faisal Alhisan (@kwmx)
Design: A1 section 3 (case and team assignment), A4 view 14
"""

import pytest

from eviseal.core.clock import FixedClock
from eviseal.core.errors import (
    AuthorizationError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
)
from eviseal.core.records import Role
from eviseal.server.db.session import Database
from eviseal.server.services import cases
from eviseal.server.services.context import Actor, RequestContext
from support.accounts import CreateUser


def ctx_for(username: str, clock: FixedClock) -> RequestContext:
    return RequestContext(actor=Actor(username=username), clock=clock)


def test_only_admins_manage_cases(database: Database, fixed_clock: FixedClock) -> None:
    ctx = ctx_for("leader.one", fixed_clock)
    with pytest.raises(AuthorizationError):
        cases.create_case(database, ctx, case_id="case-002", title="Not allowed")
    with pytest.raises(AuthorizationError):
        cases.assign_role(
            database, ctx, case_id="case-001", username="leader.one", role=Role.LEADER
        )


def test_case_fields_are_checked(database: Database, admin_ctx: RequestContext) -> None:
    with pytest.raises(InvalidRequestError):
        cases.create_case(database, admin_ctx, case_id="../case", title="Bad ID")
    with pytest.raises(InvalidRequestError):
        cases.create_case(database, admin_ctx, case_id="case-002", title="  ")


def test_duplicate_case_is_a_conflict(
    database: Database, case_with_team: str, admin_ctx: RequestContext
) -> None:
    with pytest.raises(ConflictError):
        cases.create_case(database, admin_ctx, case_id=case_with_team, title="Again")


def test_roles_on_case_reflect_assignments(database: Database, case_with_team: str) -> None:
    with database.scope() as session:
        assert cases.roles_on_case(session, "leader.one", case_with_team) == {Role.LEADER}
        assert cases.roles_on_case(session, "nobody", case_with_team) == frozenset()


def test_a_user_can_hold_several_roles(
    database: Database, case_with_team: str, admin_ctx: RequestContext
) -> None:
    cases.assign_role(
        database, admin_ctx, case_id=case_with_team, username="leader.one", role=Role.INVESTIGATOR
    )
    with database.scope() as session:
        assert cases.roles_on_case(session, "leader.one", case_with_team) == {
            Role.LEADER,
            Role.INVESTIGATOR,
        }


def test_admin_is_not_a_case_role(
    database: Database, case_with_team: str, admin_ctx: RequestContext
) -> None:
    with pytest.raises(InvalidRequestError, match="cannot be assigned"):
        cases.assign_role(
            database, admin_ctx, case_id=case_with_team, username="leader.one", role=Role.ADMIN
        )


def test_assignment_needs_existing_case_and_user(
    database: Database, case_with_team: str, admin_ctx: RequestContext
) -> None:
    with pytest.raises(NotFoundError, match="Case"):
        cases.assign_role(
            database, admin_ctx, case_id="case-999", username="leader.one", role=Role.LEADER
        )
    with pytest.raises(NotFoundError, match="User"):
        cases.assign_role(
            database, admin_ctx, case_id=case_with_team, username="nobody", role=Role.LEADER
        )


def test_duplicate_assignment_is_a_conflict(
    database: Database, case_with_team: str, admin_ctx: RequestContext
) -> None:
    with pytest.raises(ConflictError):
        cases.assign_role(
            database, admin_ctx, case_id=case_with_team, username="leader.one", role=Role.LEADER
        )


def test_removed_role_takes_effect_at_once(
    database: Database, case_with_team: str, admin_ctx: RequestContext
) -> None:
    cases.remove_role(
        database, admin_ctx, case_id=case_with_team, username="leader.one", role=Role.LEADER
    )
    with database.scope() as session:
        assert cases.roles_on_case(session, "leader.one", case_with_team) == frozenset()
    with pytest.raises(NotFoundError):
        cases.remove_role(
            database, admin_ctx, case_id=case_with_team, username="leader.one", role=Role.LEADER
        )


def test_users_see_only_their_own_cases(
    database: Database,
    case_with_team: str,
    admin_ctx: RequestContext,
    create_user: CreateUser,
    fixed_clock: FixedClock,
) -> None:
    cases.create_case(database, admin_ctx, case_id="case-002", title="Other case")
    create_user("outsider.one")

    listed = cases.assigned_cases(database, ctx_for("investigator.one", fixed_clock))
    assert [(view.case_id, view.roles) for view in listed] == [
        (case_with_team, frozenset({Role.INVESTIGATOR}))
    ]
    assert cases.assigned_cases(database, ctx_for("outsider.one", fixed_clock)) == []
