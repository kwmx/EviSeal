"""Tests for item requests, team lead decisions and the release-time grant check.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3 and Appendix B.4, docs/records.md (approval checks)
"""

from collections.abc import Callable
from datetime import datetime

import pytest
from sqlalchemy import update

from eviseal.core import approval, codec
from eviseal.core.clock import FixedClock
from eviseal.core.errors import (
    AuthorizationError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
    StorageError,
)
from eviseal.core.keys import KeyRole
from eviseal.core.records import CustodyAction, CustodyEntry, CustodyResult, GrantAction, Role
from eviseal.core.results import CheckStatus
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import EvidenceItem, EvidenceItemVersion
from eviseal.server.db.models.requests import ApprovalGrant, ItemRequest
from eviseal.server.db.session import Database
from eviseal.server.services import approvals, cases, custody_log
from eviseal.server.services.approvals import GrantRefusedError, RequestList
from eviseal.server.services.context import Actor, RequestContext
from eviseal.server.signing import server_key
from support.accounts import CreateUser

CASE = "case-001"
ITEM = "item-001"
INTAKE_TIME = datetime.fromisoformat("2026-12-06T09:30:00+00:00")

ActAs = Callable[[str], RequestContext]


@pytest.fixture
def act_as(fixed_clock: FixedClock) -> ActAs:
    """Return a function that builds a request context for a user."""
    return lambda username: RequestContext(actor=Actor(username=username), clock=fixed_clock)


@pytest.fixture
def team(
    database: Database, admin_ctx: RequestContext, create_user: CreateUser, case_with_team: str
) -> str:
    """case-001 with a second team lead, someone off the case and item-001 v1 and v2."""
    create_user("leader.two")
    cases.assign_role(database, admin_ctx, case_id=CASE, username="leader.two", role=Role.LEADER)
    create_user("outsider.one")
    with database.scope() as session:
        session.add(EvidenceItem(case_id=CASE, item_id=ITEM, created_at=INTAKE_TIME))
        session.flush()
        for version in (1, 2):
            session.add(
                EvidenceItemVersion(
                    case_id=CASE,
                    item_id=ITEM,
                    version=version,
                    file_name="disk.img",
                    size=1024,
                    sha256="ab" * 32,
                    officer="officer.one",
                    intake_time=INTAKE_TIME,
                    coverage="opaque",
                    profile=None,
                    leaf_count=None,
                    merkle_root=None,
                    certificate_json="{}",
                    storage_ref=f"originals/{CASE}/{ITEM}-v{version}",
                    acquisition_details=None,
                    upload_id=None,
                )
            )
    return CASE


def ask(
    database: Database,
    settings: Settings,
    ctx: RequestContext,
    *,
    action: str = "download",
    version: int = 1,
    reason: str = "Needed to check the browser history.",
) -> approvals.RequestView:
    return approvals.request_item(
        database,
        settings,
        ctx,
        case_id=CASE,
        item_id=ITEM,
        version=version,
        action=action,
        reason=reason,
    )


def decide(
    database: Database,
    settings: Settings,
    ctx: RequestContext,
    request_id: str,
    *,
    approve: bool = True,
    note: str | None = None,
) -> approvals.Decision:
    return approvals.decide_request(
        database, settings, ctx, case_id=CASE, request_id=request_id, approve=approve, note=note
    )


def log_of(database: Database) -> list[CustodyEntry]:
    with database.scope() as session:
        return custody_log.case_log(session, CASE)


def stored_request(database: Database, request_id: str) -> ItemRequest:
    with database.scope() as session:
        row = session.get(ItemRequest, request_id)
        assert row is not None
        return row


# --- Requests ---------------------------------------------------------------


def test_an_investigator_request_starts_pending_and_is_logged(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    view = ask(database, server_settings, act_as("investigator.one"))

    assert view.status == "pending"
    assert view.requester == "investigator.one"
    assert view.action == GrantAction.DOWNLOAD
    assert view.reason == "Needed to check the browser history."
    assert view.request_id.startswith("request-")
    (entry,) = log_of(database)
    assert (entry.action, entry.result, entry.actor) == (
        CustodyAction.REQUEST,
        CustodyResult.SUCCESS,
        "investigator.one",
    )
    assert (entry.item_id, entry.version, entry.request_id) == (ITEM, 1, view.request_id)
    assert entry.details == {approval.REQUESTED_ACTION_DETAIL: "download"}
    # The typed reason stays out of the signed log, which an export carries.
    assert "browser" not in codec.canonicalize(entry).decode()
    assert stored_request(database, view.request_id).request_entry == entry.entry_number


def test_a_team_lead_may_request_too(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    assert ask(database, server_settings, act_as("leader.two")).status == "pending"


@pytest.mark.parametrize(
    ("username", "reason"),
    [("officer.one", "role"), ("outsider.one", "not_assigned")],
    ids=["seizing officer", "off the case"],
)
def test_a_refused_request_is_logged_as_denied(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    username: str,
    reason: str,
) -> None:
    with pytest.raises(AuthorizationError):
        ask(database, server_settings, act_as(username))

    (entry,) = log_of(database)
    assert (entry.action, entry.result, entry.actor) == (
        CustodyAction.REQUEST,
        CustodyResult.DENIED,
        username,
    )
    assert entry.details == {
        approvals.DENIAL_REASON_DETAIL: reason,
        approval.REQUESTED_ACTION_DETAIL: "download",
    }
    with database.scope() as session:
        assert session.query(ItemRequest).count() == 0


def test_a_request_on_a_missing_case_reveals_nothing(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    with pytest.raises(AuthorizationError, match="not assigned") as missing:
        approvals.request_item(
            database,
            server_settings,
            act_as("investigator.one"),
            case_id="case-404",
            item_id=ITEM,
            version=1,
            action="download",
            reason="A reason.",
        )
    with pytest.raises(AuthorizationError) as off_case:
        ask(database, server_settings, act_as("outsider.one"))
    assert str(missing.value).replace("case-404", CASE) == str(off_case.value)


def test_a_missing_item_version_is_not_found_and_not_logged(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    with pytest.raises(NotFoundError, match="version 3"):
        ask(database, server_settings, act_as("investigator.one"), version=3)
    assert log_of(database) == []


def test_the_same_pending_request_twice_is_a_conflict(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    investigator = act_as("investigator.one")
    ask(database, server_settings, investigator)
    with pytest.raises(ConflictError, match="already have a pending download request"):
        ask(database, server_settings, investigator)
    # Another action on the same item is its own request.
    assert ask(database, server_settings, investigator, action="export").status == "pending"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        pytest.param({"action": "delete"}, "action must be one of", id="unknown action"),
        pytest.param({"reason": "   "}, "Give a reason", id="blank reason"),
        pytest.param({"reason": "x" * 1001}, "1000 characters", id="reason too long"),
        pytest.param({"reason": "bad" + chr(0) + "byte"}, "control character", id="NUL"),
        pytest.param({"version": 0}, "whole number", id="version 0"),
        pytest.param({"version": True}, "whole number", id="version True"),
    ],
)
def test_request_input_rules(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    changes: dict[str, object],
    message: str,
) -> None:
    values: dict[str, object] = {
        "case_id": CASE,
        "item_id": ITEM,
        "version": 1,
        "action": "download",
        "reason": "A reason.",
    }
    values.update(changes)
    with pytest.raises(InvalidRequestError, match=message):
        approvals.request_item(
            database,
            server_settings,
            act_as("investigator.one"),
            **values,  # type: ignore[arg-type]
        )


def test_a_reason_may_span_lines(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    view = ask(database, server_settings, act_as("investigator.one"), reason="Line one.\nLine two.")
    assert view.reason == "Line one.\nLine two."


# --- Decisions --------------------------------------------------------------


def test_an_approval_signs_a_grant_tied_to_the_logged_request(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    request = ask(database, server_settings, act_as("investigator.one"))

    decision = decide(
        database, server_settings, act_as("leader.one"), request.request_id, note="Go ahead."
    )

    grant = decision.grant
    assert grant is not None
    key = server_key(server_settings, KeyRole.SYSTEM).verification_key()
    assert codec.verify(grant, key).status == CheckStatus.VERIFIED
    assert (grant.requester, grant.approver, grant.approver_role) == (
        "investigator.one",
        "leader.one",
        Role.LEADER,
    )
    assert (grant.item_id, grant.version, grant.permitted_action) == (
        ITEM,
        1,
        GrantAction.DOWNLOAD,
    )
    request_entry, approve_entry = log_of(database)
    # A1: the grant matches the signed request entry, requester included.
    assert approval.match_request(grant, request_entry).status == CheckStatus.VERIFIED
    assert (approve_entry.action, approve_entry.result, approve_entry.actor) == (
        CustodyAction.APPROVE,
        CustodyResult.SUCCESS,
        "leader.one",
    )
    assert approve_entry.request_id == request.request_id
    assert approve_entry.details[approvals.APPROVAL_ID_DETAIL] == grant.approval_id
    assert decision.request.status == "approved"
    assert decision.request.decided_by == "leader.one"
    assert decision.request.decision_note == "Go ahead."
    assert decision.request.approval_id == grant.approval_id
    assert stored_request(database, request.request_id).decision_entry == approve_entry.entry_number
    with database.scope() as session:
        row = session.get(ApprovalGrant, grant.approval_id)
        assert row is not None
        assert row.record_json == codec.canonicalize(grant).decode()


def test_self_approval_is_refused_and_logged_a4(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    request = ask(database, server_settings, act_as("leader.two"))

    with pytest.raises(AuthorizationError, match="another team lead"):
        decide(database, server_settings, act_as("leader.two"), request.request_id)

    denied = log_of(database)[-1]
    assert (denied.action, denied.result, denied.actor) == (
        CustodyAction.APPROVE,
        CustodyResult.DENIED,
        "leader.two",
    )
    assert denied.request_id == request.request_id
    assert denied.details[approvals.DENIAL_REASON_DETAIL] == "A4"
    assert stored_request(database, request.request_id).status == "pending"
    # Another team lead can still decide it.
    assert decide(database, server_settings, act_as("leader.one"), request.request_id).grant


@pytest.mark.parametrize(
    ("username", "reason"),
    [("investigator.one", "A5"), ("officer.one", "A5"), ("outsider.one", "A6")],
    ids=["investigator", "seizing officer", "off the case"],
)
def test_only_a_team_lead_on_the_case_may_decide(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    username: str,
    reason: str,
) -> None:
    request = ask(database, server_settings, act_as("leader.two"))

    for approve, custody_action in ((True, CustodyAction.APPROVE), (False, CustodyAction.REFUSE)):
        with pytest.raises(AuthorizationError):
            decide(
                database,
                server_settings,
                act_as(username),
                request.request_id,
                approve=approve,
                note="A reason.",
            )
        denied = log_of(database)[-1]
        assert (denied.action, denied.result, denied.actor) == (
            custody_action,
            CustodyResult.DENIED,
            username,
        )
        assert denied.details[approvals.DENIAL_REASON_DETAIL] == reason
    assert stored_request(database, request.request_id).status == "pending"


def test_an_admin_without_a_case_role_cannot_decide(
    database: Database, server_settings: Settings, team: str, act_as: ActAs, fixed_clock: FixedClock
) -> None:
    request = ask(database, server_settings, act_as("investigator.one"))
    admin = RequestContext(actor=Actor(username="admin.one", is_admin=True), clock=fixed_clock)
    with pytest.raises(AuthorizationError, match="not assigned"):
        decide(database, server_settings, admin, request.request_id)


def test_a_refusal_needs_a_reason_and_logs_a_refuse_entry(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    request = ask(database, server_settings, act_as("investigator.one"))
    leader = act_as("leader.one")

    with pytest.raises(InvalidRequestError, match="reason for refusing"):
        decide(database, server_settings, leader, request.request_id, approve=False)
    decision = decide(
        database,
        server_settings,
        leader,
        request.request_id,
        approve=False,
        note="Not needed for the case.",
    )

    assert decision.grant is None
    assert decision.request.status == "refused"
    assert decision.request.decision_note == "Not needed for the case."
    refuse = log_of(database)[-1]
    assert (refuse.action, refuse.result) == (CustodyAction.REFUSE, CustodyResult.SUCCESS)
    assert refuse.details == {approval.REQUESTED_ACTION_DETAIL: "download"}
    with database.scope() as session:
        assert session.query(ApprovalGrant).count() == 0


@pytest.mark.parametrize("first_approve", [True, False], ids=["approved", "refused"])
def test_a_decided_request_cannot_be_decided_again(
    database: Database, server_settings: Settings, team: str, act_as: ActAs, first_approve: bool
) -> None:
    request = ask(database, server_settings, act_as("investigator.one"))
    decide(
        database,
        server_settings,
        act_as("leader.one"),
        request.request_id,
        approve=first_approve,
        note="Decided.",
    )
    entries = len(log_of(database))

    with pytest.raises(ConflictError, match="already"):
        decide(database, server_settings, act_as("leader.two"), request.request_id)
    assert len(log_of(database)) == entries


def test_an_unknown_request_is_not_found(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    with pytest.raises(NotFoundError):
        decide(database, server_settings, act_as("leader.one"), "request-0000000000000000")
    assert log_of(database) == []


def test_a_request_row_changed_outside_the_server_is_not_signed(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    request = ask(database, server_settings, act_as("investigator.one"))
    with database.scope() as session:
        session.execute(
            update(ItemRequest)
            .where(ItemRequest.request_id == request.request_id)
            .values(requester="leader.two")
        )

    with pytest.raises(StorageError, match="no longer matches"):
        decide(database, server_settings, act_as("leader.one"), request.request_id)
    with database.scope() as session:
        assert session.query(ApprovalGrant).count() == 0


# --- The grant at release time ------------------------------------------------


def approved(
    database: Database,
    settings: Settings,
    act_as: ActAs,
    *,
    action: str = "download",
    version: int = 1,
) -> str:
    request = ask(database, settings, act_as("investigator.one"), action=action, version=version)
    grant = decide(database, settings, act_as("leader.one"), request.request_id).grant
    assert grant is not None
    return grant.approval_id


def check(
    database: Database,
    settings: Settings,
    approval_id: str,
    *,
    actor: str = "investigator.one",
    version: int = 1,
    action: GrantAction = GrantAction.DOWNLOAD,
    item_id: str = ITEM,
) -> None:
    with database.scope() as session:
        approvals.verify_grant(
            session,
            settings,
            case_id=CASE,
            approval_id=approval_id,
            actor=actor,
            item_id=item_id,
            version=version,
            action=action,
        )


def test_a_grant_covers_exactly_its_release(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    check(database, server_settings, approved(database, server_settings, act_as))


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        pytest.param({"actor": "leader.two"}, "A1", id="A1 another person"),
        pytest.param({"action": GrantAction.EXPORT}, "A3", id="A3 another action"),
        pytest.param({"version": 2}, "A7", id="A7 another version"),
        pytest.param({"item_id": "item-002"}, "item_mismatch", id="another item"),
    ],
)
def test_a_grant_never_covers_another_release(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    changes: dict[str, object],
    reason: str,
) -> None:
    approval_id = approved(database, server_settings, act_as)
    with pytest.raises(GrantRefusedError) as refused:
        check(database, server_settings, approval_id, **changes)  # type: ignore[arg-type]
    assert refused.value.reason == reason


def test_each_action_needs_its_own_approval(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    access = approved(database, server_settings, act_as, action="access")
    with pytest.raises(GrantRefusedError) as refused:
        check(database, server_settings, access, action=GrantAction.DOWNLOAD)
    assert refused.value.reason == "A3"
    check(database, server_settings, access, action=GrantAction.ACCESS)


def test_a_grant_lapses_when_its_team_lead_leaves_the_case(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    admin_ctx: RequestContext,
) -> None:
    approval_id = approved(database, server_settings, act_as)
    cases.remove_role(database, admin_ctx, case_id=CASE, username="leader.one", role=Role.LEADER)

    with pytest.raises(GrantRefusedError) as refused:
        check(database, server_settings, approval_id)
    assert refused.value.reason == "A6"


def test_an_unknown_grant_is_a2(database: Database, server_settings: Settings, team: str) -> None:
    with pytest.raises(GrantRefusedError) as refused:
        check(database, server_settings, "approval-0000000000000000")
    assert refused.value.reason == "A2"


def test_a_stored_grant_changed_outside_the_server_is_refused(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = approved(database, server_settings, act_as)
    with database.scope() as session:
        row = session.get(ApprovalGrant, approval_id)
        assert row is not None
        row.record_json = row.record_json.replace('"download"', '"export"')

    with pytest.raises(StorageError, match="fails its checks"):
        check(database, server_settings, approval_id, action=GrantAction.EXPORT)


# --- Lists ------------------------------------------------------------------


def test_the_three_lists(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    investigator, leader = act_as("investigator.one"), act_as("leader.one")
    first = ask(database, server_settings, investigator)
    second = ask(database, server_settings, investigator, action="export")
    own = ask(database, server_settings, leader, action="access")
    decide(database, server_settings, leader, first.request_id, approve=False, note="No.")

    def ids(ctx: RequestContext, which: RequestList) -> set[str]:
        return {view.request_id for view in approvals.list_requests(database, ctx, CASE, which)}

    assert ids(investigator, RequestList.MINE) == {first.request_id, second.request_id}
    assert ids(leader, RequestList.MINE) == {own.request_id}
    # A team lead's own pending request is listed too; the screen shows it
    # without buttons.
    assert ids(leader, RequestList.WAITING) == {second.request_id, own.request_id}
    assert ids(leader, RequestList.DECIDED) == {first.request_id}


@pytest.mark.parametrize(
    ("username", "which"),
    [
        ("investigator.one", RequestList.WAITING),
        ("investigator.one", RequestList.DECIDED),
        ("officer.one", RequestList.MINE),
        ("outsider.one", RequestList.MINE),
    ],
)
def test_who_may_see_which_list(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    username: str,
    which: RequestList,
) -> None:
    with pytest.raises(AuthorizationError):
        approvals.list_requests(database, act_as(username), CASE, which)


def test_the_live_roster_reads_the_case_assignments(database: Database, team: str) -> None:
    with database.scope() as session:
        roster = approvals.case_roster(session, CASE)
    assert roster.leaders == {"leader.one", "leader.two"}
    assert roster.investigators == {"investigator.one"}
    assert roster.export_actors == frozenset()
