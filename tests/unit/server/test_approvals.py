"""Tests for item requests, team lead decisions and the release-time grant check.

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3 and Appendix B.4, docs/records.md (approval checks)
"""

import contextlib
import threading
from collections.abc import Callable
from datetime import datetime

import pytest
from sqlalchemy import update

from eviseal.core import approval, codec, custody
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
from eviseal.server.db.models.custody import CustodyRecord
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
    add_item(database, CASE, versions=(1, 2))
    return CASE


def add_item(database: Database, case_id: str, *, versions: tuple[int, ...] = (1,)) -> None:
    """Store item-001 in ``case_id`` with the given versions."""
    with database.scope() as session:
        session.add(EvidenceItem(case_id=case_id, item_id=ITEM, created_at=INTAKE_TIME))
        session.flush()
        for version in versions:
            session.add(
                EvidenceItemVersion(
                    case_id=case_id,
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
                    storage_ref=f"originals/{case_id}/{ITEM}-v{version}",
                    acquisition_details=None,
                    upload_id=None,
                )
            )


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
        pytest.param({"version": 2**31}, "whole number", id="version past 32 bits"),
        pytest.param({"reason": "x" + chr(0x9B) + "y"}, "control character", id="C1 control"),
        pytest.param({"reason": "x" + chr(0x202E) + "y"}, "control character", id="bidi override"),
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


@pytest.mark.parametrize("line_break", ["\n", "\r\n", "\r"], ids=["LF", "CRLF", "CR"])
def test_a_reason_may_span_lines(
    database: Database, server_settings: Settings, team: str, act_as: ActAs, line_break: str
) -> None:
    reason = f"Line one.{line_break}Line two."
    view = ask(database, server_settings, act_as("investigator.one"), reason=reason)
    assert view.reason == "Line one.\nLine two."


def test_an_oversized_version_is_refused_before_anything_is_logged(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    # The version columns are 32-bit on PostgreSQL and MySQL. A larger value
    # must not reach the database, where it would make the denial fail.
    for username in ("officer.one", "outsider.one", "investigator.one"):
        with pytest.raises(InvalidRequestError, match="2147483647"):
            ask(database, server_settings, act_as(username), version=2**31)
    assert log_of(database) == []


def test_a_refused_request_names_only_an_item_the_case_holds(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    officer = act_as("officer.one")
    with pytest.raises(AuthorizationError):
        approvals.request_item(
            database,
            server_settings,
            officer,
            case_id=CASE,
            item_id="text-of-my-choice",
            version=1,
            action="export",
            reason="A reason.",
        )
    with pytest.raises(AuthorizationError):
        ask(database, server_settings, officer)

    unknown, known = log_of(database)
    assert (unknown.item_id, unknown.version) == (None, None)
    assert (known.item_id, known.version) == (ITEM, 1)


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
    # No export role in the pilot: investigators and team leads may export,
    # each under export grants that name them.
    assert roster.export_actors == {"investigator.one", "leader.one", "leader.two"}


# --- Decisions: refusals, removed people and tampering ------------------------


def test_each_refused_decision_is_logged_once(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    request = ask(database, server_settings, act_as("leader.two"))
    for username in ("leader.two", "investigator.one", "outsider.one"):
        before = len(log_of(database))
        with pytest.raises(AuthorizationError):
            decide(database, server_settings, act_as(username), request.request_id)
        assert len(log_of(database)) == before + 1


def test_a_non_team_lead_learns_nothing_from_a_request_id(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    real = ask(database, server_settings, act_as("leader.two"))
    investigator = act_as("investigator.one")
    with pytest.raises(AuthorizationError) as unknown:
        decide(database, server_settings, investigator, "request-0000000000000000")
    with pytest.raises(AuthorizationError) as known:
        decide(database, server_settings, investigator, real.request_id)

    assert str(unknown.value) == str(known.value)
    unknown_entry, known_entry = log_of(database)[-2:]
    assert unknown_entry.details[approvals.DENIAL_REASON_DETAIL] == "A5"
    assert unknown_entry.request_id is None
    assert known_entry.request_id == real.request_id


def test_a_decision_on_a_missing_case_reveals_nothing(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    outsider = act_as("outsider.one")
    with pytest.raises(AuthorizationError) as missing:
        approvals.decide_request(
            database,
            server_settings,
            outsider,
            case_id="case-404",
            request_id="request-0000000000000000",
            approve=True,
            note=None,
        )
    with pytest.raises(AuthorizationError) as existing:
        decide(database, server_settings, outsider, "request-0000000000000000")
    assert str(missing.value).replace("case-404", CASE) == str(existing.value)


def test_a_request_from_someone_removed_can_only_be_refused(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    admin_ctx: RequestContext,
) -> None:
    request = ask(database, server_settings, act_as("investigator.one"))
    cases.remove_role(
        database, admin_ctx, case_id=CASE, username="investigator.one", role=Role.INVESTIGATOR
    )
    leader = act_as("leader.one")

    with pytest.raises(ConflictError, match="can only be refused"):
        decide(database, server_settings, leader, request.request_id)
    assert stored_request(database, request.request_id).status == "pending"
    refused = decide(
        database, server_settings, leader, request.request_id, approve=False, note="Left the case."
    )
    assert refused.request.status == "refused"


def test_a_forged_request_entry_is_never_signed(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    # Someone with database access rewrites the request row and its custody
    # entry, and recomputes the entry hash. Only the signature can tell.
    request = ask(database, server_settings, act_as("investigator.one"))
    with database.scope() as session:
        row = session.get(ItemRequest, request.request_id)
        assert row is not None
        stored = session.get(CustodyRecord, (CASE, row.request_entry))
        assert stored is not None
        forged = codec.parse_record(stored.record_json.encode(), CustodyEntry).model_copy(
            update={"actor": "leader.two"}
        )
        stored.record_json = codec.canonicalize(forged).decode()
        stored.entry_hash = custody.entry_hash(forged)
        stored.actor = "leader.two"
        row.requester = "leader.two"
    entries = len(log_of(database))

    with pytest.raises(StorageError, match="signature"):
        decide(database, server_settings, act_as("leader.one"), request.request_id)
    assert stored_request(database, request.request_id).status == "pending"
    assert len(log_of(database)) == entries
    with database.scope() as session:
        assert session.query(ApprovalGrant).count() == 0


def test_a_missing_request_entry_is_a_storage_error(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    request = ask(database, server_settings, act_as("investigator.one"))
    with database.scope() as session:
        session.execute(
            update(ItemRequest)
            .where(ItemRequest.request_id == request.request_id)
            .values(request_entry=999)
        )
    with pytest.raises(StorageError, match="no entry 999"):
        decide(database, server_settings, act_as("leader.one"), request.request_id)


def test_losing_a_decision_race_is_a_conflict(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    # Another decision moves the request out of pending after this one checked
    # its status: the conditional update finds nothing and nothing is written.
    request = ask(database, server_settings, act_as("investigator.one"))
    leader = act_as("leader.one")
    entries = len(log_of(database))
    with pytest.raises(ConflictError, match="just now"), database.scope() as session:
        row = session.get(ItemRequest, request.request_id)
        assert row is not None
        candidate = approvals._grant_for(
            row,
            approver="leader.one",
            ctx=leader,
            signer_key_id=server_key(server_settings, KeyRole.SYSTEM).key_id,
        )
        session.execute(
            update(ItemRequest)
            .where(ItemRequest.request_id == request.request_id)
            .values(status="refused")
            .execution_options(synchronize_session=False)
        )
        approvals._record_decision(
            session, server_settings, leader, row, candidate, approve=True, note=None
        )
    assert len(log_of(database)) == entries


# --- The grant at release time: people who left ------------------------------


@pytest.mark.parametrize(
    ("new_role", "reason"),
    [(None, "not_assigned"), (Role.SEIZING_OFFICER, "role")],
    ids=["removed", "now a seizing officer"],
)
def test_a_grant_lapses_when_its_requester_leaves(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    admin_ctx: RequestContext,
    new_role: Role | None,
    reason: str,
) -> None:
    approval_id = approved(database, server_settings, act_as)
    cases.remove_role(
        database, admin_ctx, case_id=CASE, username="investigator.one", role=Role.INVESTIGATOR
    )
    if new_role is not None:
        cases.assign_role(
            database, admin_ctx, case_id=CASE, username="investigator.one", role=new_role
        )

    with pytest.raises(GrantRefusedError) as refused:
        check(database, server_settings, approval_id)
    assert refused.value.reason == reason


def test_a_team_lead_moved_to_seizing_officer_is_a5_at_release(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    admin_ctx: RequestContext,
) -> None:
    approval_id = approved(database, server_settings, act_as)
    cases.remove_role(database, admin_ctx, case_id=CASE, username="leader.one", role=Role.LEADER)
    cases.assign_role(
        database, admin_ctx, case_id=CASE, username="leader.one", role=Role.SEIZING_OFFICER
    )

    with pytest.raises(GrantRefusedError) as refused:
        check(database, server_settings, approval_id)
    assert refused.value.reason == "A5"


def test_a_grant_from_another_case_is_a2(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    admin_ctx: RequestContext,
) -> None:
    cases.create_case(database, admin_ctx, case_id="case-002", title="Second case")
    for username, role in (("leader.one", Role.LEADER), ("investigator.one", Role.INVESTIGATOR)):
        cases.assign_role(database, admin_ctx, case_id="case-002", username=username, role=role)
    add_item(database, "case-002")
    other = approvals.request_item(
        database,
        server_settings,
        act_as("investigator.one"),
        case_id="case-002",
        item_id=ITEM,
        version=1,
        action="download",
        reason="A reason.",
    )
    grant = approvals.decide_request(
        database,
        server_settings,
        act_as("leader.one"),
        case_id="case-002",
        request_id=other.request_id,
        approve=True,
        note=None,
    ).grant
    assert grant is not None

    with pytest.raises(GrantRefusedError) as refused:
        check(database, server_settings, grant.approval_id)
    assert refused.value.reason == "A2"


def test_a_grant_whose_request_entry_is_gone_is_a_storage_error(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = approved(database, server_settings, act_as)
    with database.scope() as session:
        session.execute(update(ItemRequest).values(request_entry=999))
    with pytest.raises(StorageError, match="no entry 999"):
        check(database, server_settings, approval_id)


def test_lists_compare_by_value(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    ask(database, server_settings, act_as("investigator.one"))
    # A plain string from a caller other than the route still picks the list.
    views = approvals.list_requests(database, act_as("leader.one"), CASE, "waiting")  # type: ignore[arg-type]
    assert len(views) == 1


# --- Concurrency (PostgreSQL and MySQL) --------------------------------------


@pytest.fixture
def server_database(database: Database) -> Database:
    """The test database, when it is PostgreSQL or MySQL."""
    if database.engine.dialect.name == "sqlite":
        pytest.skip(
            "SQLite allows one writer at a time; these locks apply to PostgreSQL and MySQL."
        )
    return database


def run_together(*calls: Callable[[], object]) -> list[BaseException | None]:
    """Run each call in its own thread and return what each raised, if anything."""
    outcomes: list[BaseException | None] = [None] * len(calls)

    def run(index: int, call: Callable[[], object]) -> None:
        try:
            call()
        except BaseException as exc:
            outcomes[index] = exc

    threads = [threading.Thread(target=run, args=pair) for pair in enumerate(calls)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    return outcomes


def test_two_team_leads_approving_at_once_both_succeed(
    server_database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    investigator = act_as("investigator.one")
    first = ask(server_database, server_settings, investigator)
    second = ask(server_database, server_settings, investigator, action="export")
    # Hold both decisions just before they log, which is where taking the case
    # lock late used to deadlock. With the lock taken first, the second waits
    # at the start and the barrier times out instead.
    barrier = threading.Barrier(2, timeout=2)
    real_record = custody_log.record

    def held(*args: object, **kwargs: object) -> CustodyEntry:
        with contextlib.suppress(threading.BrokenBarrierError):
            barrier.wait()
        return real_record(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(custody_log, "record", held)
    outcomes = run_together(
        lambda: decide(server_database, server_settings, act_as("leader.one"), first.request_id),
        lambda: decide(server_database, server_settings, act_as("leader.two"), second.request_id),
    )

    assert outcomes == [None, None]
    with server_database.scope() as session:
        assert session.query(ApprovalGrant).count() == 2


def test_two_identical_requests_at_once_make_one(
    server_database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    barrier = threading.Barrier(2, timeout=2)
    real_has_pending = approvals._has_pending

    def held(*args: object) -> bool:
        found = real_has_pending(*args)  # type: ignore[arg-type]
        with contextlib.suppress(threading.BrokenBarrierError):
            barrier.wait()
        return found

    monkeypatch.setattr(approvals, "_has_pending", held)
    investigator = act_as("investigator.one")
    outcomes = run_together(
        lambda: ask(server_database, server_settings, investigator),
        lambda: ask(server_database, server_settings, investigator),
    )

    assert sorted(type(outcome).__name__ for outcome in outcomes) == ["ConflictError", "NoneType"]
    with server_database.scope() as session:
        assert session.query(ItemRequest).count() == 1


# ---------------------------------------------------------------------------
# clean_text, shared with intake's acquisition details
# ---------------------------------------------------------------------------

# Two bytes in UTF-8 per letter, so a character cap and a byte cap differ.
ARABIC_LETTER = chr(0x0645)


def test_clean_text_trims_and_joins_line_breaks() -> None:
    assert approvals.clean_text("  a\r\nb\rc\td  ", "note") == "a\nb\nc\td"
    assert approvals.clean_text("   ", "note") is None
    assert approvals.clean_text(None, "note") is None


def test_clean_text_caps_characters_or_bytes() -> None:
    text = ARABIC_LETTER * 6

    assert approvals.clean_text(text, "note", max_chars=6) == text
    with pytest.raises(InvalidRequestError, match="to 5 characters or fewer"):
        approvals.clean_text(text, "note", max_chars=5)
    assert approvals.clean_text(text, "statement", max_bytes=12) == text
    with pytest.raises(InvalidRequestError, match="statement to 11 bytes or fewer"):
        approvals.clean_text(text, "statement", max_bytes=11)


@pytest.mark.parametrize("char", [chr(0), chr(0x7F), chr(0x85), chr(0x202E), chr(0x2066)])
def test_clean_text_refuses_control_characters(char: str) -> None:
    with pytest.raises(InvalidRequestError, match="Remove the control character from the note"):
        approvals.clean_text(f"a{char}b", "note", max_chars=100)
