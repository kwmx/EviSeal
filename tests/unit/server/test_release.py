"""Tests for working-copy release and grant revocation.

Owner: Faisal Alhisan (@kwmx), task FAI-6
Design: A4 section 3.3 and view 13, docs/security.md
"""

import hashlib
import os
import stat
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

import pytest

from eviseal.core import codec
from eviseal.core.clock import FixedClock
from eviseal.core.errors import (
    AuthorizationError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
    StorageError,
)
from eviseal.core.records import (
    CustodyAction,
    CustodyEntry,
    CustodyResult,
    Role,
)
from eviseal.server.config import Settings
from eviseal.server.db.models.evidence import EvidenceItemVersion
from eviseal.server.db.session import Database
from eviseal.server.services import approvals, cases, custody_log, release
from eviseal.server.services.approvals import GrantRefusedError, RequestList
from eviseal.server.services.context import Actor, RequestContext
from eviseal.server.storage.evidence_store import open_evidence_store
from support.accounts import CreateUser
from support.evidence import store_signed_item

CASE = "case-001"
ITEM = "item-001"
INTAKE_TIME = datetime.fromisoformat("2026-12-06T09:30:00+00:00")
CONTENT = {1: b"version one bytes\n" * 200, 2: b"version two bytes\n" * 300}

ActAs = Callable[[str], RequestContext]


@pytest.fixture
def act_as(fixed_clock: FixedClock) -> ActAs:
    """Return a function that builds a request context for a user."""
    return lambda username: RequestContext(actor=Actor(username=username), clock=fixed_clock)


@pytest.fixture
def team(
    database: Database,
    server_settings: Settings,
    admin_ctx: RequestContext,
    create_user: CreateUser,
    case_with_team: str,
    tmp_path: Path,
) -> str:
    """case-001 with a second team lead, someone off the case and a stored item."""
    create_user("leader.two")
    cases.assign_role(database, admin_ctx, case_id=CASE, username="leader.two", role=Role.LEADER)
    create_user("outsider.one")
    store_signed_item(
        database, server_settings, tmp_path, case_id=CASE, item_id=ITEM, contents=CONTENT
    )
    return CASE


def grant(
    database: Database,
    settings: Settings,
    act_as: ActAs,
    *,
    action: str = "download",
    version: int = 1,
    requester: str = "investigator.one",
) -> str:
    """Request and approve one action, and return the approval ID."""
    request = approvals.request_item(
        database,
        settings,
        act_as(requester),
        case_id=CASE,
        item_id=ITEM,
        version=version,
        action=action,
        reason="Needed for the report.",
    )
    decision = approvals.decide_request(
        database,
        settings,
        act_as("leader.one"),
        case_id=CASE,
        request_id=request.request_id,
        approve=True,
        note=None,
    )
    assert decision.grant is not None
    return decision.grant.approval_id


def download(
    database: Database,
    settings: Settings,
    ctx: RequestContext,
    approval_id: str,
    *,
    version: int = 1,
    case_id: str = CASE,
) -> release.ReleasedCopy:
    return release.release_working_copy(
        database,
        settings,
        ctx,
        case_id=case_id,
        item_id=ITEM,
        version=version,
        approval_id=approval_id,
    )


def log_of(database: Database) -> list[CustodyEntry]:
    with database.scope() as session:
        return custody_log.case_log(session, CASE)


def original(settings: Settings, version: int = 1) -> Path:
    return open_evidence_store(settings).original_path(CASE, ITEM, version)


# --- Release ------------------------------------------------------------------


def test_a_release_copies_the_original_and_logs_it(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = grant(database, server_settings, act_as)
    before = original(server_settings).stat()

    copy = download(database, server_settings, act_as("investigator.one"), approval_id)

    # The copy's hash equals the original's at intake, and it is a separate file.
    assert copy.path.read_bytes() == CONTENT[1]
    assert copy.sha256 == hashlib.sha256(CONTENT[1]).hexdigest()
    assert copy.size == len(CONTENT[1])
    assert copy.path != original(server_settings)
    assert copy.path.parent.name == CASE
    assert copy.path.name == copy.release_id
    # The original is unchanged and still read-only.
    after = original(server_settings).stat()
    assert original(server_settings).read_bytes() == CONTENT[1]
    assert (after.st_mtime_ns, after.st_size) == (before.st_mtime_ns, before.st_size)
    if os.name != "nt":
        assert not after.st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
    entry = log_of(database)[-1]
    assert (entry.action, entry.result, entry.actor) == (
        CustodyAction.RELEASE_COPY,
        CustodyResult.SUCCESS,
        "investigator.one",
    )
    assert (entry.item_id, entry.version) == (ITEM, 1)
    # No Accept, Hold or Reject decision belongs to a working copy.
    assert entry.details == {
        approvals.APPROVAL_ID_DETAIL: approval_id,
        release.RELEASE_ID_DETAIL: copy.release_id,
    }


def test_one_grant_can_be_used_again_until_revoked(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = grant(database, server_settings, act_as)
    investigator = act_as("investigator.one")
    first = download(database, server_settings, investigator, approval_id)
    second = download(database, server_settings, investigator, approval_id)
    assert first.release_id != second.release_id
    assert first.path.read_bytes() == second.path.read_bytes()


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        pytest.param("another version", "A7", id="A7 another version"),
        pytest.param("another user", "A1", id="A1 another user"),
        pytest.param("access only", "A3", id="A3 access grant"),
        pytest.param("unknown grant", "A2", id="A2 no grant"),
        pytest.param("revoked", "revoked", id="revoked grant"),
    ],
)
def test_a_release_the_grant_does_not_cover_is_refused_and_logged(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    make: str,
    reason: str,
) -> None:
    caller, version = "investigator.one", 1
    if make == "access only":
        approval_id = grant(database, server_settings, act_as, action="access")
    elif make == "unknown grant":
        approval_id = "approval-0000000000000000"
    else:
        approval_id = grant(database, server_settings, act_as)
    if make == "another version":
        version = 2
    elif make == "another user":
        caller = "leader.two"
    elif make == "revoked":
        approvals.revoke_grant(
            database,
            server_settings,
            act_as("leader.two"),
            case_id=CASE,
            approval_id=approval_id,
            reason="Granted by mistake.",
        )
    entries = len(log_of(database))

    with pytest.raises(GrantRefusedError) as refused:
        download(database, server_settings, act_as(caller), approval_id, version=version)

    assert refused.value.reason == reason
    log = log_of(database)
    assert len(log) == entries + 1
    denied = log[-1]
    assert (denied.action, denied.result, denied.actor) == (
        CustodyAction.RELEASE_COPY,
        CustodyResult.DENIED,
        caller,
    )
    assert denied.details[approvals.DENIAL_REASON_DETAIL] == reason
    assert (approvals.APPROVAL_ID_DETAIL in denied.details) is (make != "unknown grant")
    assert not list((server_settings.evidence_dir / "working").glob("**/release-*"))


@pytest.mark.parametrize(
    ("username", "reason"),
    [("officer.one", "role"), ("outsider.one", "not_assigned")],
    ids=["seizing officer", "off the case"],
)
def test_only_an_investigator_or_team_lead_may_download(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    username: str,
    reason: str,
) -> None:
    approval_id = grant(database, server_settings, act_as)
    with pytest.raises(AuthorizationError):
        download(database, server_settings, act_as(username), approval_id)
    denied = log_of(database)[-1]
    assert (denied.result, denied.actor) == (CustodyResult.DENIED, username)
    assert denied.details[approvals.DENIAL_REASON_DETAIL] == reason


def test_a_download_from_a_missing_case_reveals_nothing(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    outsider = act_as("outsider.one")
    with pytest.raises(AuthorizationError) as missing:
        download(
            database, server_settings, outsider, "approval-0000000000000000", case_id="case-404"
        )
    with pytest.raises(AuthorizationError) as existing:
        download(database, server_settings, outsider, "approval-0000000000000000")
    assert str(missing.value).replace("case-404", CASE) == str(existing.value)


def test_a_refusal_names_only_an_item_the_case_holds(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = grant(database, server_settings, act_as)
    with pytest.raises(GrantRefusedError):
        download(database, server_settings, act_as("investigator.one"), approval_id, version=9)
    denied = log_of(database)[-1]
    assert (denied.item_id, denied.version) == (None, None)


def test_an_oversized_version_is_refused_before_anything_is_logged(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = grant(database, server_settings, act_as)
    entries = len(log_of(database))
    with pytest.raises(InvalidRequestError):
        download(database, server_settings, act_as("investigator.one"), approval_id, version=2**31)
    assert len(log_of(database)) == entries


def test_a_changed_original_is_never_released_and_the_failure_is_logged(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = grant(database, server_settings, act_as)
    path = original(server_settings)
    path.chmod(stat.S_IRUSR | stat.S_IWUSR)
    path.write_bytes(b"tampered" + CONTENT[1][8:])
    entries = len(log_of(database))

    with pytest.raises(StorageError, match="does not match"):
        download(database, server_settings, act_as("investigator.one"), approval_id)

    log = log_of(database)
    assert len(log) == entries + 1
    failed = log[-1]
    assert (failed.action, failed.result) == (CustodyAction.RELEASE_COPY, CustodyResult.FAILED)
    assert failed.details[release.FAILURE_DETAIL] == "copy_failed"
    assert not list((server_settings.evidence_dir / "working").glob("**/release-*"))


def test_a_tampered_certificate_stops_the_release(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = grant(database, server_settings, act_as)
    with database.scope() as session:
        row = session.get(EvidenceItemVersion, (CASE, ITEM, 1))
        assert row is not None
        row.certificate_json = row.certificate_json.replace('"opaque"', '"complete"')
    with pytest.raises(StorageError, match="fails its checks"):
        download(database, server_settings, act_as("investigator.one"), approval_id)
    assert log_of(database)[-1].action == CustodyAction.APPROVE


# --- Revocation ---------------------------------------------------------------


def test_a_team_lead_revokes_a_grant(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = grant(database, server_settings, act_as)

    view = approvals.revoke_grant(
        database,
        server_settings,
        act_as("leader.one"),
        case_id=CASE,
        approval_id=approval_id,
        reason="The case no longer needs it.",
    )

    assert view.status == "revoked"
    assert (view.revoked_by, view.revocation_reason) == (
        "leader.one",
        "The case no longer needs it.",
    )
    assert view.approval_id == approval_id
    entry = log_of(database)[-1]
    # docs/records.md: a refuse entry carries the approval it withdraws.
    assert (entry.action, entry.result) == (CustodyAction.REFUSE, CustodyResult.SUCCESS)
    assert entry.details[approvals.APPROVAL_ID_DETAIL] == approval_id
    assert "no longer needs" not in codec.canonicalize(entry).decode()
    decided = approvals.list_requests(database, act_as("leader.one"), CASE, RequestList.DECIDED)
    assert [row.status for row in decided] == ["revoked"]


@pytest.mark.parametrize(
    ("username", "reason"),
    [("investigator.one", "A5"), ("outsider.one", "A6")],
    ids=["investigator", "off the case"],
)
def test_only_a_team_lead_may_revoke(
    database: Database,
    server_settings: Settings,
    team: str,
    act_as: ActAs,
    username: str,
    reason: str,
) -> None:
    approval_id = grant(database, server_settings, act_as)
    with pytest.raises(AuthorizationError):
        approvals.revoke_grant(
            database,
            server_settings,
            act_as(username),
            case_id=CASE,
            approval_id=approval_id,
            reason="No.",
        )
    denied = log_of(database)[-1]
    assert (denied.action, denied.result) == (CustodyAction.REFUSE, CustodyResult.DENIED)
    assert denied.details[approvals.DENIAL_REASON_DETAIL] == reason


def test_a_grant_is_revoked_once(
    database: Database, server_settings: Settings, team: str, act_as: ActAs
) -> None:
    approval_id = grant(database, server_settings, act_as)
    leader = act_as("leader.one")
    approvals.revoke_grant(
        database, server_settings, leader, case_id=CASE, approval_id=approval_id, reason="Once."
    )
    with pytest.raises(ConflictError, match="already revoked"):
        approvals.revoke_grant(
            database,
            server_settings,
            leader,
            case_id=CASE,
            approval_id=approval_id,
            reason="Twice.",
        )
    with pytest.raises(InvalidRequestError, match="reason for revoking"):
        approvals.revoke_grant(
            database, server_settings, leader, case_id=CASE, approval_id=approval_id, reason=" "
        )
    with pytest.raises(NotFoundError):
        approvals.revoke_grant(
            database,
            server_settings,
            leader,
            case_id=CASE,
            approval_id="approval-0000000000000000",
            reason="Unknown.",
        )
