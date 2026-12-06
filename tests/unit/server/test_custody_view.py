"""Tests for reading a case's custody log and issuing checkpoints on request.

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: A4 section 3.2 and view 06
"""

from pathlib import Path

import pytest
from sqlalchemy import update

from eviseal.core import codec, custody
from eviseal.core.clock import FixedClock
from eviseal.core.custody import CustodyEvent
from eviseal.core.errors import (
    AuthorizationError,
    InvalidRequestError,
    StorageError,
)
from eviseal.core.keys import KeyRole, load_verification_key
from eviseal.core.records import CustodyAction, CustodyEntry, CustodyResult, Role
from eviseal.core.results import CheckStatus
from eviseal.server.config import Settings
from eviseal.server.db.models.custody import CheckpointRecord, CustodyRecord
from eviseal.server.db.session import Database
from eviseal.server.services import cases, custody_log, custody_view
from eviseal.server.services.context import Actor, RequestContext
from support.accounts import CreateUser

CASE = "case-001"


def as_user(username: str, clock: FixedClock) -> RequestContext:
    return RequestContext(actor=Actor(username=username, is_admin=False), clock=clock)


@pytest.fixture
def logged_case(database: Database, server_settings: Settings, case_with_team: str) -> str:
    """case-001 with four entries: two for item-001, one for item-002, one case-wide."""
    with database.scope() as session:
        for item_id in ("item-001", "item-002", "item-001", None):
            event = CustodyEvent(
                case_id=case_with_team,
                time="2026-12-12T09:30:00Z",
                actor="officer.one",
                action=CustodyAction.INTAKE,
                result=CustodyResult.SUCCESS,
                item_id=item_id,
                version=1 if item_id else None,
            )
            custody_log.record(session, server_settings, event)
    return case_with_team


@pytest.mark.parametrize("username", ["officer.one", "investigator.one", "leader.one"])
def test_every_case_role_can_read_the_log(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    logged_case: str,
    username: str,
) -> None:
    view = custody_view.read_case_log(
        database, server_settings, as_user(username, fixed_clock), logged_case
    )
    assert [logged.entry.entry_number for logged in view.entries] == [1, 2, 3, 4]
    for logged in view.entries:
        assert logged.entry_hash == custody.entry_hash(logged.entry)
    assert view.latest_checkpoint is None


def test_item_filter_keeps_only_that_items_entries(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, logged_case: str
) -> None:
    view = custody_view.read_case_log(
        database,
        server_settings,
        as_user("investigator.one", fixed_clock),
        logged_case,
        item_id="item-001",
    )
    assert [logged.entry.entry_number for logged in view.entries] == [1, 3]


def test_an_administrator_without_a_role_cannot_read_the_log(
    database: Database, server_settings: Settings, admin_ctx: RequestContext, logged_case: str
) -> None:
    with pytest.raises(AuthorizationError):
        custody_view.read_case_log(database, server_settings, admin_ctx, logged_case)


def test_refusal_is_the_same_for_a_missing_case(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    logged_case: str,
    create_user: CreateUser,
) -> None:
    create_user("outsider.one")
    outsider = as_user("outsider.one", fixed_clock)
    with pytest.raises(AuthorizationError) as on_real:
        custody_view.read_case_log(database, server_settings, outsider, logged_case)
    with pytest.raises(AuthorizationError) as on_missing:
        custody_view.read_case_log(database, server_settings, outsider, "case-999")
    assert type(on_real.value) is type(on_missing.value)


@pytest.mark.parametrize(("case_id", "item_id"), [("../case", None), (CASE, "item 1")])
def test_malformed_ids_are_refused(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    logged_case: str,
    case_id: str,
    item_id: str,
) -> None:
    with pytest.raises(InvalidRequestError):
        custody_view.read_case_log(
            database, server_settings, as_user("leader.one", fixed_clock), case_id, item_id=item_id
        )


@pytest.mark.parametrize(
    "doctor",
    [
        lambda stored: stored.replace("officer.one", "leader.one"),  # still valid, wrong hash
        lambda _stored: '{"edited": true}',  # no longer a custody entry at all
    ],
)
def test_a_doctored_row_fails_the_read_as_a_storage_error(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    logged_case: str,
    doctor: object,
) -> None:
    with database.scope() as session:
        row = session.get(CustodyRecord, (logged_case, 2))
        assert row is not None
        session.execute(
            update(CustodyRecord)
            .where(CustodyRecord.case_id == logged_case, CustodyRecord.entry_number == 2)
            .values(record_json=doctor(row.record_json))  # type: ignore[operator]
        )
    with pytest.raises(StorageError):
        custody_view.read_case_log(
            database, server_settings, as_user("leader.one", fixed_clock), logged_case
        )


def test_a_leader_issues_a_checkpoint_that_the_log_then_shows(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    logged_case: str,
    server_key_files: Path,
) -> None:
    leader = as_user("leader.one", fixed_clock)
    signed = custody_view.issue_checkpoint_as_leader(database, server_settings, leader, logged_case)
    public = load_verification_key(
        server_key_files / "checkpoint.pub.json", frozenset({KeyRole.CHECKPOINT})
    )
    assert codec.verify(signed, public).status is CheckStatus.VERIFIED
    assert signed.entry_number == 4

    view = custody_view.read_case_log(database, server_settings, leader, logged_case)
    assert view.latest_checkpoint == signed
    assert signed.entry_hash == view.entries[-1].entry_hash


def test_the_newest_checkpoint_is_the_one_shown(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, logged_case: str
) -> None:
    leader = as_user("leader.one", fixed_clock)
    custody_view.issue_checkpoint_as_leader(database, server_settings, leader, logged_case)
    fixed_clock.advance(60)
    newer = custody_view.issue_checkpoint_as_leader(database, server_settings, leader, logged_case)
    assert (
        custody_view.read_case_log(database, server_settings, leader, logged_case).latest_checkpoint
        == newer
    )


@pytest.mark.parametrize("username", ["officer.one", "investigator.one"])
def test_only_a_leader_issues_checkpoints(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    logged_case: str,
    username: str,
) -> None:
    with pytest.raises(AuthorizationError, match="team lead"):
        custody_view.issue_checkpoint_as_leader(
            database, server_settings, as_user(username, fixed_clock), logged_case
        )


def test_a_removed_leader_can_no_longer_issue(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    admin_ctx: RequestContext,
    logged_case: str,
) -> None:
    cases.remove_role(
        database, admin_ctx, case_id=logged_case, username="leader.one", role=Role.LEADER
    )
    with pytest.raises(AuthorizationError):
        custody_view.issue_checkpoint_as_leader(
            database, server_settings, as_user("leader.one", fixed_clock), logged_case
        )


def test_an_empty_log_has_nothing_to_vouch_for(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, case_with_team: str
) -> None:
    with pytest.raises(InvalidRequestError, match="no custody entries"):
        custody_view.issue_checkpoint_as_leader(
            database, server_settings, as_user("leader.one", fixed_clock), case_with_team
        )


def test_a_doctored_checkpoint_row_fails_as_a_storage_error(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, logged_case: str
) -> None:
    leader = as_user("leader.one", fixed_clock)
    custody_view.issue_checkpoint_as_leader(database, server_settings, leader, logged_case)
    with database.scope() as session:
        session.execute(update(CheckpointRecord).values(record_json='{"edited": true}'))
    with pytest.raises(StorageError):
        custody_view.read_case_log(database, server_settings, leader, logged_case)


def test_the_reply_carries_the_chain_status(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    logged_case: str,
) -> None:
    view = custody_view.read_case_log(
        database, server_settings, as_user("officer.one", fixed_clock), logged_case
    )
    assert view.chain_check is not None
    assert view.chain_check.status == CheckStatus.VERIFIED
    # The status covers the whole log even when one item's entries are shown.
    filtered = custody_view.read_case_log(
        database,
        server_settings,
        as_user("officer.one", fixed_clock),
        logged_case,
        item_id="item-002",
    )
    assert len(filtered.entries) == 1
    assert filtered.chain_check == view.chain_check


def test_an_entry_rewritten_with_a_new_hash_fails_the_chain_status(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    logged_case: str,
) -> None:
    # The stored-row checks pass, because the hash was recomputed; only the
    # signature and the next entry's link show the change.
    with database.scope() as session:
        row = session.get(CustodyRecord, (logged_case, 2))
        assert row is not None
        entry = codec.parse_record(row.record_json.encode(), CustodyEntry)
        forged = entry.model_copy(update={"actor": "leader.one"})
        row.record_json = codec.canonicalize(forged).decode()
        row.entry_hash = custody.entry_hash(forged)
        row.actor = "leader.one"

    view = custody_view.read_case_log(
        database, server_settings, as_user("officer.one", fixed_clock), logged_case
    )
    assert view.chain_check is not None
    assert (view.chain_check.status, view.chain_check.reason) == (CheckStatus.FAILED, "C2")


def test_an_empty_log_has_no_chain_status(
    database: Database,
    server_settings: Settings,
    fixed_clock: FixedClock,
    case_with_team: str,
) -> None:
    view = custody_view.read_case_log(
        database, server_settings, as_user("officer.one", fixed_clock), case_with_team
    )
    assert view.chain_check is None
