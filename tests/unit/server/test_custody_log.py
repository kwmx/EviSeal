"""Tests for storing and reading each case's custody log.

Owner: Faisal Alhisan (@kwmx)
Design: A4 section 3.2, docs/records.md (custody chain)
"""

import pytest
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from eviseal.core import codec, custody
from eviseal.core.clock import FixedClock
from eviseal.core.constants import ZERO_HASH
from eviseal.core.errors import AuthorizationError, ConflictError, NotFoundError, StorageError
from eviseal.core.records import CustodyAction, CustodyEntry, CustodyResult
from eviseal.server.config import Settings
from eviseal.server.db.models.cases import Case
from eviseal.server.db.models.custody import CustodyRecord
from eviseal.server.db.session import Database
from eviseal.server.services import cases, custody_log
from eviseal.server.services.context import Actor, RequestContext


@pytest.fixture
def ctx(fixed_clock: FixedClock) -> RequestContext:
    return RequestContext(actor=Actor(username="investigator.one"), clock=fixed_clock)


def log_request(
    session: Session, settings: Settings, ctx: RequestContext, case_id: str
) -> CustodyEntry:
    event = custody_log.new_event(
        ctx,
        case_id=case_id,
        action=CustodyAction.REQUEST,
        result=CustodyResult.SUCCESS,
        item_id="item-001",
        version=1,
        request_id="request-001",
    )
    return custody_log.record(session, settings, event)


def test_new_event_uses_the_actor_and_clock(ctx: RequestContext) -> None:
    event = custody_log.new_event(
        ctx, case_id="case-001", action=CustodyAction.INTAKE, result=CustodyResult.SUCCESS
    )
    assert (event.actor, event.time) == ("investigator.one", "2026-12-12T09:30:00Z")


def test_entries_are_numbered_linked_and_read_back(
    database: Database, server_settings: Settings, ctx: RequestContext, case_with_team: str
) -> None:
    with database.scope() as session:
        written = [log_request(session, server_settings, ctx, case_with_team) for _ in range(3)]
    with database.scope() as session:
        stored = custody_log.case_log(session, case_with_team)
        tip = custody_log.log_tip(session, case_with_team)
    assert stored == written
    assert tip == written[-1]
    assert stored[0].previous_entry_hash == ZERO_HASH
    assert stored[2].previous_entry_hash == custody.entry_hash(stored[1])


def test_stored_json_is_the_exact_signed_bytes(
    database: Database, server_settings: Settings, ctx: RequestContext, case_with_team: str
) -> None:
    with database.scope() as session:
        entry = log_request(session, server_settings, ctx, case_with_team)
    with database.scope() as session:
        row = session.scalars(select(CustodyRecord)).one()
    assert row.record_json.encode() == codec.canonicalize(entry)
    assert row.entry_hash == custody.entry_hash(entry)
    assert (row.actor, row.action, row.item_id) == ("investigator.one", "request", "item-001")


def test_entry_rolls_back_with_its_unit_of_work(
    database: Database, server_settings: Settings, ctx: RequestContext, case_with_team: str
) -> None:
    with pytest.raises(RuntimeError), database.scope() as session:
        log_request(session, server_settings, ctx, case_with_team)
        raise RuntimeError("the change this entry records failed")
    with database.scope() as session:
        assert custody_log.case_log(session, case_with_team) == []


def test_denial_survives_the_failed_request(
    database: Database, server_settings: Settings, ctx: RequestContext, case_with_team: str
) -> None:
    # The pattern from service rule 3: check, log the denial in its own unit of
    # work, then raise so the request's unit of work rolls back.
    denied = custody_log.new_event(
        ctx,
        case_id=case_with_team,
        action=CustodyAction.RELEASE_COPY,
        result=CustodyResult.DENIED,
        item_id="item-001",
        version=1,
    )
    with pytest.raises(AuthorizationError), database.scope():
        custody_log.record_denial(database, server_settings, denied)
        raise AuthorizationError("You hold no download grant for this item.")
    with database.scope() as session:
        stored = custody_log.case_log(session, case_with_team)
    assert [(entry.action, entry.result) for entry in stored] == [
        (CustodyAction.RELEASE_COPY, CustodyResult.DENIED)
    ]


def test_record_denial_only_takes_denials(
    database: Database, server_settings: Settings, ctx: RequestContext, case_with_team: str
) -> None:
    allowed = custody_log.new_event(
        ctx, case_id=case_with_team, action=CustodyAction.REQUEST, result=CustodyResult.SUCCESS
    )
    with pytest.raises(ValueError, match="DENIED"):
        custody_log.record_denial(database, server_settings, allowed)


def test_unknown_case_is_not_found(
    database: Database, server_settings: Settings, ctx: RequestContext
) -> None:
    with pytest.raises(NotFoundError), database.scope() as session:
        log_request(session, server_settings, ctx, "case-999")


def test_colliding_entry_number_is_a_conflict(
    database: Database,
    server_settings: Settings,
    ctx: RequestContext,
    case_with_team: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with database.scope() as session:
        log_request(session, server_settings, ctx, case_with_team)
    # Pretend another request read the log before entry 1 was written.
    monkeypatch.setattr(custody_log, "log_tip", lambda _session, _case_id: None)
    with pytest.raises(ConflictError, match="same moment"), database.scope() as session:
        log_request(session, server_settings, ctx, case_with_team)


def test_edited_row_is_caught_on_read(
    database: Database, server_settings: Settings, ctx: RequestContext, case_with_team: str
) -> None:
    with database.scope() as session:
        entry = log_request(session, server_settings, ctx, case_with_team)
    tampered = codec.canonicalize(entry).decode().replace("investigator.one", "investigator.two")
    with database.scope() as session:
        session.execute(update(CustodyRecord).values(record_json=tampered))
    with pytest.raises(StorageError, match="does not match"), database.scope() as session:
        custody_log.case_log(session, case_with_team)


def test_lock_is_taken_even_when_the_case_is_already_loaded(
    database: Database,
    server_settings: Settings,
    ctx: RequestContext,
    case_with_team: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[dict[str, object]] = []
    original_get = Session.get

    def spy(self: Session, entity: object, ident: object, **kwargs: object) -> object:
        if entity is Case:
            calls.append(kwargs)
        return original_get(self, entity, ident, **kwargs)  # type: ignore[call-overload]

    monkeypatch.setattr(Session, "get", spy)
    with database.scope() as session:
        session.get(Case, case_with_team)  # the caller looked at the case first
        log_request(session, server_settings, ctx, case_with_team)
    assert {"with_for_update": True, "populate_existing": True} in calls


# ---------------------------------------------------------------------------
# Rows changed directly in the database. The case and number columns are not
# signed, so read-back compares them with the signed entry and checks numbering.
# ---------------------------------------------------------------------------


def write_entries(
    database: Database, settings: Settings, ctx: RequestContext, case_id: str, count: int
) -> None:
    with database.scope() as session:
        for _ in range(count):
            log_request(session, settings, ctx, case_id)


def test_renumbered_row_stops_reads_and_appends(
    database: Database, server_settings: Settings, ctx: RequestContext, case_with_team: str
) -> None:
    write_entries(database, server_settings, ctx, case_with_team, 2)
    with database.scope() as session:
        session.execute(
            update(CustodyRecord).where(CustodyRecord.entry_number == 1).values(entry_number=3)
        )
    with pytest.raises(StorageError, match="holds entry 1"), database.scope() as session:
        custody_log.log_tip(session, case_with_team)
    with pytest.raises(StorageError, match="holds entry 1"), database.scope() as session:
        custody_log.case_log(session, case_with_team)
    # The append reports the corruption instead of a misleading timing conflict.
    with pytest.raises(StorageError), database.scope() as session:
        log_request(session, server_settings, ctx, case_with_team)


def test_row_moved_to_another_case_is_caught(
    database: Database,
    server_settings: Settings,
    ctx: RequestContext,
    case_with_team: str,
    admin_ctx: RequestContext,
) -> None:
    cases.create_case(database, admin_ctx, case_id="case-002", title="Other case")
    write_entries(database, server_settings, ctx, case_with_team, 1)
    with database.scope() as session:
        session.execute(update(CustodyRecord).values(case_id="case-002"))
    with pytest.raises(StorageError, match="of case case-001"), database.scope() as session:
        custody_log.case_log(session, "case-002")


def test_deleted_row_is_caught(
    database: Database, server_settings: Settings, ctx: RequestContext, case_with_team: str
) -> None:
    write_entries(database, server_settings, ctx, case_with_team, 3)
    with database.scope() as session:
        session.execute(delete(CustodyRecord).where(CustodyRecord.entry_number == 2))
    with pytest.raises(StorageError, match="jumps from entry 1 to entry 3"), database.scope() as s:
        custody_log.case_log(s, case_with_team)
    with pytest.raises(StorageError, match="entries are missing"), database.scope() as session:
        custody_log.log_tip(session, case_with_team)
