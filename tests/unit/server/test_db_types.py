"""Tests for the shared column types: UtcDateTime, id_string and long_text.

The tests that use the database run on every engine in CI (SQLite, PostgreSQL
and MySQL), so each one checks that the type behaves the same everywhere.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (database models), docs/setup.md (choosing a database)
"""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from eviseal.core.records import CustodyAction, CustodyResult
from eviseal.server.db.base import UtcDateTime
from eviseal.server.db.models.cases import Case
from eviseal.server.db.models.custody import CustodyRecord
from eviseal.server.db.session import Database
from eviseal.server.services import cases
from eviseal.server.services.context import RequestContext

RIYADH = timezone(timedelta(hours=3))

# Longer than MySQL's TEXT, which holds at most 65,535 bytes.
PAST_MYSQL_TEXT_LIMIT = 70_000


def test_aware_values_round_trip_as_utc(database: Database) -> None:
    column_type = UtcDateTime()
    stored = column_type.process_bind_param(
        datetime(2026, 12, 12, 12, 30, tzinfo=RIYADH), database.engine.dialect
    )
    assert stored == datetime(2026, 12, 12, 9, 30)  # naive UTC in the database
    loaded = column_type.process_result_value(stored, database.engine.dialect)
    assert loaded == datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
    assert loaded is not None and loaded.tzinfo is UTC


def test_naive_values_are_refused(database: Database) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        UtcDateTime().process_bind_param(datetime(2026, 12, 12, 9, 30), database.engine.dialect)


def test_timestamps_keep_microseconds(database: Database) -> None:
    # A plain MySQL DATETIME would round this to 09:30:16.
    created = datetime(2026, 12, 12, 9, 30, 15, 654321, tzinfo=UTC)
    with database.scope() as session:
        session.add(Case(case_id="case-001", title="Pilot case", created_at=created))
    with database.scope() as session:
        stored = session.get(Case, "case-001")
        assert stored is not None and stored.created_at == created


def test_ids_that_differ_only_in_case_are_different_ids(
    database: Database, admin_ctx: RequestContext
) -> None:
    # MySQL's default collation would treat these as one ID and refuse the second.
    cases.create_case(database, admin_ctx, case_id="Case-001", title="Upper case")
    cases.create_case(database, admin_ctx, case_id="case-001", title="Lower case")
    with database.scope() as session:
        assert session.scalar(select(Case).where(Case.case_id == "CASE-001")) is None
        lower = session.scalar(select(Case).where(Case.case_id == "case-001"))
        assert lower is not None and lower.title == "Lower case"


def test_ids_that_differ_only_in_trailing_spaces_are_different_ids(database: Database) -> None:
    # Service rules keep spaces out of IDs; the column must still not ignore them.
    # MySQL's utf8mb4_bin pads with spaces, so it would refuse the second row.
    now = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
    with database.scope() as session:
        session.add(Case(case_id="ab", title="Without space", created_at=now))
        session.add(Case(case_id="ab ", title="With space", created_at=now))
    with database.scope() as session:
        found = session.scalars(select(Case).where(Case.case_id == "ab ")).all()
        assert [case.title for case in found] == ["With space"]


def test_record_json_holds_more_than_64_kib(database: Database) -> None:
    record_json = '{"padding":"' + "x" * PAST_MYSQL_TEXT_LIMIT + '"}'
    now = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
    with database.scope() as session:
        session.add(Case(case_id="case-001", title="Pilot case", created_at=now))
        session.flush()
        session.add(
            CustodyRecord(
                case_id="case-001",
                entry_number=1,
                entry_hash="0" * 64,
                record_json=record_json,
                recorded_at=now,
                actor="officer.one",
                action=CustodyAction.INTAKE.value,
                result=CustodyResult.SUCCESS.value,
                item_id=None,
                version=None,
                request_id=None,
            )
        )
    with database.scope() as session:
        stored = session.get(CustodyRecord, ("case-001", 1))
        assert stored is not None and stored.record_json == record_json


def test_text_outside_ascii_round_trips(database: Database) -> None:
    # A non-utf8mb4 MySQL database would store these as "?" and break the record's hash.
    title = "قضية تجريبية 🔒"
    record_json = '{"note":"' + title + '"}'
    now = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
    with database.scope() as session:
        session.add(Case(case_id="case-001", title=title, created_at=now))
        session.flush()
        session.add(
            CustodyRecord(
                case_id="case-001",
                entry_number=1,
                entry_hash="0" * 64,
                record_json=record_json,
                recorded_at=now,
                actor="officer.one",
                action=CustodyAction.INTAKE.value,
                result=CustodyResult.SUCCESS.value,
                item_id=None,
                version=None,
                request_id=None,
            )
        )
    with database.scope() as session:
        case = session.get(Case, "case-001")
        stored = session.get(CustodyRecord, ("case-001", 1))
        assert case is not None and case.title == title
        assert stored is not None and stored.record_json == record_json
