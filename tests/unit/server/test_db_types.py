"""Tests for the UtcDateTime column type.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (database models)
"""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from eviseal.server.db.base import UtcDateTime
from eviseal.server.db.session import Database

RIYADH = timezone(timedelta(hours=3))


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
