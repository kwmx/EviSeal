"""Declarative base class that every ORM model inherits from.

The naming convention gives every index and constraint a predictable name. Alembic
needs stable names to alter or drop constraints, and SQLite cannot change an
unnamed constraint at all.

Use UtcDateTime for every timestamp column. SQLite has no time zones and hands
back naive datetimes, which cannot be compared with the aware datetimes the rest
of eviSeal uses. UtcDateTime stores UTC and always returns an aware UTC value.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (database models)
"""

from datetime import UTC, datetime

from sqlalchemy import DateTime, Dialect, MetaData
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.types import TypeDecorator

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Base class for all case database tables."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class UtcDateTime(TypeDecorator[datetime]):
    """A timestamp stored as UTC and always read back as an aware UTC datetime."""

    impl = DateTime(timezone=False)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Convert an aware datetime to naive UTC for storage. Refuse naive input."""
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Store only timezone-aware datetimes.")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        """Mark a stored value as UTC again."""
        return None if value is None else value.replace(tzinfo=UTC)
