"""Declarative base class and the shared column types every ORM model uses.

The naming convention gives every index and constraint a predictable name. Alembic
needs stable names to alter or drop constraints, and SQLite cannot change an
unnamed constraint at all.

The server runs on SQLite, PostgreSQL and MySQL (docs/setup.md). Three column
types make the same model behave the same way on all of them:

- ``UtcDateTime`` for every timestamp. SQLite has no time zones and hands back
  naive datetimes, which cannot be compared with the aware datetimes the rest of
  eviSeal uses. UtcDateTime stores UTC and always returns an aware UTC value. On
  MySQL it is DATETIME(6): a plain DATETIME there rounds microseconds away.
- ``id_string(length)`` for IDs, usernames and hashes. MySQL's default collation
  ignores case, so "Case-1" and "case-1" would be one key there. On MySQL the
  column uses utf8mb4_0900_bin, which compares byte for byte and counts
  trailing spaces, as SQLite and PostgreSQL do. (The older utf8mb4_bin ignores
  trailing spaces, so "ab" and "ab " would still be one key.)
- ``long_text()`` for JSON documents that may pass 64 KiB, such as signed
  records and inventories. MySQL's TEXT holds at most 65,535 bytes and refuses
  anything longer, so on MySQL the column is LONGTEXT (up to 4 GiB). SQLite and
  PostgreSQL TEXT have no such limit.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (database models), docs/setup.md (choosing a database)
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, Dialect, MetaData, String, Text
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.types import TypeDecorator, TypeEngine

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

# MySQL collation that compares strings byte for byte, so case and trailing
# spaces matter (NO PAD). Needs MySQL 8.0.17 or later.
MYSQL_BINARY_COLLATION = "utf8mb4_0900_bin"

# Digits of fractional seconds MySQL keeps: 6 is microseconds, as Python has.
MYSQL_DATETIME_PRECISION = 6


class Base(DeclarativeBase):
    """Base class for all case database tables."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def id_string(length: int) -> String:
    """Return the column type for an ID, username or hash of up to ``length`` characters.

    IDs and hashes must compare case-sensitively on every database. Columns
    that only reference one through ForeignKey need no type of their own: they
    copy the referenced column's type.
    """
    return String(length).with_variant(
        mysql.VARCHAR(length, collation=MYSQL_BINARY_COLLATION), "mysql"
    )


def long_text() -> Text:
    """Return the column type for a JSON document that may pass MySQL's 64 KiB TEXT limit."""
    return Text().with_variant(mysql.LONGTEXT(), "mysql")


class UtcDateTime(TypeDecorator[datetime]):
    """A timestamp stored as UTC and always read back as an aware UTC datetime."""

    impl = DateTime(timezone=False)
    cache_ok = True

    def load_dialect_impl(self, dialect: Dialect) -> TypeEngine[Any]:
        """Use DATETIME(6) on MySQL so microseconds survive; a plain timestamp elsewhere."""
        if dialect.name == "mysql":
            return dialect.type_descriptor(mysql.DATETIME(fsp=MYSQL_DATETIME_PRECISION))
        return dialect.type_descriptor(DateTime(timezone=False))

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
