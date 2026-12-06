"""Hooks that migrations/env.py gives Alembic when it compares or writes migrations.

render_item writes UtcDateTime columns with SQLAlchemy's own types, so a
generated migration never imports eviSeal code and still runs after the app
changes.

compare_type closes a gap in Alembic's MySQL type comparison: it ignores string
collations and fractional seconds. Without it, an ID column that lost
utf8mb4_0900_bin or a timestamp that lost DATETIME(6) would pass ``alembic
check`` and the migration test.

The hooks live here rather than in env.py so tests can import them; env.py
runs migrations as soon as it is imported.

Owner: Faisal Alhisan (@kwmx), task FAI-0
Design: docs/setup.md (database migrations, choosing a database)
"""

from typing import Any

from alembic.autogenerate.api import AutogenContext
from alembic.runtime.migration import MigrationContext
from sqlalchemy import Column, DateTime, String
from sqlalchemy.types import TypeDecorator, TypeEngine

from eviseal.server.db.base import MYSQL_DATETIME_PRECISION, UtcDateTime


def render_item(type_: str, obj: Any, autogen_context: AutogenContext) -> str | bool:
    """Write a UtcDateTime column as a plain timestamp, DATETIME(6) on MySQL.

    UtcDateTime only converts values in Python; the stored column is an
    ordinary timestamp. Returns False to let Alembic render everything else.
    """
    if type_ == "type" and isinstance(obj, UtcDateTime):
        autogen_context.imports.add("from sqlalchemy.dialects import mysql")
        return (
            f"sa.DateTime().with_variant(mysql.DATETIME(fsp={MYSQL_DATETIME_PRECISION}), 'mysql')"
        )
    return False


def compare_type(
    migration_context: MigrationContext,
    inspected_column: Column[Any],
    metadata_column: Column[Any],
    inspected_type: TypeEngine[Any],
    metadata_type: TypeEngine[Any],
) -> bool | None:
    """Report a MySQL column whose collation or fractional seconds differ from the model.

    A collation is compared only where the model sets one, as id_string does.
    Other text columns take the database's default collation, which the
    operator may have chosen, so a difference there is not drift.

    Returns True when they differ, and None to leave every other comparison,
    and every other database, to Alembic.
    """
    dialect = migration_context.dialect
    if dialect.name != "mysql":
        return None
    expected = metadata_type.dialect_impl(dialect)
    if isinstance(expected, TypeDecorator):
        expected = expected.impl_instance
    if isinstance(expected, String):
        wanted = getattr(expected, "collation", None)
        differs = wanted is not None and wanted != getattr(inspected_type, "collation", None)
    elif isinstance(expected, DateTime):
        differs = getattr(expected, "fsp", None) != getattr(inspected_type, "fsp", None)
    else:
        differs = False
    return True if differs else None
