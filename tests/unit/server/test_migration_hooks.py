"""Tests for the Alembic hooks in eviseal.server.db.migration_hooks.

The MySQL migration test only proves the schema matches the models if
compare_type really reports a lost collation or lost fractional seconds. These
tests check that without a MySQL server, using Alembic's offline context.

Owner: Faisal Alhisan (@kwmx), task FAI-0
Design: docs/setup.md (database migrations)
"""

from typing import Any

from alembic.autogenerate.api import AutogenContext
from alembic.runtime.migration import MigrationContext
from sqlalchemy import Column, String
from sqlalchemy.dialects import mysql, postgresql
from sqlalchemy.types import TypeEngine

from eviseal.server.db.base import UtcDateTime, id_string, long_text
from eviseal.server.db.migration_hooks import compare_type, render_item

MYSQL = MigrationContext.configure(dialect_name="mysql")
POSTGRESQL = MigrationContext.configure(dialect_name="postgresql")


def compare(
    context: MigrationContext, in_database: TypeEngine[Any], in_model: TypeEngine[Any]
) -> bool | None:
    """Run compare_type for one column: True means the types differ."""
    return compare_type(
        context, Column("value", in_database), Column("value", in_model), in_database, in_model
    )


def test_lost_binary_collation_is_reported_on_mysql() -> None:
    assert compare(MYSQL, mysql.VARCHAR(128), id_string(128)) is True
    # utf8mb4_bin ignores trailing spaces, so it does not count as the binary collation.
    padded = mysql.VARCHAR(128, charset="utf8mb4", collation="utf8mb4_bin")
    assert compare(MYSQL, padded, id_string(128)) is True
    reflected = mysql.VARCHAR(128, charset="utf8mb4", collation="utf8mb4_0900_bin")
    assert compare(MYSQL, reflected, id_string(128)) is None


def test_database_default_collation_is_not_drift_on_mysql() -> None:
    # A database created with another default collation gives every plain text
    # column that collation. Only columns whose model sets one are compared.
    for collation in ("utf8mb4_unicode_ci", "utf8mb4_0900_bin"):
        assert compare(MYSQL, mysql.VARCHAR(200, collation=collation), String(200)) is None
        assert compare(MYSQL, mysql.LONGTEXT(collation=collation), long_text()) is None
    lost = mysql.VARCHAR(128, collation="utf8mb4_unicode_ci")
    assert compare(MYSQL, lost, id_string(128)) is True


def test_lost_fractional_seconds_are_reported_on_mysql() -> None:
    assert compare(MYSQL, mysql.DATETIME(), UtcDateTime()) is True
    assert compare(MYSQL, mysql.DATETIME(fsp=6), UtcDateTime()) is None


def test_other_columns_and_databases_are_left_to_alembic() -> None:
    assert compare(MYSQL, mysql.VARCHAR(200), String(200)) is None
    assert compare(MYSQL, mysql.LONGTEXT(), long_text()) is None
    assert compare(POSTGRESQL, postgresql.VARCHAR(128), id_string(128)) is None


def test_utc_datetime_is_rendered_without_app_imports() -> None:
    autogen = AutogenContext(MYSQL, autogenerate=False)
    rendered = render_item("type", UtcDateTime(), autogen)
    assert rendered == "sa.DateTime().with_variant(mysql.DATETIME(fsp=6), 'mysql')"
    assert "from sqlalchemy.dialects import mysql" in autogen.imports
    assert render_item("type", String(10), autogen) is False
