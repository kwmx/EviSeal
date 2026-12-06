"""Make IDs, timestamps and record JSON behave on MySQL as they do elsewhere.

Revision ID: 6b0e312b9694
Revises: 4c06d6b7298c
Created: 2026-12-06 23:28:20.515853

The first three migrations created plain VARCHAR, DATETIME and TEXT columns. On
MySQL those differ from SQLite and PostgreSQL in three ways, which this
migration fixes on MySQL only:

- ID and hash columns get the utf8mb4_bin collation, so they compare
  case-sensitively. MySQL's default collation ignores case.
- Timestamps become DATETIME(6), so microseconds are kept instead of rounded.
- Signed record JSON becomes LONGTEXT, so a record can pass TEXT's 64 KiB.

SQLite and PostgreSQL already store what the models describe
(eviseal.server.db.base), so the migration changes nothing there.

Owner: Faisal Alhisan (@kwmx)
Task: FAI-0
"""

from collections.abc import Sequence

from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "6b0e312b9694"
down_revision: str | None = "4c06d6b7298c"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

BINARY_COLLATION = "utf8mb4_bin"
DATETIME_PRECISION = 6

# (table, column, length, nullable) for every ID and hash column, including the
# columns that reference another table's ID.
ID_COLUMNS = [
    ("users", "username", 128, False),
    ("sessions", "token_hash", 64, False),
    ("sessions", "username", 128, False),
    ("cases", "case_id", 128, False),
    ("case_assignments", "case_id", 128, False),
    ("case_assignments", "username", 128, False),
    ("custody_entries", "case_id", 128, False),
    ("custody_entries", "entry_hash", 64, False),
    ("custody_entries", "actor", 128, False),
    ("custody_entries", "item_id", 128, True),
    ("custody_entries", "request_id", 128, True),
    ("checkpoints", "case_id", 128, False),
    ("checkpoints", "entry_hash", 64, False),
    ("upload_sessions", "upload_id", 64, False),
    ("upload_sessions", "owner", 128, False),
    ("upload_sessions", "case_id", 128, False),
    ("upload_sessions", "declared_sha256", 64, True),
]

# (table, column, nullable) for every timestamp column.
TIMESTAMP_COLUMNS = [
    ("users", "locked_until", True),
    ("users", "created_at", False),
    ("sessions", "created_at", False),
    ("sessions", "expires_at", False),
    ("sessions", "revoked_at", True),
    ("cases", "created_at", False),
    ("case_assignments", "assigned_at", False),
    ("custody_entries", "recorded_at", False),
    ("checkpoints", "issued_at", False),
    ("upload_sessions", "created_at", False),
    ("upload_sessions", "updated_at", False),
    ("upload_sessions", "expires_at", False),
]

# (table, column) for every column holding a signed record's JSON. All are NOT NULL.
JSON_COLUMNS = [
    ("custody_entries", "record_json"),
    ("checkpoints", "record_json"),
]


def _on_mysql() -> bool:
    """Say whether this run targets MySQL. Works in offline (--sql) mode too."""
    return op.get_context().dialect.name == "mysql"


def _change_id_collation(old: str | None, new: str | None) -> None:
    """Move every ID column from collation ``old`` to ``new``; None is the table's default.

    MySQL refuses to change a column on one side of a foreign key while the
    other side still has the old collation (error 3780). Checks are off for
    this migration's connection only, until both sides match again.
    """
    op.execute("SET FOREIGN_KEY_CHECKS = 0")
    try:
        for table, column, length, nullable in ID_COLUMNS:
            op.alter_column(
                table,
                column,
                existing_type=mysql.VARCHAR(length, collation=old),
                type_=mysql.VARCHAR(length, collation=new),
                existing_nullable=nullable,
            )
    finally:
        op.execute("SET FOREIGN_KEY_CHECKS = 1")


def upgrade() -> None:
    """Apply this migration."""
    if not _on_mysql():
        return
    _change_id_collation(None, BINARY_COLLATION)
    for table, column, nullable in TIMESTAMP_COLUMNS:
        op.alter_column(
            table,
            column,
            existing_type=mysql.DATETIME(),
            type_=mysql.DATETIME(fsp=DATETIME_PRECISION),
            existing_nullable=nullable,
        )
    for table, column in JSON_COLUMNS:
        op.alter_column(
            table,
            column,
            existing_type=mysql.TEXT(),
            type_=mysql.LONGTEXT(),
            existing_nullable=False,
        )


def downgrade() -> None:
    """Undo this migration.

    Microseconds are rounded away again, and MySQL refuses the downgrade if a
    stored record is longer than TEXT's 65,535 bytes.
    """
    if not _on_mysql():
        return
    for table, column in JSON_COLUMNS:
        op.alter_column(
            table,
            column,
            existing_type=mysql.LONGTEXT(),
            type_=mysql.TEXT(),
            existing_nullable=False,
        )
    for table, column, nullable in TIMESTAMP_COLUMNS:
        op.alter_column(
            table,
            column,
            existing_type=mysql.DATETIME(fsp=DATETIME_PRECISION),
            type_=mysql.DATETIME(),
            existing_nullable=nullable,
        )
    _change_id_collation(BINARY_COLLATION, None)
