"""Add upload tokens.

Revision ID: 7465c5332a67
Revises: 00c4b1e280b7
Created: 2026-12-07 09:28:29.095442

Creates upload_tokens: short-lived bearer tokens for the upload routes only,
each for one seizing officer and one case and tied to the session that asked
for it. Only the SHA-256 of each token is stored.

Owner: Faisal Alhisan (@kwmx)
Task: FAI-4
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "7465c5332a67"
down_revision: str | None = "00c4b1e280b7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply this migration."""
    op.create_table(
        "upload_tokens",
        sa.Column(
            "token_hash",
            sa.String(length=64).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=64), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "session_hash",
            sa.String(length=64).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=64), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "username",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "case_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "created_at", sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"), nullable=False
        ),
        sa.Column(
            "expires_at", sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["case_id"], ["cases.case_id"], name=op.f("fk_upload_tokens_case_id_cases")
        ),
        sa.ForeignKeyConstraint(
            ["username"], ["users.username"], name=op.f("fk_upload_tokens_username_users")
        ),
        sa.PrimaryKeyConstraint("token_hash", name=op.f("pk_upload_tokens")),
    )
    op.create_index(op.f("ix_upload_tokens_session_hash"), "upload_tokens", ["session_hash"])
    op.create_index(op.f("ix_upload_tokens_username"), "upload_tokens", ["username"])


def downgrade() -> None:
    """Undo this migration.

    Dropping a table drops its indexes. Dropping an index first fails on MySQL
    when a foreign key still uses it.
    """
    op.drop_table("upload_tokens")
