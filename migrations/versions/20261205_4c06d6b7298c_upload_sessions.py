"""Add resumable upload sessions.

Revision ID: 4c06d6b7298c
Revises: 5f2b2f5f7cd6
Created: 2026-12-05 23:23:30.858242

Tracks uploads in progress. Sizes are BigInteger so files past 2 GiB fit.

Owner: Faisal Alhisan (@kwmx)
Task: FAI-4
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "4c06d6b7298c"
down_revision: str | None = "5f2b2f5f7cd6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply this migration."""
    op.create_table(
        "upload_sessions",
        sa.Column("upload_id", sa.String(length=64), nullable=False),
        sa.Column("owner", sa.String(length=128), nullable=False),
        sa.Column("case_id", sa.String(length=128), nullable=False),
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("declared_sha256", sa.String(length=64), nullable=True),
        sa.Column("length", sa.BigInteger(), nullable=False),
        sa.Column("received_bytes", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id"], ["cases.case_id"], name=op.f("fk_upload_sessions_case_id_cases")
        ),
        sa.ForeignKeyConstraint(
            ["owner"], ["users.username"], name=op.f("fk_upload_sessions_owner_users")
        ),
        sa.PrimaryKeyConstraint("upload_id", name=op.f("pk_upload_sessions")),
    )
    with op.batch_alter_table("upload_sessions", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_upload_sessions_owner"), ["owner"], unique=False)
        batch_op.create_index(batch_op.f("ix_upload_sessions_status"), ["status"], unique=False)


def downgrade() -> None:
    """Undo this migration."""
    with op.batch_alter_table("upload_sessions", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_upload_sessions_status"))
        batch_op.drop_index(batch_op.f("ix_upload_sessions_owner"))

    op.drop_table("upload_sessions")
