"""Add grant revocation to item requests.

Revision ID: d24576558b83
Revises: 85d9f094ca70
Created: 2026-12-07 02:14:37.111666

A team lead can withdraw the grant of an approved request. These columns record
who revoked it, when, why, and the custody entry that logged it.

Owner: Faisal Alhisan (@kwmx)
Task: FAI-6
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "d24576558b83"
down_revision: str | None = "85d9f094ca70"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply this migration."""
    with op.batch_alter_table("item_requests", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "revoked_by",
                sa.String(length=128).with_variant(
                    mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
                ),
                nullable=True,
            )
        )
        batch_op.add_column(
            sa.Column(
                "revoked_at",
                sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"),
                nullable=True,
            )
        )
        batch_op.add_column(sa.Column("revocation_reason", sa.String(length=1000), nullable=True))
        batch_op.add_column(sa.Column("revocation_entry", sa.Integer(), nullable=True))
        batch_op.create_foreign_key(
            batch_op.f("fk_item_requests_revoked_by_users"), "users", ["revoked_by"], ["username"]
        )


def downgrade() -> None:
    """Undo this migration."""
    with op.batch_alter_table("item_requests", schema=None) as batch_op:
        batch_op.drop_constraint(
            batch_op.f("fk_item_requests_revoked_by_users"), type_="foreignkey"
        )
        batch_op.drop_column("revocation_entry")
        batch_op.drop_column("revocation_reason")
        batch_op.drop_column("revoked_at")
        batch_op.drop_column("revoked_by")
