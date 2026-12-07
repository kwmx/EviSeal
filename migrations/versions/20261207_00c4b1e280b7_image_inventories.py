"""Add image inventories.

Revision ID: 00c4b1e280b7
Revises: 003a0608deb5
Created: 2026-12-07 05:06:32.110196

Creates the inventories table. Each row holds the signed Inventory of one
indexed image version, with its coverage, profile, leaf count and Merkle root
repeated for listing. It references the version through (case_id, item_id,
version), like approvals and exports.

Owner: Adel Alrashdi (@adel14saad)
Task: ADL-3
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "00c4b1e280b7"
down_revision: str | None = "003a0608deb5"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply this migration."""
    op.create_table(
        "inventories",
        sa.Column(
            "case_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "item_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("coverage", sa.String(length=16), nullable=False),
        sa.Column("profile", sa.String(length=128), nullable=False),
        sa.Column("leaf_count", sa.BigInteger(), nullable=False),
        sa.Column(
            "merkle_root",
            sa.String(length=64).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=64), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "indexed_at", sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"), nullable=False
        ),
        sa.Column(
            "inventory_json", sa.Text().with_variant(mysql.LONGTEXT(), "mysql"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "item_id", "version"],
            ["item_versions.case_id", "item_versions.item_id", "item_versions.version"],
            name=op.f("fk_inventories_case_id_item_versions"),
        ),
        sa.PrimaryKeyConstraint("case_id", "item_id", "version", name=op.f("pk_inventories")),
    )


def downgrade() -> None:
    """Undo this migration."""
    op.drop_table("inventories")
