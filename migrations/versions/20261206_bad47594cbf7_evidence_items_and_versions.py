"""Add evidence items and item versions.

Revision ID: bad47594cbf7
Revises: 6b0e312b9694
Created: 2026-12-06 15:32:39.247181

Creates the items table and the item_versions table that intake fills. A
version's certificate_json holds the exact signed intake certificate; the
other columns repeat its fields for searching. Approvals, releases and exports
reference one version through (case_id, item_id, version). IDs and hashes use
the shared column types from #26, so the tables behave the same on SQLite,
PostgreSQL and MySQL.

Owner: Adel Alrashdi (@adel14saad)
Task: ADL-2
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "bad47594cbf7"
down_revision: str | None = "6b0e312b9694"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply this migration."""
    op.create_table(
        "items",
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
        sa.Column(
            "created_at", sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["case_id"], ["cases.case_id"], name=op.f("fk_items_case_id_cases")
        ),
        sa.PrimaryKeyConstraint("case_id", "item_id", name=op.f("pk_items")),
    )
    op.create_table(
        "item_versions",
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
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("size", sa.BigInteger(), nullable=False),
        sa.Column(
            "sha256",
            sa.String(length=64).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=64), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "officer",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "intake_time",
            sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"),
            nullable=False,
        ),
        sa.Column("coverage", sa.String(length=16), nullable=False),
        sa.Column("profile", sa.String(length=128), nullable=True),
        sa.Column("leaf_count", sa.BigInteger(), nullable=True),
        sa.Column(
            "merkle_root",
            sa.String(length=64).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=64), "mysql"
            ),
            nullable=True,
        ),
        sa.Column(
            "certificate_json", sa.Text().with_variant(mysql.LONGTEXT(), "mysql"), nullable=False
        ),
        sa.Column(
            "storage_ref",
            sa.String(length=512).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=512), "mysql"
            ),
            nullable=False,
        ),
        sa.Column("acquisition_details", sa.Text(), nullable=True),
        sa.Column(
            "upload_id",
            sa.String(length=64).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=64), "mysql"
            ),
            nullable=True,
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "item_id"],
            ["items.case_id", "items.item_id"],
            name=op.f("fk_item_versions_case_id_items"),
        ),
        sa.ForeignKeyConstraint(
            ["officer"], ["users.username"], name=op.f("fk_item_versions_officer_users")
        ),
        sa.ForeignKeyConstraint(
            ["upload_id"],
            ["upload_sessions.upload_id"],
            name=op.f("fk_item_versions_upload_id_upload_sessions"),
        ),
        sa.PrimaryKeyConstraint("case_id", "item_id", "version", name=op.f("pk_item_versions")),
    )


def downgrade() -> None:
    """Undo this migration."""
    op.drop_table("item_versions")
    op.drop_table("items")
