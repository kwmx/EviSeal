"""Add item requests and signed approvals.

Revision ID: 85d9f094ca70
Revises: bad47594cbf7
Created: 2026-12-07 00:45:19.542020

Creates item_requests, one row per request for one action on one item version,
and approvals, one signed grant per approved request. approvals.record_json
holds the exact signed bytes; the other columns are copies for listing. IDs
use the shared column types, so the tables behave the same on SQLite,
PostgreSQL and MySQL.

Owner: Faisal Alhisan (@kwmx)
Task: FAI-5
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "85d9f094ca70"
down_revision: str | None = "bad47594cbf7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply this migration."""
    op.create_table(
        "item_requests",
        sa.Column(
            "request_id",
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
            "item_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column(
            "requester",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=1000), nullable=False),
        sa.Column(
            "requested_at",
            sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"),
            nullable=False,
        ),
        sa.Column("request_entry", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column(
            "decided_by",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=True,
        ),
        sa.Column(
            "decided_at", sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"), nullable=True
        ),
        sa.Column("decision_note", sa.String(length=1000), nullable=True),
        sa.Column("decision_entry", sa.Integer(), nullable=True),
        sa.ForeignKeyConstraint(
            ["case_id", "item_id", "version"],
            ["item_versions.case_id", "item_versions.item_id", "item_versions.version"],
            name=op.f("fk_item_requests_case_id_item_versions"),
        ),
        sa.ForeignKeyConstraint(
            ["case_id"], ["cases.case_id"], name=op.f("fk_item_requests_case_id_cases")
        ),
        sa.ForeignKeyConstraint(
            ["decided_by"], ["users.username"], name=op.f("fk_item_requests_decided_by_users")
        ),
        sa.ForeignKeyConstraint(
            ["requester"], ["users.username"], name=op.f("fk_item_requests_requester_users")
        ),
        sa.PrimaryKeyConstraint("request_id", name=op.f("pk_item_requests")),
    )
    op.create_index(op.f("ix_item_requests_case_id"), "item_requests", ["case_id"])
    op.create_index(op.f("ix_item_requests_status"), "item_requests", ["status"])

    op.create_table(
        "approvals",
        sa.Column(
            "approval_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "request_id",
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
            "item_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column(
            "requester",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "approver",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column(
            "approved_at",
            sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"),
            nullable=False,
        ),
        sa.Column("record_json", sa.Text().with_variant(mysql.LONGTEXT(), "mysql"), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id"], ["cases.case_id"], name=op.f("fk_approvals_case_id_cases")
        ),
        sa.ForeignKeyConstraint(
            ["request_id"],
            ["item_requests.request_id"],
            name=op.f("fk_approvals_request_id_item_requests"),
        ),
        sa.PrimaryKeyConstraint("approval_id", name=op.f("pk_approvals")),
        sa.UniqueConstraint("request_id", name=op.f("uq_approvals_request_id")),
    )
    op.create_index(op.f("ix_approvals_case_id"), "approvals", ["case_id"])


def downgrade() -> None:
    """Undo this migration.

    Dropping a table drops its indexes. Dropping an index first fails on MySQL
    when a foreign key still uses it.
    """
    op.drop_table("approvals")
    op.drop_table("item_requests")
