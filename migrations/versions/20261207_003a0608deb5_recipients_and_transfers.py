"""Add named recipients, transfers and transfer items.

Revision ID: 003a0608deb5
Revises: d24576558b83
Created: 2026-12-07 03:04:29.754720

case_recipients names the receiving teams a case's exports may go to and
whether each may receive the full case log. transfers records each released
export ZIP, and transfer_items the item versions and export grants it carried.

Owner: Faisal Alhisan (@kwmx)
Task: FAI-8
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import mysql

revision: str = "003a0608deb5"
down_revision: str | None = "d24576558b83"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Apply this migration."""
    op.create_table(
        "case_recipients",
        sa.Column(
            "case_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "recipient_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("full_log_allowed", sa.Boolean(), nullable=False),
        sa.Column(
            "added_by",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "added_at", sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["case_id"], ["cases.case_id"], name=op.f("fk_case_recipients_case_id_cases")
        ),
        sa.PrimaryKeyConstraint("case_id", "recipient_id", name=op.f("pk_case_recipients")),
    )
    op.create_table(
        "transfers",
        sa.Column(
            "transfer_id",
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
            "recipient_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "export_actor",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.Column(
            "exported_at",
            sa.DateTime().with_variant(mysql.DATETIME(fsp=6), "mysql"),
            nullable=False,
        ),
        sa.Column("export_entry", sa.Integer(), nullable=False),
        sa.Column("checkpoint_id", sa.Integer(), nullable=False),
        sa.Column(
            "zip_sha256",
            sa.String(length=64).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=64), "mysql"
            ),
            nullable=False,
        ),
        sa.Column("zip_length", sa.BigInteger(), nullable=False),
        sa.Column("member_count", sa.Integer(), nullable=False),
        sa.Column(
            "manifest_json", sa.Text().with_variant(mysql.LONGTEXT(), "mysql"), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "recipient_id"],
            ["case_recipients.case_id", "case_recipients.recipient_id"],
            name=op.f("fk_transfers_case_id_case_recipients"),
        ),
        sa.ForeignKeyConstraint(
            ["case_id"], ["cases.case_id"], name=op.f("fk_transfers_case_id_cases")
        ),
        sa.ForeignKeyConstraint(
            ["checkpoint_id"],
            ["checkpoints.checkpoint_id"],
            name=op.f("fk_transfers_checkpoint_id_checkpoints"),
        ),
        sa.ForeignKeyConstraint(
            ["export_actor"], ["users.username"], name=op.f("fk_transfers_export_actor_users")
        ),
        sa.PrimaryKeyConstraint("transfer_id", name=op.f("pk_transfers")),
    )
    op.create_index(op.f("ix_transfers_case_id"), "transfers", ["case_id"])

    op.create_table(
        "transfer_items",
        sa.Column(
            "transfer_id",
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
        sa.Column("version", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column(
            "approval_id",
            sa.String(length=128).with_variant(
                mysql.VARCHAR(collation="utf8mb4_0900_bin", length=128), "mysql"
            ),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["approvals.approval_id"],
            name=op.f("fk_transfer_items_approval_id_approvals"),
        ),
        sa.ForeignKeyConstraint(
            ["case_id", "item_id", "version"],
            ["item_versions.case_id", "item_versions.item_id", "item_versions.version"],
            name=op.f("fk_transfer_items_case_id_item_versions"),
        ),
        sa.ForeignKeyConstraint(
            ["transfer_id"],
            ["transfers.transfer_id"],
            name=op.f("fk_transfer_items_transfer_id_transfers"),
        ),
        sa.PrimaryKeyConstraint(
            "transfer_id", "item_id", "version", name=op.f("pk_transfer_items")
        ),
    )


def downgrade() -> None:
    """Undo this migration.

    Dropping a table drops its indexes. Dropping an index first fails on MySQL
    when a foreign key still uses it.
    """
    op.drop_table("transfer_items")
    op.drop_table("transfers")
    op.drop_table("case_recipients")
