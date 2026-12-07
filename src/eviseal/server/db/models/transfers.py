"""Named recipients, formal exports and the items each export carried.

A case's named recipients are the receiving teams its exports may go to. An
administrator names them (``eviseal-server recipients add``) and says whether
each may receive the full case log, which every export ZIP carries from entry 1
(A4 views 04 and 08). An export to a recipient without that permission is
refused.

A Transfer is one released export: who exported it to whom, the custody entry
that froze the log, the checkpoint published with it, and the hash, length and
member count of the ZIP. ``manifest_json`` holds the exact signed manifest. The
ZIP itself stays in the evidence store's exports folder and its copy in the
handoff folder. TransferItem names each item version and the export grant that
covered it. A refused export leaves no row here; the custody chain logs it.

Owner: Faisal Alhisan (@kwmx), task FAI-8
Design: A4 sections 3.3 to 3.5, views 04 and 08
"""

from datetime import datetime

from sqlalchemy import BigInteger, Boolean, ForeignKey, ForeignKeyConstraint, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from eviseal.server.db.base import Base, UtcDateTime, id_string, long_text


class CaseRecipient(Base):
    """A receiving team a case's exports may go to."""

    __tablename__ = "case_recipients"

    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), primary_key=True)
    recipient_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    # Every export ZIP carries the full case log, so only a recipient allowed
    # to see it can receive an export.
    full_log_allowed: Mapped[bool] = mapped_column(Boolean)
    # The administrator who named the recipient. Not a foreign key: the
    # eviseal-server admin commands act as an operator with no account row.
    added_by: Mapped[str] = mapped_column(id_string(128))
    added_at: Mapped[datetime] = mapped_column(UtcDateTime)


class Transfer(Base):
    """One released export ZIP."""

    __tablename__ = "transfers"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id", "recipient_id"],
            ["case_recipients.case_id", "case_recipients.recipient_id"],
        ),
    )

    transfer_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    recipient_id: Mapped[str] = mapped_column(id_string(128))
    export_actor: Mapped[str] = mapped_column(ForeignKey("users.username"))
    exported_at: Mapped[datetime] = mapped_column(UtcDateTime)
    # The export entry: the manifest's log_excerpt signs the log through it.
    export_entry: Mapped[int] = mapped_column(Integer)
    checkpoint_id: Mapped[int] = mapped_column(ForeignKey("checkpoints.checkpoint_id"))
    zip_sha256: Mapped[str] = mapped_column(id_string(64))
    zip_length: Mapped[int] = mapped_column(BigInteger)
    member_count: Mapped[int] = mapped_column(Integer)
    manifest_json: Mapped[str] = mapped_column(long_text())


class TransferItem(Base):
    """One item version an export carried, and the export grant that covered it."""

    __tablename__ = "transfer_items"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id", "item_id", "version"],
            ["item_versions.case_id", "item_versions.item_id", "item_versions.version"],
        ),
    )

    transfer_id: Mapped[str] = mapped_column(ForeignKey("transfers.transfer_id"), primary_key=True)
    case_id: Mapped[str] = mapped_column(id_string(128))
    item_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    approval_id: Mapped[str] = mapped_column(ForeignKey("approvals.approval_id"))
