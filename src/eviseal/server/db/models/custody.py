"""Stored custody entries and issued case checkpoints.

``record_json`` holds the exact canonical JSON of the signed record. It is the
authoritative copy: exports and checkpoints read it back with
eviseal.core.codec.parse_record, so the stored bytes are the signed bytes. The
other columns repeat a few fields so the server can search the log without
parsing every entry.

The primary key (case_id, entry_number) stops two entries from claiming the
same place in a case's log, even if two requests race.

Owner: Faisal Alhisan (@kwmx), task FAI-2
Design: A4 section 3.2, views 06 and 08, docs/records.md (custody chain)
"""

from datetime import datetime

from sqlalchemy import ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from eviseal.server.db.base import Base, UtcDateTime, id_string, long_text


class CustodyRecord(Base):
    """One signed entry of a case's custody log."""

    __tablename__ = "custody_entries"

    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), primary_key=True)
    entry_number: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    entry_hash: Mapped[str] = mapped_column(id_string(64))
    # The details map has no size limit, so the record can pass 64 KiB.
    record_json: Mapped[str] = mapped_column(long_text())
    # Copies of record fields for searching. record_json stays authoritative.
    recorded_at: Mapped[datetime] = mapped_column(UtcDateTime)
    actor: Mapped[str] = mapped_column(id_string(128))
    action: Mapped[str] = mapped_column(String(32))
    result: Mapped[str] = mapped_column(String(16))
    item_id: Mapped[str | None] = mapped_column(id_string(128), index=True)
    version: Mapped[int | None] = mapped_column(Integer)
    request_id: Mapped[str | None] = mapped_column(id_string(128))


class CheckpointRecord(Base):
    """A checkpoint the server issued, kept as an audit trail of what it signed."""

    __tablename__ = "checkpoints"

    checkpoint_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    entry_number: Mapped[int] = mapped_column(Integer)
    entry_hash: Mapped[str] = mapped_column(id_string(64))
    issued_at: Mapped[datetime] = mapped_column(UtcDateTime)
    record_json: Mapped[str] = mapped_column(long_text())
