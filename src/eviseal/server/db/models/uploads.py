"""Resumable upload sessions.

One row per upload in progress or finished. The bytes live in a staging file
named after ``upload_id`` under Settings.upload_dir, never under the uploaded
file's own name. Sizes and offsets are BigInteger because evidence images can
pass the 2 GiB limit of a 32-bit integer column.

Status moves one way: receiving, then complete when every byte has arrived,
then consumed once intake has taken the file.

Owner: Faisal Alhisan (@kwmx), task FAI-4
Design: docs/uploads.md
"""

from datetime import datetime

from sqlalchemy import BigInteger, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from eviseal.server.db.base import Base, UtcDateTime, id_string


class UploadSession(Base):
    """An upload bound to one user and one case."""

    __tablename__ = "upload_sessions"

    upload_id: Mapped[str] = mapped_column(id_string(64), primary_key=True)
    owner: Mapped[str] = mapped_column(ForeignKey("users.username"), index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"))
    # The name the uploader gave the file. A claim only; never used in a path.
    file_name: Mapped[str] = mapped_column(String(255))
    declared_sha256: Mapped[str | None] = mapped_column(id_string(64))
    length: Mapped[int] = mapped_column(BigInteger)
    received_bytes: Mapped[int] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    updated_at: Mapped[datetime] = mapped_column(UtcDateTime)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime)
