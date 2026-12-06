"""Cases and the team assignments that decide who may act on them.

A user may hold more than one role on a case, for example investigator and
leader; each role is its own assignment row. Permission checks always read the
current assignments at the moment of the action (A4 view 14), so removing a row
takes effect immediately.

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: A1 section 3 (case and team assignment), A4 views 13 and 14
"""

from datetime import datetime

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from eviseal.server.db.base import Base, UtcDateTime, id_string


class Case(Base):
    """One investigation case."""

    __tablename__ = "cases"

    case_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class CaseAssignment(Base):
    """One role held by one user on one case.

    ``role`` holds a value of eviseal.core.records.Role other than admin. The
    service layer checks the value before writing a row.
    """

    __tablename__ = "case_assignments"

    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), primary_key=True)
    username: Mapped[str] = mapped_column(ForeignKey("users.username"), primary_key=True)
    role: Mapped[str] = mapped_column(String(32), primary_key=True)
    assigned_at: Mapped[datetime] = mapped_column(UtcDateTime)
