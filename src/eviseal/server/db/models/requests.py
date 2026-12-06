"""Item requests, team lead decisions and the signed grants they produce.

An investigator or team lead asks for one action (access, download or export)
on one item version: that is an ItemRequest. It stays pending until a team lead
of the case who did not make it approves or refuses it. An approval produces a
system-signed Approval record (eviseal.core.records), kept in ``approvals``.

``ApprovalGrant.record_json`` holds the exact canonical bytes of the signed
grant and is the authoritative copy, as ``record_json`` is for the custody log.
IDs use ``id_string`` and the signed grant ``long_text`` (eviseal.server.db.base),
so the tables behave the same on SQLite, PostgreSQL and MySQL.
Release and export read it back with eviseal.core.codec.parse_record and check
its signature before using it. The other columns repeat its fields for listing.

A team lead can revoke an approved request's grant; the request then shows
``revoked``, and release and export refuse the grant.

``reason``, ``decision_note`` and ``revocation_reason`` are what people typed.
They stay here for the requests screen and never enter a signed record or the
custody log, which an export carries to another team.

A request names one item version with a composite foreign key to
``item_versions``. ``request_entry`` and ``decision_entry`` are the numbers of
the custody entries that logged the request and the decision; release checks a
grant against the logged request (approval.match_request, scenario A1).

Owner: Faisal Alhisan (@kwmx), task FAI-5
Design: A4 section 3.3, views 07 and 08, docs/records.md (approval checks)
"""

from datetime import datetime

from sqlalchemy import ForeignKey, ForeignKeyConstraint, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from eviseal.contracts.api import REQUEST_NOTE_MAX_LENGTH
from eviseal.server.db.base import Base, UtcDateTime, id_string, long_text


class ItemRequest(Base):
    """One person's request for one action on one item version, and its decision."""

    __tablename__ = "item_requests"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id", "item_id", "version"],
            ["item_versions.case_id", "item_versions.item_id", "item_versions.version"],
        ),
    )

    request_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    item_id: Mapped[str] = mapped_column(id_string(128))
    version: Mapped[int] = mapped_column(Integer)
    requester: Mapped[str] = mapped_column(ForeignKey("users.username"))
    # A GrantAction value: access, download or export.
    action: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(REQUEST_NOTE_MAX_LENGTH))
    requested_at: Mapped[datetime] = mapped_column(UtcDateTime)
    request_entry: Mapped[int] = mapped_column(Integer)
    # pending, approved, refused or revoked. Only a pending request can be
    # decided, and only an approved one revoked.
    status: Mapped[str] = mapped_column(String(16), index=True)
    decided_by: Mapped[str | None] = mapped_column(ForeignKey("users.username"))
    decided_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    # The optional approval note, or the required refusal reason.
    decision_note: Mapped[str | None] = mapped_column(String(REQUEST_NOTE_MAX_LENGTH))
    decision_entry: Mapped[int | None] = mapped_column(Integer)
    # Set when a team lead withdraws the grant of an approved request. The
    # custody chain logs it as a refuse entry naming the approval.
    revoked_by: Mapped[str | None] = mapped_column(ForeignKey("users.username"))
    revoked_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    revocation_reason: Mapped[str | None] = mapped_column(String(REQUEST_NOTE_MAX_LENGTH))
    revocation_entry: Mapped[int | None] = mapped_column(Integer)


class ApprovalGrant(Base):
    """A signed Approval: one team lead's grant for one request."""

    __tablename__ = "approvals"

    approval_id: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    # One grant per request. A second approval of the same request fails here
    # even if two decisions race past the status check.
    request_id: Mapped[str] = mapped_column(ForeignKey("item_requests.request_id"), unique=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    item_id: Mapped[str] = mapped_column(id_string(128))
    version: Mapped[int] = mapped_column(Integer)
    requester: Mapped[str] = mapped_column(id_string(128))
    approver: Mapped[str] = mapped_column(id_string(128))
    action: Mapped[str] = mapped_column(String(16))
    approved_at: Mapped[datetime] = mapped_column(UtcDateTime)
    record_json: Mapped[str] = mapped_column(long_text())
