"""User accounts and sign-in sessions.

A user signs in with a username and password. The password is stored only as a
scrypt hash that carries its own parameters (eviseal.server.services.identity).
A session row stores only the SHA-256 of the session token, so a copy of the
database cannot be used to sign in.

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: A4 section 3.3, docs/security.md (authentication)
"""

from datetime import datetime

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from eviseal.server.db.base import Base, UtcDateTime, id_string


class User(Base):
    """One person who can sign in.

    ``is_admin`` lets the account manage users and cases. It grants no access to
    evidence: case work depends only on case assignments (eviseal.server.db
    .models.cases).
    """

    __tablename__ = "users"

    username: Mapped[str] = mapped_column(id_string(128), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(255))
    is_admin: Mapped[bool] = mapped_column(default=False)
    is_active: Mapped[bool] = mapped_column(default=True)
    # Consecutive wrong passwords since the last good one, and the end of the
    # current lockout if there is one.
    failed_logins: Mapped[int] = mapped_column(default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UtcDateTime)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)


class UserSession(Base):
    """A signed-in session, identified by the hash of its bearer token."""

    __tablename__ = "sessions"

    token_hash: Mapped[str] = mapped_column(id_string(64), primary_key=True)
    username: Mapped[str] = mapped_column(ForeignKey("users.username"), index=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime)
    revoked_at: Mapped[datetime | None] = mapped_column(UtcDateTime)


class UploadToken(Base):
    """A short-lived bearer token for the upload routes only.

    The frontend server asks for one for a seizing officer and one case, and
    hands it to the browser's upload component, so the session token never
    reaches the page (docs/security.md). It works only on /api/v1/uploads,
    only for that case, and only while the session that issued it is live. It
    expires after EVISEAL_UPLOAD_TOKEN_IDLE_SECONDS without use; each use
    extends it. Only the SHA-256 of the token is stored.

    ``session_hash`` names the issuing session by the hash of its token. It is
    not a foreign key: signing in deletes dead sessions, and a token whose
    session is gone simply stops working.
    """

    __tablename__ = "upload_tokens"

    token_hash: Mapped[str] = mapped_column(id_string(64), primary_key=True)
    session_hash: Mapped[str] = mapped_column(id_string(64), index=True)
    username: Mapped[str] = mapped_column(ForeignKey("users.username"), index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"))
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime)
