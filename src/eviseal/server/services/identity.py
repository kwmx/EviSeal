"""Sign-in, passwords, sessions and user accounts.

Passwords:
    Hashed with scrypt (A4 section 3.3) using a random 16-byte salt, r = 8,
    p = 1 and a cost N = 2**EVISEAL_PASSWORD_HASH_COST. The stored string
    carries all of these, so the cost can rise later without breaking old
    hashes. Passwords are 12 to 256 characters.

Sign-in:
    A wrong password, an unknown user, a disabled account and a locked account
    all get the same message, and all take one scrypt computation, so neither
    the reply nor its timing tells an attacker which usernames exist. After
    EVISEAL_LOGIN_MAX_FAILURES wrong passwords in a row the account is locked
    for EVISEAL_LOGIN_LOCKOUT_SECONDS. Failures are counted by one UPDATE in
    the database, so parallel wrong guesses cannot overwrite each other's
    count, and a correct password is refused if the account was locked while
    it was being checked.

Sessions:
    A successful sign-in returns a random 32-byte bearer token. Only its
    SHA-256 is stored, so a copy of the database cannot be used to sign in.
    Sessions expire after EVISEAL_SESSION_TTL_SECONDS and can be revoked.

Entry points here open their own unit of work with Database.scope(). Sign-in
and session checks take no RequestContext because no one is signed in yet.

Owner: Faisal Alhisan (@kwmx), task FAI-3
Design: A4 section 3.3, docs/security.md (authentication)
"""

import base64
import hashlib
import hmac
import logging
import secrets
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Final

from sqlalchemy import case, delete, literal, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from eviseal.core.clock import Clock
from eviseal.core.errors import (
    AuthenticationError,
    ConflictError,
    InvalidRequestError,
    NotFoundError,
)
from eviseal.core.records import IDENTIFIER_RULE, is_identifier
from eviseal.server.config import Settings
from eviseal.server.db.base import UtcDateTime
from eviseal.server.db.models.identity import User, UserSession
from eviseal.server.db.session import Database
from eviseal.server.services.context import Actor, RequestContext, require_admin

logger = logging.getLogger(__name__)

PASSWORD_MIN_LENGTH: Final = 12
PASSWORD_MAX_LENGTH: Final = 256
DISPLAY_NAME_MAX_LENGTH: Final = 200

SCRYPT_BLOCK_SIZE: Final = 8
SCRYPT_PARALLELISM: Final = 1
SCRYPT_SALT_BYTES: Final = 16
SCRYPT_KEY_BYTES: Final = 32
# Costs accepted when reading a stored hash: 2**10 to 2**18, at most about
# 256 MiB. Anything outside is treated as corrupt rather than run, so a
# tampered row cannot demand huge memory.
SCRYPT_COST_RANGE: Final = range(10, 19)
# At most this many scrypt computations run at once. Each takes about 128 MiB at
# the default cost, and sign-in is open to anyone, so without a cap a burst of
# parallel attempts could exhaust the server's memory. Extra attempts wait.
MAX_CONCURRENT_HASHES: Final = 4
_hashing_slots = threading.BoundedSemaphore(MAX_CONCURRENT_HASHES)
_HASH_SCHEME: Final = "scrypt"

SESSION_TOKEN_BYTES: Final = 32
# A token from secrets.token_urlsafe(32) has 43 characters. Longer input is
# refused before hashing.
MAX_TOKEN_LENGTH: Final = 128

LOGIN_FAILED_MESSAGE: Final = "The username or password is incorrect."
SESSION_INVALID_MESSAGE: Final = "Sign in again; your session has ended or is not valid."


@dataclass(frozen=True)
class UserView:
    """What other code may know about a user. Never includes the password hash."""

    username: str
    display_name: str
    is_admin: bool


@dataclass(frozen=True)
class IssuedSession:
    """A new session. The token is shown to the user once and never stored."""

    token: str = field(repr=False)
    user: UserView
    expires_at: datetime


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------


def hash_password(password: str, *, cost: int) -> str:
    """Return the storable scrypt hash of ``password``.

    Raises:
        InvalidRequestError: If the password breaks the length rules.
    """
    check_password_rules(password)
    salt = secrets.token_bytes(SCRYPT_SALT_BYTES)
    derived = _scrypt(password, salt, cost, SCRYPT_BLOCK_SIZE, SCRYPT_PARALLELISM, SCRYPT_KEY_BYTES)
    fields = [
        _HASH_SCHEME,
        str(cost),
        str(SCRYPT_BLOCK_SIZE),
        str(SCRYPT_PARALLELISM),
        base64.b64encode(salt).decode(),
        base64.b64encode(derived).decode(),
    ]
    return "$".join(fields)


def verify_password(password: str, stored: str) -> bool:
    """Say whether ``password`` matches a hash made by hash_password.

    A malformed or out-of-range stored hash never matches.
    """
    if len(password) > PASSWORD_MAX_LENGTH:
        return False
    try:
        scheme, cost_text, block_text, parallel_text, salt_text, key_text = stored.split("$")
        cost, block_size, parallelism = int(cost_text), int(block_text), int(parallel_text)
        salt, expected = base64.b64decode(salt_text), base64.b64decode(key_text)
    except ValueError:
        logger.error("A stored password hash cannot be read.")
        return False
    if scheme != _HASH_SCHEME or cost not in SCRYPT_COST_RANGE or not expected:
        logger.error("A stored password hash uses unsupported parameters.")
        return False
    derived = _scrypt(password, salt, cost, block_size, parallelism, len(expected))
    return hmac.compare_digest(derived, expected)


def check_password_rules(password: str) -> None:
    """Refuse a password shorter than 12 or longer than 256 characters.

    Raises:
        InvalidRequestError: If the password breaks either limit.
    """
    if not PASSWORD_MIN_LENGTH <= len(password) <= PASSWORD_MAX_LENGTH:
        raise InvalidRequestError(
            f"Use a password of {PASSWORD_MIN_LENGTH} to {PASSWORD_MAX_LENGTH} characters."
        )


def _scrypt(
    password: str, salt: bytes, cost: int, block_size: int, parallelism: int, key_bytes: int
) -> bytes:
    """Run scrypt with enough memory allowed, at most MAX_CONCURRENT_HASHES at a time."""
    n = 2**cost
    with _hashing_slots:
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=block_size,
            p=parallelism,
            maxmem=2 * 128 * block_size * n * parallelism,
            dklen=key_bytes,
        )


@lru_cache(maxsize=4)
def _decoy_hash(cost: int) -> str:
    """A hash of a random password, checked when there is no real one to check."""
    return hash_password(secrets.token_urlsafe(24), cost=cost)


def prepare(settings: Settings) -> None:
    """Build the decoy hash ahead of the first sign-in.

    Without this, the first attempt for an unknown user after start-up would
    take two scrypt runs instead of one, and its timing would stand out. The
    API calls this when it starts.
    """
    _decoy_hash(settings.password_hash_cost)


# ---------------------------------------------------------------------------
# Sign-in and sessions
# ---------------------------------------------------------------------------


def authenticate(
    db: Database, settings: Settings, clock: Clock, username: str, password: str
) -> IssuedSession:
    """Check a username and password and open a session.

    Raises:
        AuthenticationError: With the same message for every kind of failure.
    """
    now = clock.now()
    issued: IssuedSession | None = None
    refusal = ""
    with db.scope() as session:
        user = session.get(User, username) if is_identifier(username) else None
        if user is None or not user.is_active:
            verify_password(password, _decoy_hash(settings.password_hash_cost))
            refusal = "unknown or disabled account"
        elif user.locked_until is not None and now < user.locked_until:
            verify_password(password, _decoy_hash(settings.password_hash_cost))
            refusal = "account locked"
        elif not verify_password(password, user.password_hash):
            _record_failure(session, user.username, now, settings)
            refusal = "wrong password"
        elif _locked_or_disabled_since_read(session, user, now):
            # Parallel wrong guesses locked the account while this one was being
            # checked. The lock wins, even over a correct password.
            refusal = "account locked during the check"
        else:
            user.failed_logins = 0
            user.locked_until = None
            # Clear this user's dead sessions so the table does not keep growing.
            session.execute(
                delete(UserSession).where(
                    UserSession.username == user.username,
                    or_(UserSession.expires_at <= now, UserSession.revoked_at.is_not(None)),
                )
            )
            token = secrets.token_urlsafe(SESSION_TOKEN_BYTES)
            expires_at = now + timedelta(seconds=settings.session_ttl_seconds)
            session.add(
                UserSession(
                    token_hash=token_hash(token),
                    username=user.username,
                    created_at=now,
                    expires_at=expires_at,
                    revoked_at=None,
                )
            )
            issued = IssuedSession(token=token, user=_view(user), expires_at=expires_at)

    # Raised after the unit of work commits, so a counted failure is kept.
    if issued is None:
        shown = username if is_identifier(username) else "<not a valid username>"
        logger.info("Sign-in refused for %s: %s.", shown, refusal)
        raise AuthenticationError(LOGIN_FAILED_MESSAGE)
    return issued


def resolve_session(db: Database, clock: Clock, token: str) -> Actor:
    """Return the signed-in user behind a bearer token.

    Raises:
        AuthenticationError: If the token is unknown, revoked or expired, or its
            user is disabled.
    """
    if not token or len(token) > MAX_TOKEN_LENGTH:
        raise AuthenticationError(SESSION_INVALID_MESSAGE)
    now = clock.now()
    with db.scope() as session:
        row = session.get(UserSession, token_hash(token))
        if row is None or row.revoked_at is not None or now >= row.expires_at:
            raise AuthenticationError(SESSION_INVALID_MESSAGE)
        user = session.get(User, row.username)
        if user is None or not user.is_active:
            raise AuthenticationError(SESSION_INVALID_MESSAGE)
        return Actor(username=user.username, is_admin=user.is_admin)


def revoke_session(db: Database, clock: Clock, token: str) -> None:
    """End a session. Ending one that is already over does nothing."""
    if not token or len(token) > MAX_TOKEN_LENGTH:
        return
    with db.scope() as session:
        row = session.get(UserSession, token_hash(token))
        if row is not None and row.revoked_at is None:
            row.revoked_at = clock.now()


def _record_failure(session: Session, username: str, now: datetime, settings: Settings) -> None:
    """Count a wrong password and lock the account once the limit is reached.

    One UPDATE does both, using the count stored in the database rather than
    the copy this request read earlier. The database applies concurrent UPDATEs
    to the same row one after another, so no failure is lost.

    Both CASE expressions must see the old count. SQLite and PostgreSQL
    evaluate every right-hand side against the row before the update, but
    MySQL assigns left to right, and a later expression sees the new value. So
    locked_until is set first: its CASE reads failed_logins before it changes.
    """
    reaches_limit = User.failed_logins + 1 >= settings.login_max_failures
    locked_until = now + timedelta(seconds=settings.login_lockout_seconds)
    # Typed as UtcDateTime so the value is stored as naive UTC like every other
    # timestamp; a bare datetime inside CASE would skip that conversion.
    lock_value = literal(locked_until, UtcDateTime())
    session.execute(
        update(User)
        .where(User.username == username)
        .ordered_values(
            (User.locked_until, case((reaches_limit, lock_value), else_=User.locked_until)),
            (User.failed_logins, case((reaches_limit, 0), else_=User.failed_logins + 1)),
        )
        .execution_options(synchronize_session=False)
    )
    stored_lock = session.scalar(select(User.locked_until).where(User.username == username))
    if stored_lock == locked_until:
        logger.warning("Account %s locked after repeated wrong passwords.", username)


def _locked_or_disabled_since_read(session: Session, user: User, now: datetime) -> bool:
    """Read the account's lock and status again, after the slow password check."""
    session.refresh(user, attribute_names=["locked_until", "is_active"])
    locked = user.locked_until is not None and now < user.locked_until
    return locked or not user.is_active


def token_hash(token: str) -> str:
    """Return the SHA-256 hex digest stored in place of a bearer token.

    Session tokens and upload tokens are both stored only as this digest, so a
    copy of the database cannot be used to sign in or to upload.
    """
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------


def current_user(db: Database, ctx: RequestContext) -> UserView:
    """Return the signed-in user's account details.

    Raises:
        NotFoundError: If the account was removed after the session began.
    """
    with db.scope() as session:
        user = session.get(User, ctx.actor.username)
        if user is None:
            raise NotFoundError("Your account no longer exists.")
        return _view(user)


def create_user(
    db: Database,
    ctx: RequestContext,
    *,
    username: str,
    display_name: str,
    password: str,
    is_admin: bool,
    cost: int,
) -> UserView:
    """Create an account. Only an administrator may do this.

    Raises:
        AuthorizationError: If the actor is not an administrator.
        InvalidRequestError: If the username, display name or password breaks a rule.
        ConflictError: If the username is taken.
    """
    require_admin(ctx, "create users")
    if not is_identifier(username):
        raise InvalidRequestError(f"Usernames use {IDENTIFIER_RULE}.")
    display_name = display_name.strip()
    if not 1 <= len(display_name) <= DISPLAY_NAME_MAX_LENGTH:
        raise InvalidRequestError(
            f"Use a display name of 1 to {DISPLAY_NAME_MAX_LENGTH} characters."
        )
    # Hash before opening the unit of work, so the slow step holds no transaction.
    password_hash = hash_password(password, cost=cost)
    user = User(
        username=username,
        display_name=display_name,
        password_hash=password_hash,
        is_admin=is_admin,
        is_active=True,
        failed_logins=0,
        locked_until=None,
        created_at=ctx.clock.now(),
    )
    try:
        with db.scope() as session:
            if session.get(User, username) is not None:
                raise ConflictError(f"A user named {username} already exists.")
            session.add(user)
            view = _view(user)
    except IntegrityError as exc:
        raise ConflictError(f"A user named {username} already exists.") from exc
    logger.info("User %s created by %s.", username, ctx.actor.username)
    return view


def _view(user: User) -> UserView:
    """Copy the shareable fields of a User row."""
    return UserView(username=user.username, display_name=user.display_name, is_admin=user.is_admin)
