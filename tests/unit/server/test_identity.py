"""Tests for passwords, sign-in, lockout, sessions and account creation.

Owner: Faisal Alhisan (@kwmx)
Design: A4 section 3.3, docs/security.md (authentication)
"""

import hashlib

import pytest
from pydantic import ValidationError
from sqlalchemy import select

from eviseal.core.clock import FixedClock
from eviseal.core.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    InvalidRequestError,
)
from eviseal.server.config import Settings
from eviseal.server.db.models.identity import User, UserSession
from eviseal.server.db.session import Database
from eviseal.server.services import identity
from eviseal.server.services.context import Actor, RequestContext
from support.accounts import TEST_PASSWORD, CreateUser


def sign_in(
    database: Database, settings: Settings, clock: FixedClock, username: str, password: str
) -> identity.IssuedSession:
    return identity.authenticate(database, settings, clock, username, password)


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------


def test_hash_records_its_parameters_and_verifies() -> None:
    stored = identity.hash_password(TEST_PASSWORD, cost=10)
    assert stored.startswith("scrypt$10$8$1$")
    assert identity.verify_password(TEST_PASSWORD, stored)
    assert not identity.verify_password(TEST_PASSWORD + "x", stored)


def test_each_hash_has_its_own_salt() -> None:
    assert identity.hash_password(TEST_PASSWORD, cost=10) != identity.hash_password(
        TEST_PASSWORD, cost=10
    )


@pytest.mark.parametrize("password", ["short pass", "x" * 257])
def test_password_length_rules(password: str) -> None:
    with pytest.raises(InvalidRequestError, match="12 to 256"):
        identity.hash_password(password, cost=10)


@pytest.mark.parametrize(
    "stored",
    [
        "not a hash",
        "bcrypt$10$8$1$c2FsdA==$a2V5",  # another scheme
        "scrypt$30$8$1$c2FsdA==$a2V5",  # a cost that would need gigabytes
        "scrypt$19$8$1$c2FsdA==$a2V5",  # just above the accepted range
        "scrypt$10$8$1$!!!$a2V5",  # salt is not base64
    ],
)
def test_unreadable_or_unsafe_hashes_never_match(stored: str) -> None:
    assert not identity.verify_password(TEST_PASSWORD, stored)


# ---------------------------------------------------------------------------
# Sign-in, lockout and sessions
# ---------------------------------------------------------------------------


def test_sign_in_opens_a_session(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, create_user: CreateUser
) -> None:
    create_user("investigator.one")
    issued = sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)
    assert issued.user.username == "investigator.one"
    actor = identity.resolve_session(database, fixed_clock, issued.token)
    assert actor == Actor(username="investigator.one", is_admin=False)


def test_token_is_stored_only_as_its_hash(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, create_user: CreateUser
) -> None:
    create_user("investigator.one")
    issued = sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)
    with database.scope() as session:
        rows = session.scalars(select(UserSession)).all()
    assert [row.token_hash for row in rows] == [hashlib.sha256(issued.token.encode()).hexdigest()]
    assert "token" not in repr(issued)


def test_every_failure_gives_the_same_message(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, create_user: CreateUser
) -> None:
    create_user("investigator.one")
    messages = set()
    for username, password in (
        ("investigator.one", "wrong password here"),
        ("nobody.here", TEST_PASSWORD),
        ("not a valid name!", TEST_PASSWORD),
    ):
        with pytest.raises(AuthenticationError) as caught:
            sign_in(database, server_settings, fixed_clock, username, password)
        messages.add(str(caught.value))
    assert messages == {identity.LOGIN_FAILED_MESSAGE}


def test_account_locks_after_repeated_failures(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, create_user: CreateUser
) -> None:
    create_user("investigator.one")
    for _ in range(server_settings.login_max_failures):
        with pytest.raises(AuthenticationError):
            sign_in(database, server_settings, fixed_clock, "investigator.one", "wrong password!!")

    # Locked: even the right password is refused, with the usual message.
    with pytest.raises(AuthenticationError, match="incorrect"):
        sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)

    fixed_clock.advance(server_settings.login_lockout_seconds)
    assert sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)


def test_successful_sign_in_resets_the_failure_count(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, create_user: CreateUser
) -> None:
    create_user("investigator.one")
    for _ in range(server_settings.login_max_failures - 1):
        with pytest.raises(AuthenticationError):
            sign_in(database, server_settings, fixed_clock, "investigator.one", "wrong password!!")
    sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)
    with database.scope() as session:
        user = session.get(User, "investigator.one")
        assert user is not None and user.failed_logins == 0


def test_disabled_account_cannot_sign_in_or_keep_its_session(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, create_user: CreateUser
) -> None:
    create_user("investigator.one")
    issued = sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)
    with database.scope() as session:
        user = session.get(User, "investigator.one")
        assert user is not None
        user.is_active = False
    with pytest.raises(AuthenticationError):
        identity.resolve_session(database, fixed_clock, issued.token)
    with pytest.raises(AuthenticationError):
        sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)


def test_session_expires(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, create_user: CreateUser
) -> None:
    create_user("investigator.one")
    issued = sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)
    fixed_clock.advance(server_settings.session_ttl_seconds - 1)
    identity.resolve_session(database, fixed_clock, issued.token)
    fixed_clock.advance(1)
    with pytest.raises(AuthenticationError):
        identity.resolve_session(database, fixed_clock, issued.token)


def test_revoked_session_stops_working(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, create_user: CreateUser
) -> None:
    create_user("investigator.one")
    issued = sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)
    identity.revoke_session(database, fixed_clock, issued.token)
    identity.revoke_session(database, fixed_clock, issued.token)  # a second call does nothing
    with pytest.raises(AuthenticationError):
        identity.resolve_session(database, fixed_clock, issued.token)


@pytest.mark.parametrize("token", ["", "x" * 129, "made-up-token"])
def test_unknown_or_oversized_tokens_are_refused(
    database: Database, fixed_clock: FixedClock, token: str
) -> None:
    with pytest.raises(AuthenticationError):
        identity.resolve_session(database, fixed_clock, token)


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------


def test_only_admins_create_users(
    database: Database, server_settings: Settings, fixed_clock: FixedClock
) -> None:
    ctx = RequestContext(actor=Actor(username="investigator.one"), clock=fixed_clock)
    with pytest.raises(AuthorizationError, match="administrator"):
        identity.create_user(
            database,
            ctx,
            username="new.user",
            display_name="New User",
            password=TEST_PASSWORD,
            is_admin=False,
            cost=server_settings.password_hash_cost,
        )


def test_duplicate_username_is_a_conflict(create_user: CreateUser) -> None:
    create_user("investigator.one")
    with pytest.raises(ConflictError):
        create_user("investigator.one")


@pytest.mark.parametrize(
    ("username", "display_name"),
    [("bad name", "Bad Name"), ("CON", "Device Name"), ("good.name", "   ")],
)
def test_account_fields_are_checked(
    database: Database,
    admin_ctx: RequestContext,
    server_settings: Settings,
    username: str,
    display_name: str,
) -> None:
    with pytest.raises(InvalidRequestError):
        identity.create_user(
            database,
            admin_ctx,
            username=username,
            display_name=display_name,
            password=TEST_PASSWORD,
            is_admin=False,
            cost=server_settings.password_hash_cost,
        )


def test_password_hash_never_leaves_the_service(create_user: CreateUser) -> None:
    view = create_user("investigator.one")
    assert not hasattr(view, "password_hash")


def test_sign_in_clears_the_users_dead_sessions(
    database: Database, server_settings: Settings, fixed_clock: FixedClock, create_user: CreateUser
) -> None:
    create_user("investigator.one")
    first = sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)
    identity.revoke_session(database, fixed_clock, first.token)
    sign_in(database, server_settings, fixed_clock, "investigator.one", TEST_PASSWORD)
    with database.scope() as session:
        assert len(session.scalars(select(UserSession)).all()) == 1


def test_password_checks_run_a_few_at_a_time() -> None:
    # The cap is what keeps parallel sign-ins from exhausting memory.
    assert identity.MAX_CONCURRENT_HASHES <= 4


def test_cost_setting_is_capped() -> None:
    with pytest.raises(ValidationError):
        Settings(password_hash_cost=19)
