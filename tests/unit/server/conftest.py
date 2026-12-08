"""Fixtures for backend tests: settings, a throwaway database and test accounts.

Every database here comes from the database_url fixture: a SQLite file under the
test's temporary folder, or the PostgreSQL or MySQL test database named by
EVISEAL_TEST_DATABASE_URL. The tables are created from the ORM models.
tests/unit/server/test_server_cli.py checks separately that the Alembic
migrations build the same schema.

Owner: Faisal Alhisan (@kwmx)
Design: docs/testing.md
"""

from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy import make_url

from eviseal.core.clock import FixedClock
from eviseal.core.records import Role
from eviseal.server.config import Settings
from eviseal.server.db.base import Base
from eviseal.server.db.session import Database
from eviseal.server.services import cases, identity
from eviseal.server.services.context import Actor, RequestContext
from support.accounts import TEST_PASSWORD, CreateUser
from support.server import server_settings_for, write_server_keys


@pytest.fixture(scope="session")
def server_key_files(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A folder with a system key, a checkpoint key and their passphrase file.

    Created once per test run; key generation is the slow part.
    """
    return write_server_keys(tmp_path_factory.mktemp("keys"))


@pytest.fixture
def server_settings(tmp_path: Path, database_url: str, server_key_files: Path) -> Settings:
    """Settings with an empty test database, test keys, a low scrypt cost and short limits."""
    return server_settings_for(tmp_path / "data", database_url, server_key_files)


@pytest.fixture
def mysql_database_url(database_url: str) -> str:
    """The test database URL if it names MySQL. Skips the test on other databases."""
    if make_url(database_url).get_backend_name() != "mysql":
        pytest.skip("MySQL only: set EVISEAL_TEST_DATABASE_URL to a MySQL test database.")
    return database_url


@pytest.fixture
def database(server_settings: Settings) -> Iterator[Database]:
    """A fresh database with every table created."""
    db = Database.from_settings(server_settings)
    Base.metadata.create_all(db.engine)
    yield db
    db.dispose()


@pytest.fixture
def admin_ctx(fixed_clock: FixedClock) -> RequestContext:
    """An administrator acting at the fixed test time."""
    return RequestContext(actor=Actor(username="admin.one", is_admin=True), clock=fixed_clock)


@pytest.fixture
def create_user(
    database: Database, admin_ctx: RequestContext, server_settings: Settings
) -> CreateUser:
    """Return a function that creates a user with TEST_PASSWORD."""

    def create(username: str, *, is_admin: bool = False) -> identity.UserView:
        return identity.create_user(
            database,
            admin_ctx,
            username=username,
            display_name=username.replace(".", " ").title(),
            password=TEST_PASSWORD,
            is_admin=is_admin,
            cost=server_settings.password_hash_cost,
        )

    return create


@pytest.fixture
def case_with_team(database: Database, admin_ctx: RequestContext, create_user: CreateUser) -> str:
    """Create case-001 with a leader, an investigator and an officer, and return its ID."""
    cases.create_case(database, admin_ctx, case_id="case-001", title="Pilot case")
    for username, role in (
        ("leader.one", Role.LEADER),
        ("investigator.one", Role.INVESTIGATOR),
        ("officer.one", Role.SEIZING_OFFICER),
    ):
        create_user(username)
        cases.assign_role(database, admin_ctx, case_id="case-001", username=username, role=role)
    return "case-001"
