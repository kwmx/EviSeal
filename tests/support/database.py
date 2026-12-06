"""The database the backend tests run against: SQLite by default, or a server.

Set EVISEAL_TEST_DATABASE_URL to a PostgreSQL or MySQL URL to run every
database-backed test there instead of in a SQLite file (docs/testing.md). CI
does this in its PostgreSQL and MySQL jobs.

Each test starts by dropping every table in that database, so the URL must name
a database used only for tests. The database name has to contain "test", which
stops a development or pilot database from being wiped by mistake.

Owner: Faisal Alhisan (@kwmx), task FAI-0
Design: docs/testing.md (database engines)
"""

import os

from sqlalchemy import Engine, MetaData, create_engine, make_url

TEST_DATABASE_URL_VARIABLE = "EVISEAL_TEST_DATABASE_URL"

# How long emptying the database waits for a table lock before it fails. A
# connection a test forgot to close can hold one; failing names the problem
# instead of hanging the whole run.
LOCK_TIMEOUT_SECONDS = 30


def configured_test_database_url() -> str | None:
    """Return the server URL from EVISEAL_TEST_DATABASE_URL, or None for SQLite."""
    return os.environ.get(TEST_DATABASE_URL_VARIABLE, "").strip() or None


def check_test_database_url(url: str) -> None:
    """Raise ValueError unless ``url`` names a database meant only for tests."""
    parsed = make_url(url)
    if parsed.get_backend_name() == "sqlite":
        raise ValueError(
            f"{TEST_DATABASE_URL_VARIABLE} is for PostgreSQL or MySQL. Leave it unset "
            "to test with SQLite."
        )
    if "test" not in (parsed.database or "").lower():
        raise ValueError(
            f"{TEST_DATABASE_URL_VARIABLE} must name a database whose name contains "
            "'test', such as eviseal_test. The tests drop every table in it."
        )


def empty_database(url: str) -> None:
    """Drop every table in the test database, alembic_version included."""
    engine = create_engine(url)
    try:
        _drop_all_tables(engine)
    finally:
        engine.dispose()


def _drop_all_tables(engine: Engine) -> None:
    """Reflect whatever tables exist and drop them in foreign key order."""
    with engine.begin() as connection:
        if connection.dialect.name == "postgresql":
            connection.exec_driver_sql(f"SET LOCAL lock_timeout = '{LOCK_TIMEOUT_SECONDS}s'")
        elif connection.dialect.name == "mysql":
            connection.exec_driver_sql(f"SET SESSION lock_wait_timeout = {LOCK_TIMEOUT_SECONDS}")
        existing = MetaData()
        existing.reflect(connection)
        existing.drop_all(connection)
