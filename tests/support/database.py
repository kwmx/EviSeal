"""The database the backend tests run against: SQLite by default, or a server.

Set EVISEAL_TEST_DATABASE_URL to a PostgreSQL or MySQL URL to run every
database-backed test there instead of in a SQLite file (docs/testing.md). CI
does this in its PostgreSQL and MySQL jobs.

Each test starts by dropping every table in that database, so the URL must name
a database used only for tests. The database name has to contain "test", which
stops a development or pilot database from being wiped by mistake. CI also sets
EVISEAL_TEST_DATABASE_DIALECT, so a lost URL fails the run instead of quietly
testing SQLite.

Owner: Faisal Alhisan (@kwmx), task FAI-0
Design: docs/testing.md (database engines)
"""

import os
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, MetaData, create_engine, make_url

TEST_DATABASE_URL_VARIABLE = "EVISEAL_TEST_DATABASE_URL"

# Names the database CI expects the tests to run on (sqlite, postgresql or
# mysql). If EVISEAL_TEST_DATABASE_URL goes missing or points elsewhere, the run
# stops instead of quietly testing SQLite.
TEST_DATABASE_DIALECT_VARIABLE = "EVISEAL_TEST_DATABASE_DIALECT"

# How long emptying the database waits for a table lock before it fails. A
# connection a test forgot to close can hold one; failing names the problem
# instead of hanging the whole run.
LOCK_TIMEOUT_SECONDS = 30


def configured_test_database_url() -> str | None:
    """Return the server URL from EVISEAL_TEST_DATABASE_URL, or None for SQLite."""
    return os.environ.get(TEST_DATABASE_URL_VARIABLE, "").strip() or None


def check_test_database_settings() -> None:
    """Raise ValueError if the test database variables are unsafe or disagree.

    The URL must name a server database meant only for tests, and the dialect
    the run uses must match EVISEAL_TEST_DATABASE_DIALECT when that is set.
    """
    url = configured_test_database_url()
    actual = "sqlite"
    if url is not None:
        parsed = make_url(url)
        actual = parsed.get_backend_name()
        if actual == "sqlite":
            raise ValueError(
                f"{TEST_DATABASE_URL_VARIABLE} is for PostgreSQL or MySQL. Leave it unset "
                "to test with SQLite."
            )
        if "test" not in (parsed.database or "").lower():
            raise ValueError(
                f"{TEST_DATABASE_URL_VARIABLE} must name a database whose name contains "
                "'test', such as eviseal_test. The tests drop every table in it."
            )
    expected = os.environ.get(TEST_DATABASE_DIALECT_VARIABLE, "").strip()
    if expected and expected != actual:
        raise ValueError(
            f"{TEST_DATABASE_DIALECT_VARIABLE} is {expected}, but the tests would run on "
            f"{actual}. Check {TEST_DATABASE_URL_VARIABLE}."
        )


def empty_database(url: str) -> None:
    """Drop every table in the test database, alembic_version included."""
    engine = create_engine(url)
    try:
        _drop_all_tables(engine)
    finally:
        engine.dispose()


@contextmanager
def mysql_database_defaults(url: str, options: str) -> Iterator[None]:
    """Change the MySQL test database's default character set or collation for a while.

    ``options`` is the tail of ALTER DATABASE, for example
    "COLLATE utf8mb4_unicode_ci". Tables created meanwhile take the new
    defaults. The old defaults come back afterwards, even if the block fails.
    """
    engine = create_engine(url)
    try:
        with engine.begin() as connection:
            charset, collation = connection.exec_driver_sql(
                "SELECT @@character_set_database, @@collation_database"
            ).one()
            connection.exec_driver_sql(f"ALTER DATABASE {options}")
        try:
            yield
        finally:
            with engine.begin() as connection:
                connection.exec_driver_sql(
                    f"ALTER DATABASE CHARACTER SET {charset} COLLATE {collation}"
                )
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
