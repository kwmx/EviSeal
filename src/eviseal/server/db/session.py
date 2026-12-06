"""Database engine and session handling.

A Database holds the engine and its session factory. The API creates one at
start-up and hands it to the services; the admin commands create their own.

Services open one session per unit of work with ``Database.scope()``: it commits
when the block finishes and rolls back if anything raises, so a half-finished
change never reaches the database.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (database models)
"""

from collections.abc import Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from typing import Any, Self

from sqlalchemy import Engine, create_engine, event, make_url
from sqlalchemy.orm import Session, sessionmaker

from eviseal.core.errors import StorageError
from eviseal.server.config import Settings

# Transaction isolation for PostgreSQL and MySQL. See create_db_engine.
SERVER_ISOLATION_LEVEL = "READ COMMITTED"

# sql_mode for every MySQL connection: MySQL 8.4's default, with
# STRICT_ALL_TABLES in place of STRICT_TRANS_TABLES. A server configured
# without strict mode cuts over-long values short and stores characters it
# cannot hold as "?", which silently changes signed records.
MYSQL_SQL_MODE = (
    "ONLY_FULL_GROUP_BY,STRICT_ALL_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,"
    "ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"
)

# The only character set that holds every character a record may contain.
MYSQL_CHARSET = "utf8mb4"


class Database:
    """The case database: one engine and the factory for its sessions."""

    def __init__(self, engine: Engine) -> None:
        """Wrap an engine that is already configured."""
        self.engine = engine
        self._factory = make_session_factory(engine)

    @classmethod
    def from_settings(cls, settings: Settings) -> Self:
        """Connect to the database named by EVISEAL_DATABASE_URL."""
        return cls(create_db_engine(settings))

    def scope(self) -> AbstractContextManager[Session]:
        """Open one unit of work. See ``session_scope``."""
        return session_scope(self._factory)

    def dispose(self) -> None:
        """Close every pooled connection."""
        self.engine.dispose()


def create_db_engine(settings: Settings) -> Engine:
    """Create the engine for the configured database URL.

    For a SQLite file, the parent folder is created first and foreign keys are
    switched on for every connection (SQLite leaves them off by default).

    PostgreSQL and MySQL connections use READ COMMITTED, so a read inside a
    transaction sees what other transactions have committed since it began.
    That is PostgreSQL's default but not MySQL's (REPEATABLE READ), and the
    services rely on it: sign-in reads an account's lock again after the slow
    password check to catch a lock set by a parallel request in the meantime.

    Every MySQL connection is made strict and refused unless the database and
    the connection use utf8mb4 (see _prepare_mysql_connection).
    """
    url = make_url(settings.database_url.get_secret_value())

    if url.get_backend_name() != "sqlite":
        engine = create_engine(url, pool_pre_ping=True, isolation_level=SERVER_ISOLATION_LEVEL)
        if url.get_backend_name() == "mysql":
            # insert=True runs this before SQLAlchemy's first-connect setup,
            # which reads sql_mode to decide how to quote names.
            event.listen(engine, "connect", _prepare_mysql_connection, insert=True)
        return engine

    if url.database and url.database != ":memory:":
        Path(url.database).parent.mkdir(parents=True, exist_ok=True)
    # FastAPI may run a request on a different thread from the one that opened
    # the connection, so SQLite's same-thread check has to be off.
    engine = create_engine(url, connect_args={"check_same_thread": False})
    event.listen(engine, "connect", _enable_sqlite_foreign_keys)
    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Return a session factory bound to ``engine``."""
    return sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def session_scope(factory: sessionmaker[Session]) -> Iterator[Session]:
    """Open a session, commit on success and roll back on any error."""
    session = factory()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()


def _prepare_mysql_connection(dbapi_connection: Any, _record: Any) -> None:
    """Make one new MySQL connection strict, and refuse it unless it uses utf8mb4.

    Raises:
        StorageError: If the database or the connection uses another character
            set. Free text and record JSON would then lose characters.
    """
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute(f"SET SESSION sql_mode = '{MYSQL_SQL_MODE}'")
        cursor.execute("SELECT @@character_set_database, @@character_set_connection")
        database_charset, connection_charset = cursor.fetchone()
    finally:
        cursor.close()
    if database_charset != MYSQL_CHARSET or connection_charset != MYSQL_CHARSET:
        # SQLAlchemy closes the connection when a connect listener raises.
        raise StorageError(
            f"The MySQL database uses character set {database_charset} and the connection "
            f"{connection_charset}; eviSeal needs {MYSQL_CHARSET} for both. Create the "
            f"database with CHARACTER SET {MYSQL_CHARSET} and end EVISEAL_DATABASE_URL "
            f"with ?charset={MYSQL_CHARSET}."
        )


def _enable_sqlite_foreign_keys(dbapi_connection: Any, _record: Any) -> None:
    """Turn on foreign key enforcement for one new SQLite connection."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()
