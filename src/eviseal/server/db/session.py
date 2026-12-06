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

from eviseal.server.config import Settings

# Transaction isolation for PostgreSQL and MySQL. See create_db_engine.
SERVER_ISOLATION_LEVEL = "READ COMMITTED"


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
    """
    url = make_url(settings.database_url.get_secret_value())

    if url.get_backend_name() != "sqlite":
        return create_engine(url, pool_pre_ping=True, isolation_level=SERVER_ISOLATION_LEVEL)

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


def _enable_sqlite_foreign_keys(dbapi_connection: Any, _record: Any) -> None:
    """Turn on foreign key enforcement for one new SQLite connection."""
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()
