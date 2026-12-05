"""Database engine and session handling.

Services open one session per unit of work with ``session_scope``: it commits
when the block finishes and rolls back if anything raises, so a half-finished
change never reaches the database.

Owner: Faisal Alhisan (@kwmx)
Design: docs/conventions.md (database models)
"""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event, make_url
from sqlalchemy.orm import Session, sessionmaker

from eviseal.server.config import Settings


def create_db_engine(settings: Settings) -> Engine:
    """Create the engine for the configured database URL.

    For a SQLite file, the parent folder is created first and foreign keys are
    switched on for every connection (SQLite leaves them off by default).
    """
    url = make_url(settings.database_url.get_secret_value())

    if url.get_backend_name() != "sqlite":
        return create_engine(url, pool_pre_ping=True)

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
