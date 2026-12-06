"""Tests for backend settings and database session handling.

Owner: Faisal Alhisan (@kwmx)
Design: docs/setup.md (environment variables), docs/conventions.md (database models)
"""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DataError

from eviseal.server.config import Settings, get_settings
from eviseal.server.db.models.cases import Case
from eviseal.server.db.session import (
    SERVER_ISOLATION_LEVEL,
    Database,
    create_db_engine,
    make_session_factory,
    session_scope,
)


def test_settings_read_environment(server_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVISEAL_ALLOWED_ORIGINS", '["http://localhost:9999"]')
    settings = get_settings()
    assert settings.allowed_origins == ["http://localhost:9999"]
    assert settings.evidence_dir == server_env / "data" / "evidence"
    assert settings.upload_dir == server_env / "data" / "uploads"


def test_database_password_never_appears_in_repr() -> None:
    settings = Settings(database_url="postgresql+psycopg://eviseal:hunter2-test@db/eviseal")
    assert "hunter2-test" not in repr(settings)
    assert "hunter2-test" not in str(settings.database_url)


def test_sqlite_engine_creates_folder_and_enforces_foreign_keys(tmp_path: Path) -> None:
    db_file = tmp_path / "nested" / "eviseal.db"
    engine = create_db_engine(Settings(database_url=f"sqlite:///{db_file}"))
    with engine.connect() as connection:
        assert connection.execute(text("PRAGMA foreign_keys")).scalar() == 1
    assert db_file.parent.is_dir()


def test_session_scope_rolls_back_on_error(tmp_path: Path) -> None:
    engine = create_db_engine(Settings(database_url=f"sqlite:///{tmp_path / 'eviseal.db'}"))
    factory = make_session_factory(engine)
    with session_scope(factory) as session:
        session.execute(text("CREATE TABLE notes (body TEXT)"))

    with pytest.raises(RuntimeError), session_scope(factory) as session:
        session.execute(text("INSERT INTO notes VALUES ('kept only on success')"))
        raise RuntimeError("simulated failure")

    with session_scope(factory) as session:
        assert session.execute(text("SELECT COUNT(*) FROM notes")).scalar() == 0


def test_server_databases_read_committed_changes(database: Database) -> None:
    # Sign-in rereads an account's lock and must see a parallel request's commit.
    if database.engine.dialect.name == "sqlite":
        pytest.skip("SQLite runs one writer at a time; isolation levels do not apply.")
    with database.engine.connect() as connection:
        assert connection.get_isolation_level() == SERVER_ISOLATION_LEVEL


def test_server_databases_refuse_values_longer_than_their_column(database: Database) -> None:
    # SQLite stores any length; PostgreSQL and strict MySQL must refuse, never cut short.
    if database.engine.dialect.name == "sqlite":
        pytest.skip("SQLite does not enforce VARCHAR lengths.")
    created = datetime(2026, 12, 12, 9, 30, tzinfo=UTC)
    with pytest.raises(DataError), database.scope() as session:
        session.add(Case(case_id="case-001", title="x" * 201, created_at=created))


def test_mysql_connections_are_strict(mysql_database_url: str) -> None:
    # The server's own default has STRICT_TRANS_TABLES only, so STRICT_ALL_TABLES
    # shows the connection set its own mode rather than trusting the server's.
    engine = create_db_engine(Settings(database_url=mysql_database_url))
    try:
        with engine.connect() as connection:
            mode = connection.execute(text("SELECT @@SESSION.sql_mode")).scalar()
    finally:
        engine.dispose()
    assert "STRICT_ALL_TABLES" in str(mode).split(",")
