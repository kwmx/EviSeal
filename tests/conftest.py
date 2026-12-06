"""Shared pytest fixtures for the whole test suite.

Fixtures here are available to every test without an import. Keep them small and
general; fixtures for one area belong in that area's test folder.

Owner: Faisal Alhisan (@kwmx)
Design: docs/testing.md
"""

import os
import shutil
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from eviseal.core.clock import FixedClock

REPO_ROOT = Path(__file__).resolve().parent.parent


def pytest_configure(config: pytest.Config) -> None:
    """Refuse to start if the test database settings are unsafe or disagree.

    EVISEAL_TEST_DATABASE_URL must name a database meant only for tests, and
    the database the run would use must match EVISEAL_TEST_DATABASE_DIALECT.
    """
    variables = ("EVISEAL_TEST_DATABASE_URL", "EVISEAL_TEST_DATABASE_DIALECT")
    if not any(os.environ.get(name, "").strip() for name in variables):
        return
    # Imported only now: it needs SQLAlchemy, which the base install lacks.
    from support.database import check_test_database_settings

    try:
        check_test_database_settings()
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from exc


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Mark tests that use the test database, and skip Sleuth Kit tests without the tools.

    A test that uses the database_url fixture, directly or through another
    fixture, gets the database marker. CI's PostgreSQL and MySQL jobs select
    tests by this marker, so a new database test joins those runs on its own.
    """
    has_sleuthkit = bool(shutil.which("fls") and shutil.which("icat"))
    skip = pytest.mark.skip(reason="needs fls and icat from The Sleuth Kit on PATH")
    for item in items:
        if "database_url" in getattr(item, "fixturenames", ()):
            item.add_marker(pytest.mark.database)
        if not has_sleuthkit and "needs_sleuthkit" in item.keywords:
            item.add_marker(skip)


@pytest.fixture
def repo_root() -> Path:
    """Absolute path of the repository root."""
    return REPO_ROOT


@pytest.fixture
def fixed_clock() -> FixedClock:
    """A clock stopped at a known moment during the pilot week."""
    return FixedClock(datetime(2026, 12, 12, 9, 30, 0, tzinfo=UTC))


@pytest.fixture
def database_url(tmp_path: Path) -> str:
    """URL of an empty database for one test.

    A new SQLite file under the test's folder, unless EVISEAL_TEST_DATABASE_URL
    names a PostgreSQL or MySQL test database. That database is emptied first,
    so the test starts with no tables (tests/support/database.py).
    """
    pytest.importorskip("sqlalchemy")
    from support.database import configured_test_database_url, empty_database

    url = configured_test_database_url()
    if url is None:
        return f"sqlite:///{tmp_path / 'eviseal.db'}"
    empty_database(url)
    return url


@pytest.fixture
def server_env(
    tmp_path: Path, database_url: str, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Path]:
    """Point the backend settings at an empty test database and a throwaway data folder.

    Clears the cached settings before and after, so no test sees another test's
    environment.
    """
    pytest.importorskip("pydantic_settings")
    from eviseal.server.config import get_settings

    monkeypatch.setenv("EVISEAL_DATABASE_URL", database_url)
    monkeypatch.setenv("EVISEAL_DATA_DIR", str(tmp_path / "data"))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()
