"""Shared pytest fixtures for the whole test suite.

Fixtures here are available to every test without an import. Keep them small and
general; fixtures for one area belong in that area's test folder.

Owner: Faisal Alhisan (@kwmx)
Design: docs/testing.md
"""

import shutil
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from eviseal.core.clock import FixedClock

REPO_ROOT = Path(__file__).resolve().parent.parent


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip tests marked needs_sleuthkit when fls or icat is not on PATH."""
    if shutil.which("fls") and shutil.which("icat"):
        return
    skip = pytest.mark.skip(reason="needs fls and icat from The Sleuth Kit on PATH")
    for item in items:
        if "needs_sleuthkit" in item.keywords:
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
def server_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Point the backend settings at a throwaway SQLite database and data folder.

    Clears the cached settings before and after, so no test sees another test's
    environment.
    """
    pytest.importorskip("pydantic_settings")
    from eviseal.server.config import get_settings

    monkeypatch.setenv("EVISEAL_DATABASE_URL", f"sqlite:///{tmp_path / 'eviseal.db'}")
    monkeypatch.setenv("EVISEAL_DATA_DIR", str(tmp_path / "data"))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()
