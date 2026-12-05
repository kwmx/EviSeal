"""Tests for the eviseal-server admin commands.

Owner: Faisal Alhisan (@kwmx)
Design: docs/setup.md
"""

from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from eviseal.server.cli import main


def test_unbuilt_command_names_its_task(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["keys", "generate"]) == 1
    assert "FAI-1" in capsys.readouterr().err


def test_db_upgrade_needs_alembic_ini(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["db", "upgrade"]) == 2
    assert "alembic.ini" in capsys.readouterr().err


def test_db_upgrade_runs_on_fresh_sqlite(
    server_env: Path, repo_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(repo_root)
    assert main(["db", "upgrade"]) == 0
    assert (server_env / "eviseal.db").is_file()


def test_migrations_have_a_single_head(repo_root: Path) -> None:
    # Two branches that each add a migration create two heads. Merge them with
    # "alembic merge heads" before merging the second pull request.
    scripts = ScriptDirectory.from_config(Config(str(repo_root / "alembic.ini")))
    assert len(scripts.get_heads()) <= 1
