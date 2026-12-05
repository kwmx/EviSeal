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
    assert main(["users", "create"]) == 1
    assert "FAI-3" in capsys.readouterr().err


def test_keys_generate_creates_server_key_pair(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    passphrase = tmp_path / "passphrase"
    passphrase.write_text("server cli test passphrase\n")
    args = ["keys", "generate", "--role", "checkpoint", "--key-id", "checkpoint-2026"]
    args += ["--out", str(tmp_path / "cp.key"), "--public-out", str(tmp_path / "cp.pub.json")]
    args += ["--passphrase-file", str(passphrase)]
    assert main(args) == 0
    assert "checkpoint key checkpoint-2026" in capsys.readouterr().out

    # Running it again must not replace the existing key.
    assert main(args) == 1
    assert "never overwritten" in capsys.readouterr().err


def test_keys_generate_refuses_receiver_role(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        main(
            [
                "keys",
                "generate",
                "--role",
                "receiver",
                "--key-id",
                "r",
                "--out",
                "a",
                "--public-out",
                "b",
            ]
        )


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
