"""Tests for the shared secret reader used for key passphrases and passwords.

Owner: Faisal Alhisan (@kwmx)
Design: docs/security.md (keys and secrets)
"""

from pathlib import Path

import pytest

from eviseal.core.errors import InvalidRequestError
from eviseal.core.secret_input import read_secret


def test_file_wins_over_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "secret"
    path.write_bytes(b"from the file\r\n")
    monkeypatch.setenv("EVISEAL_TEST_SECRET", "from the environment")
    assert read_secret(path, env_var="EVISEAL_TEST_SECRET") == b"from the file"


def test_prompt_uses_the_label(monkeypatch: pytest.MonkeyPatch) -> None:
    prompts: list[str] = []
    answers = iter(["typed password value", "typed password value"])

    def fake_getpass(prompt: str) -> str:
        prompts.append(prompt)
        return next(answers)

    monkeypatch.setattr("getpass.getpass", fake_getpass)
    assert read_secret(confirm=True, label="password for leader.one") == b"typed password value"
    assert prompts == ["Password for leader.one: ", "Repeat the password for leader.one: "]


def test_problems_name_the_secret(tmp_path: Path) -> None:
    with pytest.raises(InvalidRequestError, match="password file"):
        read_secret(tmp_path / "missing", label="password")
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    with pytest.raises(InvalidRequestError, match="password is empty"):
        read_secret(empty, label="password")
