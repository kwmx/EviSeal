"""Tests for the shared secret reader used for key passphrases and passwords.

Owner: Faisal Alhisan (@kwmx)
Design: docs/security.md (keys and secrets)
"""

from pathlib import Path

import pytest

from eviseal.core.errors import InvalidRequestError, KeyMaterialError
from eviseal.core.keys import read_passphrase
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


def _no_terminal(prompt: str) -> str:
    # getpass with no terminal and nothing on standard input.
    raise EOFError


@pytest.mark.parametrize(
    ("env_var", "other_way"),
    [
        pytest.param("EVISEAL_TEST_SECRET", "set EVISEAL_TEST_SECRET", id="with a variable"),
        pytest.param(None, "give a password file", id="without a variable"),
    ],
)
def test_no_terminal_says_how_to_give_the_secret(
    monkeypatch: pytest.MonkeyPatch, env_var: str | None, other_way: str
) -> None:
    monkeypatch.delenv("EVISEAL_TEST_SECRET", raising=False)
    monkeypatch.setattr("getpass.getpass", _no_terminal)
    with pytest.raises(InvalidRequestError, match="no terminal") as raised:
        read_secret(env_var=env_var, label="password")
    assert str(raised.value).endswith(f"Run the command in a terminal, or {other_way}.")


def test_no_input_for_the_second_entry_is_the_same_error(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter(["first entry value"])

    def one_line_then_eof(prompt: str) -> str:
        try:
            return next(answers)
        except StopIteration:
            raise EOFError from None

    monkeypatch.setattr("getpass.getpass", one_line_then_eof)
    with pytest.raises(InvalidRequestError, match="no terminal"):
        read_secret(confirm=True, label="password")


def test_a_key_passphrase_with_no_terminal_is_a_key_error(monkeypatch: pytest.MonkeyPatch) -> None:
    # The receiver CLI turns KeyMaterialError into exit code 2 (docs/records.md).
    monkeypatch.delenv("EVISEAL_TEST_PASSPHRASE", raising=False)
    monkeypatch.setattr("getpass.getpass", _no_terminal)
    with pytest.raises(KeyMaterialError, match="set EVISEAL_TEST_PASSPHRASE"):
        read_passphrase(env_var="EVISEAL_TEST_PASSPHRASE")
