"""Tests for loading the receiver's inputs before the ZIP is frozen.

load_inputs must turn every problem with the policy, a trusted key or the
receiver key into UnsafeInputError (exit 2), and must not ask for the
passphrase until the policy and trusted keys have loaded.

Owner: Saeed Alzahrani (@salza93), task SAE-2
Design: A4 view 05, docs/records.md (CLI exit codes)
"""

import getpass
from pathlib import Path

import pytest

from eviseal.cli.verifier import RECEIVER_KEY_PASSPHRASE_ENV, load_inputs
from eviseal.core.errors import UnsafeInputError
from eviseal.core.keys import KeyRole, create_key_files
from support.policies import (
    RECEIVER_KEY_ID,
    RECEIVER_PASSPHRASE,
    ReceiverFiles,
    example_policy,
    write_receiver_files,
)


@pytest.fixture
def files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ReceiverFiles:
    monkeypatch.setenv(RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    return write_receiver_files(tmp_path)


@pytest.fixture
def no_prompt(files: ReceiverFiles, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail the test if anything asks for a passphrase at the terminal.

    Depends on ``files`` so it runs after that fixture sets the variable.
    """

    def refuse(*_args: object, **_kwargs: object) -> str:
        raise AssertionError("The passphrase was asked for.")

    monkeypatch.delenv(RECEIVER_KEY_PASSPHRASE_ENV, raising=False)
    monkeypatch.setattr(getpass, "getpass", refuse)


def test_valid_inputs_load(files: ReceiverFiles) -> None:
    inputs = load_inputs(files.policy_path, files.signing_key_path)
    assert inputs.signing_key.key_id == RECEIVER_KEY_ID
    assert inputs.signing_key.role == KeyRole.RECEIVER
    assert inputs.roster.case_id == inputs.policy.case_id
    assert set(inputs.keys) == set(inputs.policy.key_roles)


def test_a_wrong_passphrase_is_an_input_error(
    files: ReceiverFiles, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(RECEIVER_KEY_PASSPHRASE_ENV, "not the passphrase")
    with pytest.raises(UnsafeInputError, match="Check the passphrase"):
        load_inputs(files.policy_path, files.signing_key_path)


def test_a_key_with_another_role_is_an_input_error(files: ReceiverFiles, tmp_path: Path) -> None:
    system_key = tmp_path / "system.key"
    create_key_files(
        "eviseal-system-2",
        KeyRole.SYSTEM,
        system_key,
        tmp_path / "system.pub.json",
        RECEIVER_PASSPHRASE.encode(),
    )
    with pytest.raises(UnsafeInputError, match="holds a system key"):
        load_inputs(files.policy_path, system_key)


def test_a_malformed_receiver_key_file_is_an_input_error(files: ReceiverFiles) -> None:
    files.signing_key_path.write_text("{}", encoding="utf-8")
    with pytest.raises(UnsafeInputError, match="not a valid eviSeal key file"):
        load_inputs(files.policy_path, files.signing_key_path)


@pytest.mark.usefixtures("no_prompt")
def test_a_missing_receiver_key_is_reported_before_the_prompt(files: ReceiverFiles) -> None:
    files.signing_key_path.unlink()
    with pytest.raises(UnsafeInputError, match="Could not read the receiver key file"):
        load_inputs(files.policy_path, files.signing_key_path)


@pytest.mark.usefixtures("no_prompt")
def test_a_broken_policy_is_reported_before_the_prompt(files: ReceiverFiles) -> None:
    policy = example_policy()
    policy["required_checks"] = ["archive_screen"]
    files.write_policy(policy)
    with pytest.raises(UnsafeInputError, match="must require"):
        load_inputs(files.policy_path, files.signing_key_path)
