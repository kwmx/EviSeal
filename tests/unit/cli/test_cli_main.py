"""Tests for the companion CLI entry point.

Owner: Saeed Alzahrani (@salza93)
Design: A4 section 3.5
"""

from pathlib import Path

import pytest

from eviseal.cli import verifier
from eviseal.cli.main import main
from eviseal.core.errors import StorageError
from eviseal.core.results import ExitCode
from support.policies import RECEIVER_PASSPHRASE, trust_server_keys, write_receiver_files
from support.transfers import build_n1


def test_help_exits_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(["--help"])
    assert caught.value.code == 0
    assert "verify" in capsys.readouterr().out


def test_verify_requires_policy() -> None:
    with pytest.raises(SystemExit) as caught:
        main(["verify", "transfer.zip"])
    assert caught.value.code == 2


def verify_args(tmp_path: Path) -> list[str]:
    """A complete verify command line with paths under the test folder."""
    return [
        "verify",
        str(tmp_path / "transfer.zip"),
        "--policy",
        str(tmp_path / "policy.json"),
        "--signing-key",
        str(tmp_path / "receiver.key"),
        "--store",
        str(tmp_path / "store"),
    ]


def test_verify_with_a_missing_zip_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = write_receiver_files(tmp_path)
    monkeypatch.setenv(verifier.RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    args = verify_args(tmp_path)
    args[args.index("--signing-key") + 1] = str(files.signing_key_path)
    assert main(args) == ExitCode.INPUT_ERROR
    assert "cannot be opened" in capsys.readouterr().err


def test_verify_decides_and_says_where_it_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    n1_folder, receiver = tmp_path / "n1", tmp_path / "receiver"
    n1_folder.mkdir()
    receiver.mkdir()
    n1 = build_n1(n1_folder)
    files = trust_server_keys(write_receiver_files(receiver), n1.system_key, n1.checkpoint_key)
    monkeypatch.setenv(verifier.RECEIVER_KEY_PASSPHRASE_ENV, RECEIVER_PASSPHRASE)
    args = verify_args(tmp_path)
    args[1] = str(n1.zip_path)
    args[args.index("--policy") + 1] = str(files.policy_path)
    args[args.index("--signing-key") + 1] = str(files.signing_key_path)
    # No checkpoint is supplied, so history is F0 and the decision is Hold.
    assert main(args) == ExitCode.HOLD
    assert "Hold: the report and receipt are in" in capsys.readouterr().out


def test_verify_with_a_missing_policy_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(verify_args(tmp_path)) == ExitCode.INPUT_ERROR
    assert "Could not read the policy file" in capsys.readouterr().err


def test_verify_with_a_wrong_passphrase_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = write_receiver_files(tmp_path)
    monkeypatch.setenv(verifier.RECEIVER_KEY_PASSPHRASE_ENV, "not the passphrase")
    args = verify_args(tmp_path)
    args[args.index("--signing-key") + 1] = str(files.signing_key_path)
    assert main(args) == ExitCode.INPUT_ERROR
    assert "Check the passphrase" in capsys.readouterr().err


def test_storage_failure_is_a_clean_service_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail_commit(*_args: object, **_kwargs: object) -> ExitCode:
        raise StorageError("The receiver store could not save the result.")

    monkeypatch.setattr(verifier, "run_verify", fail_commit)
    assert main(verify_args(tmp_path)) == ExitCode.SERVICE_ERROR
    error_output = capsys.readouterr().err
    assert "could not save" in error_output
    assert "Traceback" not in error_output


def test_keys_generate_creates_receiver_key_pair(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    passphrase = tmp_path / "passphrase"
    passphrase.write_text("receiver cli test passphrase\n")
    code = main(
        [
            "keys",
            "generate",
            "--key-id",
            "receiver-2026",
            "--out",
            str(tmp_path / "receiver.key"),
            "--public-out",
            str(tmp_path / "receiver.pub.json"),
            "--passphrase-file",
            str(passphrase),
        ]
    )
    assert code == 0
    assert "receiver key receiver-2026" in capsys.readouterr().out
    assert (tmp_path / "receiver.pub.json").is_file()


def test_ctrl_c_stops_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def interrupt(*_args: object, **_kwargs: object) -> ExitCode:
        raise KeyboardInterrupt

    monkeypatch.setattr(verifier, "run_verify", interrupt)
    assert main(verify_args(tmp_path)) == 130
    assert "Traceback" not in capsys.readouterr().err
