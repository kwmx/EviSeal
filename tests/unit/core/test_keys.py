"""Tests for key generation, key files, permissions and passphrases.

Owner: Faisal Alhisan (@kwmx)
Design: docs/records.md (key files), docs/security.md (keys)
"""

import json
import os
import stat
from pathlib import Path

import pytest

from eviseal.core import codec
from eviseal.core.errors import KeyMaterialError
from eviseal.core.keys import (
    KeyRole,
    create_key_files,
    generate_signing_key,
    load_signing_key,
    load_verification_key,
    read_passphrase,
    save_signing_key,
)
from eviseal.core.records import Checkpoint

PASSPHRASE = b"test passphrase for keys"
POSIX_ONLY = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")


def make_pair(tmp_path: Path, role: KeyRole = KeyRole.SYSTEM) -> tuple[Path, Path]:
    private, public = tmp_path / "test.key", tmp_path / "test.pub.json"
    create_key_files("test-key", role, private, public, PASSPHRASE)
    return private, public


def test_round_trip_signs_and_verifies(tmp_path: Path) -> None:
    private, public = make_pair(tmp_path, KeyRole.CHECKPOINT)
    signing = load_signing_key(private, PASSPHRASE)
    verifying = load_verification_key(public, frozenset({KeyRole.CHECKPOINT}))
    record = Checkpoint(
        signer_key_id="pending",
        case_id="case-001",
        issuer="central-server",
        issue_time="2026-12-12T09:30:00Z",
        entry_number=1,
        entry_hash="b" * 64,
    )
    assert codec.verify(codec.sign(record, signing), verifying).reason == "ok"


def test_key_repr_hides_private_key() -> None:
    key = generate_signing_key("system-test", KeyRole.SYSTEM)
    assert "private_key" not in repr(key)


def test_private_file_is_encrypted_and_public_file_has_no_roles(tmp_path: Path) -> None:
    private, public = make_pair(tmp_path)
    # Checks the PEM label without spelling out the full header line, which the
    # private-key commit hook would flag.
    assert "ENCRYPTED PRIVATE KEY-----" in private.read_text()
    public_data = json.loads(public.read_text())
    assert set(public_data) == {"format", "key_id", "algorithm", "public_key"}


@POSIX_ONLY
def test_private_file_is_owner_only(tmp_path: Path) -> None:
    private, _ = make_pair(tmp_path)
    assert stat.S_IMODE(private.stat().st_mode) == 0o600


def test_files_are_never_overwritten(tmp_path: Path) -> None:
    private, public = make_pair(tmp_path)
    before = private.read_bytes()
    with pytest.raises(KeyMaterialError, match="never overwritten"):
        create_key_files("test-key", KeyRole.SYSTEM, private, public, PASSPHRASE)
    assert private.read_bytes() == before


def test_existing_public_file_stops_before_private_is_written(tmp_path: Path) -> None:
    public = tmp_path / "taken.pub.json"
    public.write_text("{}")
    with pytest.raises(KeyMaterialError):
        create_key_files("test-key", KeyRole.SYSTEM, tmp_path / "new.key", public, PASSPHRASE)
    assert not (tmp_path / "new.key").exists()


def test_short_passphrase_is_refused(tmp_path: Path) -> None:
    key = generate_signing_key("test-key", KeyRole.SYSTEM)
    with pytest.raises(KeyMaterialError, match="at least"):
        save_signing_key(key, tmp_path / "test.key", b"short")


def test_wrong_passphrase_is_refused(tmp_path: Path) -> None:
    private, _ = make_pair(tmp_path)
    with pytest.raises(KeyMaterialError, match="passphrase"):
        load_signing_key(private, b"the wrong passphrase")


@POSIX_ONLY
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o660, 0o604])
def test_open_to_group_or_others_is_refused(tmp_path: Path, mode: int) -> None:
    private, _ = make_pair(tmp_path)
    private.chmod(mode)
    with pytest.raises(KeyMaterialError, match="chmod 600"):
        load_signing_key(private, PASSPHRASE)


def test_invalid_key_id_is_refused() -> None:
    with pytest.raises(KeyMaterialError, match="not a valid key ID"):
        generate_signing_key("bad id/../x", KeyRole.SYSTEM)


def test_verification_key_needs_roles_from_policy(tmp_path: Path) -> None:
    _, public = make_pair(tmp_path)
    with pytest.raises(KeyMaterialError, match="at least one role"):
        load_verification_key(public, frozenset())


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b'{"format": "eviseal-public-key-1", "format": "x"}',
        b'{"format": "other", "key_id": "k", "algorithm": "Ed25519", "public_key": "00"}',
        b"x" * 70_000,
    ],
)
def test_malformed_key_files_are_refused(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "bad.pub.json"
    path.write_bytes(content)
    with pytest.raises(KeyMaterialError):
        load_verification_key(path, frozenset({KeyRole.SYSTEM}))


def test_passphrase_from_file_strips_one_newline(tmp_path: Path) -> None:
    path = tmp_path / "passphrase"
    path.write_bytes(b"from a file  \n")
    assert read_passphrase(path) == b"from a file  "


def test_passphrase_from_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVISEAL_TEST_PASSPHRASE", "from the environment")
    assert read_passphrase(env_var="EVISEAL_TEST_PASSPHRASE") == b"from the environment"


def test_prompted_passphrases_must_match(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter(["first entry here", "second entry here"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    with pytest.raises(KeyMaterialError, match="do not match"):
        read_passphrase(confirm=True)


def test_empty_passphrase_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "passphrase"
    path.write_bytes(b"\n")
    with pytest.raises(KeyMaterialError, match="empty"):
        read_passphrase(path)


def test_missing_public_folder_writes_nothing(tmp_path: Path) -> None:
    private = tmp_path / "test.key"
    public = tmp_path / "missing" / "test.pub.json"
    with pytest.raises(KeyMaterialError, match="does not exist"):
        create_key_files("test-key", KeyRole.SYSTEM, private, public, PASSPHRASE)
    assert not private.exists()


def test_failed_public_write_removes_private_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_args: object) -> None:
        raise KeyMaterialError("simulated write failure")

    monkeypatch.setattr("eviseal.core.keys.save_public_key", refuse)
    private = tmp_path / "test.key"
    with pytest.raises(KeyMaterialError, match="simulated"):
        create_key_files("test-key", KeyRole.SYSTEM, private, tmp_path / "p.json", PASSPHRASE)
    assert not private.exists()


def test_oversized_passphrase_file_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "passphrase"
    path.write_bytes(b"x" * 5000)
    with pytest.raises(KeyMaterialError, match="too large"):
        read_passphrase(path)
