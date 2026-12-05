"""Tests for loading the server's signing keys from settings.

Owner: Faisal Alhisan (@kwmx)
Design: docs/setup.md (keys)
"""

from collections.abc import Iterator
from pathlib import Path

import pytest

from eviseal.core.errors import KeyMaterialError
from eviseal.core.keys import KeyRole, create_key_files
from eviseal.server.config import Settings
from eviseal.server.signing import clear_key_cache, server_key

PASSPHRASE = b"server test passphrase"


@pytest.fixture(autouse=True)
def fresh_cache() -> Iterator[None]:
    clear_key_cache()
    yield
    clear_key_cache()


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    passphrase_file = tmp_path / "passphrase"
    passphrase_file.write_bytes(PASSPHRASE + b"\n")
    for role in (KeyRole.SYSTEM, KeyRole.CHECKPOINT):
        create_key_files(
            f"{role}-test",
            role,
            tmp_path / f"{role}.key",
            tmp_path / f"{role}.pub.json",
            PASSPHRASE,
        )
    return Settings(
        data_dir=tmp_path,
        system_key_file=tmp_path / "system.key",
        checkpoint_key_file=tmp_path / "checkpoint.key",
        key_passphrase_file=passphrase_file,
    )


def test_loads_each_server_key_by_role(settings: Settings) -> None:
    assert server_key(settings, KeyRole.SYSTEM).key_id == "system-test"
    assert server_key(settings, KeyRole.CHECKPOINT).key_id == "checkpoint-test"


def test_key_is_loaded_once(settings: Settings) -> None:
    assert server_key(settings, KeyRole.SYSTEM) is server_key(settings, KeyRole.SYSTEM)


def test_server_never_holds_receiver_key(settings: Settings) -> None:
    with pytest.raises(KeyMaterialError, match="never holds"):
        server_key(settings, KeyRole.RECEIVER)


def test_missing_settings_name_the_variable(tmp_path: Path) -> None:
    with pytest.raises(KeyMaterialError, match="EVISEAL_SYSTEM_KEY_FILE"):
        server_key(Settings(data_dir=tmp_path), KeyRole.SYSTEM)


def test_key_file_for_another_role_is_refused(settings: Settings) -> None:
    swapped = settings.model_copy(update={"system_key_file": settings.checkpoint_key_file})
    with pytest.raises(KeyMaterialError, match="not a system key"):
        server_key(swapped, KeyRole.SYSTEM)
