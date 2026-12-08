"""Server test setup: server keys, settings and the files an export released.

The server test fixtures (tests/unit/server/conftest.py), test_export.py and
the SAE-8 A3 step (evaluation/scripts/eviseal_export.py) call these, so each
exists once (#78).

Owner: Saeed Alzahrani (@salza93), task SAE-8, moved from Faisal Alhisan's
server fixtures (FAI-3, FAI-8)
Design: docs/testing.md
"""

from pathlib import Path
from typing import Final

from eviseal.core.keys import KeyRole, create_key_files
from eviseal.server.config import Settings

# Test-only passphrase for the server keys. Never use it outside tests.
SERVER_KEY_PASSPHRASE: Final = b"server test key passphrase"


def write_server_keys(folder: Path) -> Path:
    """Write a system key, a checkpoint key and their passphrase file to ``folder``; return it."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "passphrase").write_bytes(SERVER_KEY_PASSPHRASE + b"\n")
    for role in (KeyRole.SYSTEM, KeyRole.CHECKPOINT):
        create_key_files(
            f"{role}-test",
            role,
            folder / f"{role}.key",
            folder / f"{role}.pub.json",
            SERVER_KEY_PASSPHRASE,
        )
    return folder


def server_settings_for(data_dir: Path, database_url: str, keys: Path) -> Settings:
    """Settings with this database, the keys in ``keys``, a low scrypt cost and short limits."""
    return Settings(
        database_url=database_url,
        data_dir=data_dir,
        system_key_file=keys / "system.key",
        checkpoint_key_file=keys / "checkpoint.key",
        key_passphrase_file=keys / "passphrase",
        password_hash_cost=10,
        session_ttl_seconds=3600,
        login_max_failures=3,
        login_lockout_seconds=600,
    )


def released_files(settings: Settings) -> list[Path]:
    """Every file an export could have written: ZIPs, handoff copies and checkpoints."""
    folders = (settings.evidence_dir / "exports", settings.handoff_dir, settings.checkpoint_dir)
    return [
        path
        for folder in folders
        if folder.exists()
        for path in folder.rglob("*")
        if path.is_file()
    ]
