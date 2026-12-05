"""Load the server's signing keys once and hand them to the services.

The central server holds two private keys: the system key, which signs
certificates, inventories, approvals, custody entries and manifests, and the
checkpoint key, which signs case checkpoints. Services ask for a key by role
through ``server_key`` and never open key files themselves.

Paths come from EVISEAL_SYSTEM_KEY_FILE, EVISEAL_CHECKPOINT_KEY_FILE and
EVISEAL_KEY_PASSPHRASE_FILE. A key is read and decrypted on first use and then
kept in memory for the life of the process.

Owner: Faisal Alhisan (@kwmx), task FAI-1
Design: docs/architecture.md (keys), docs/security.md (keys), docs/setup.md
"""

from functools import lru_cache
from pathlib import Path

from eviseal.core.errors import KeyMaterialError
from eviseal.core.keys import KeyRole, SigningKey, load_signing_key, read_passphrase
from eviseal.server.config import Settings

# Environment variable that sets each role's key file, for error messages.
_KEY_SETTING = {
    KeyRole.SYSTEM: "EVISEAL_SYSTEM_KEY_FILE",
    KeyRole.CHECKPOINT: "EVISEAL_CHECKPOINT_KEY_FILE",
}


def server_key(settings: Settings, role: KeyRole) -> SigningKey:
    """Return the server's signing key for ``role``.

    Raises:
        KeyMaterialError: If the role is not a server role, its key file or the
            passphrase file is not configured, the key cannot be loaded, or the
            file holds a key for another role.
    """
    if role is KeyRole.SYSTEM:
        key_file = settings.system_key_file
    elif role is KeyRole.CHECKPOINT:
        key_file = settings.checkpoint_key_file
    else:
        raise KeyMaterialError(f"The central server never holds a {role} key.")

    if key_file is None:
        raise KeyMaterialError(f"Set {_KEY_SETTING[role]} to the {role} key file.")
    if settings.key_passphrase_file is None:
        raise KeyMaterialError("Set EVISEAL_KEY_PASSPHRASE_FILE to the key passphrase file.")
    return _load_cached(role, key_file.resolve(), settings.key_passphrase_file.resolve())


def clear_key_cache() -> None:
    """Forget loaded keys, so the next call reads the files again (tests, key rotation)."""
    _load_cached.cache_clear()


@lru_cache(maxsize=4)
def _load_cached(role: KeyRole, key_file: Path, passphrase_file: Path) -> SigningKey:
    """Read, decrypt and check one key file. Cached by role and paths."""
    key = load_signing_key(key_file, read_passphrase(passphrase_file))
    if key.role is not role:
        raise KeyMaterialError(f"{key_file} holds a {key.role} key, not a {role} key.")
    return key
