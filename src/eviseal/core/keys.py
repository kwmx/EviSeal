"""Signing keys, verification keys, key files and the key ring a verifier trusts.

eviSeal keeps keys separate by role (A4 Appendix D.1):
    system      signs the sender's records: certificates, inventories,
                approvals, custody entries and manifests.
    checkpoint  signs case checkpoints published outside the ZIP. It is a
                separate key from the system key, so a receiver can trust it
                for checkpoints only.
    receiver    signs receipts. Only the receiving team holds it.

Key files (docs/records.md, key files):
    A private key file is JSON holding the key ID, its role and the Ed25519
    key as passphrase-encrypted PKCS#8 PEM. It is created with owner-only
    permissions and never overwritten.
    A public key file is JSON holding the key ID and the 32-byte public key in
    hex. It carries no roles: the verifier's own policy decides what each key
    may sign, so a key file cannot grant itself authority.

A key found inside a ZIP is never trusted; the verifier builds its key ring from
local policy only (A4 section A.4).

Owner: Faisal Alhisan (@kwmx), task FAI-1
Design: A4 sections A.4 and A.6, docs/records.md (key files), docs/security.md (keys)
"""

import getpass
import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Literal

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import StringConstraints, TypeAdapter, ValidationError

from eviseal.core.errors import KeyMaterialError, RecordFormatError
from eviseal.core.records import Identifier, Record
from eviseal.core.strict_json import loads_strict

# Shortest passphrase accepted for a private key file, in bytes.
MIN_PASSPHRASE_BYTES: Final = 12

# Key files are small. Anything larger is not a key file and is not read.
MAX_KEY_FILE_BYTES: Final = 64 * 1024

# Longest passphrase file read, so a wrong path such as /dev/zero cannot hang.
MAX_PASSPHRASE_FILE_BYTES: Final = 4096

SIGNING_KEY_FORMAT: Final = "eviseal-signing-key-1"
PUBLIC_KEY_FORMAT: Final = "eviseal-public-key-1"

_IDENTIFIER: TypeAdapter[str] = TypeAdapter(Identifier)


class KeyRole(StrEnum):
    """What a key is allowed to sign."""

    SYSTEM = "system"
    CHECKPOINT = "checkpoint"
    RECEIVER = "receiver"


@dataclass(frozen=True)
class SigningKey:
    """A private Ed25519 key with its ID and role.

    The private key is left out of repr() so it cannot leak into logs or
    tracebacks by accident.
    """

    key_id: str
    role: KeyRole
    private_key: Ed25519PrivateKey = field(repr=False, compare=False)

    def verification_key(self, roles: frozenset[KeyRole] | None = None) -> "VerificationKey":
        """Return the matching public key, trusted for ``roles`` (default: this key's role)."""
        return VerificationKey(
            key_id=self.key_id,
            roles=roles if roles is not None else frozenset({self.role}),
            public_key=self.private_key.public_key(),
        )


@dataclass(frozen=True)
class VerificationKey:
    """A public Ed25519 key the local policy trusts for the listed roles."""

    key_id: str
    roles: frozenset[KeyRole]
    public_key: Ed25519PublicKey = field(compare=False)


KeyRing = Mapping[str, VerificationKey]
"""Trusted verification keys, looked up by signer_key_id."""


class SigningKeyFile(Record):
    """JSON layout of a private key file."""

    format: Literal["eviseal-signing-key-1"]
    key_id: Identifier
    role: KeyRole
    private_key_pem: Annotated[str, StringConstraints(max_length=8192)]


class PublicKeyFile(Record):
    """JSON layout of a public key file."""

    format: Literal["eviseal-public-key-1"]
    key_id: Identifier
    algorithm: Literal["Ed25519"]
    public_key: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


def generate_signing_key(key_id: str, role: KeyRole) -> SigningKey:
    """Create a new random Ed25519 signing key.

    Raises:
        KeyMaterialError: If ``key_id`` is not a valid eviSeal identifier.
    """
    return SigningKey(
        key_id=_valid_key_id(key_id), role=role, private_key=Ed25519PrivateKey.generate()
    )


def save_signing_key(key: SigningKey, path: Path, passphrase: bytes) -> None:
    """Write ``key`` to ``path``, encrypted with ``passphrase``, owner-only permissions.

    Raises:
        KeyMaterialError: If the passphrase is too short, or the file already
            exists or cannot be written.
    """
    if len(passphrase) < MIN_PASSPHRASE_BYTES:
        raise KeyMaterialError(
            f"Use a passphrase of at least {MIN_PASSPHRASE_BYTES} characters for a private key."
        )
    pem = key.private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )
    record = SigningKeyFile(
        format=SIGNING_KEY_FORMAT, key_id=key.key_id, role=key.role, private_key_pem=pem.decode()
    )
    _write_new_file(path, record.model_dump_json(indent=2).encode() + b"\n", mode=0o600)


def save_public_key(key: SigningKey, path: Path) -> None:
    """Write the public half of ``key`` to ``path``. Public key files may be shared.

    Raises:
        KeyMaterialError: If the file already exists or cannot be written.
    """
    raw = key.private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    record = PublicKeyFile(
        format=PUBLIC_KEY_FORMAT, key_id=key.key_id, algorithm="Ed25519", public_key=raw.hex()
    )
    _write_new_file(path, record.model_dump_json(indent=2).encode() + b"\n", mode=0o644)


def create_key_files(
    key_id: str, role: KeyRole, private_path: Path, public_path: Path, passphrase: bytes
) -> SigningKey:
    """Generate a key and write its private and public files. Used by both CLIs.

    Both paths are checked first, and if the public file still cannot be
    written, the new private file is removed, so a failure never leaves half a
    key pair behind.

    Raises:
        KeyMaterialError: If either file exists, a folder is missing, the
            passphrase is too short, or a file cannot be written.
    """
    for path in (private_path, public_path):
        if path.exists():
            raise KeyMaterialError(f"{path} already exists. Key files are never overwritten.")
        if not path.parent.is_dir():
            raise KeyMaterialError(f"The folder {path.parent} does not exist. Create it first.")
    key = generate_signing_key(key_id, role)
    save_signing_key(key, private_path, passphrase)
    try:
        save_public_key(key, public_path)
    except KeyMaterialError:
        private_path.unlink(missing_ok=True)
        raise
    return key


def load_signing_key(path: Path, passphrase: bytes) -> SigningKey:
    """Read and decrypt a signing key written by save_signing_key.

    Refuses a key file that belongs to the current user and that the group or
    other users can access, the way ssh does. Files mounted into a container,
    which belong to another user, are not checked.

    Raises:
        KeyMaterialError: If the file is missing, unreadable, open to the group
            or other users, malformed, not Ed25519, or the passphrase is wrong.
    """
    _refuse_exposed_private_key(path)
    record = _read_key_file(path, SigningKeyFile)
    try:
        private_key = serialization.load_pem_private_key(
            record.private_key_pem.encode(), password=passphrase
        )
    except (ValueError, TypeError) as exc:
        raise KeyMaterialError(f"Could not decrypt {path}. Check the passphrase.") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise KeyMaterialError(f"{path} does not hold an Ed25519 key.")
    return SigningKey(key_id=record.key_id, role=record.role, private_key=private_key)


def load_verification_key(path: Path, roles: frozenset[KeyRole]) -> VerificationKey:
    """Read a public key file and trust it for ``roles``.

    ``roles`` must come from the caller's own policy (for the receiver,
    ReceiverPolicy.key_roles), never from the file.

    Raises:
        KeyMaterialError: If the file is missing, unreadable or malformed, or
            ``roles`` is empty.
    """
    if not roles:
        raise KeyMaterialError(f"Give {path} at least one role it is trusted for.")
    record = _read_key_file(path, PublicKeyFile)
    public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(record.public_key))
    return VerificationKey(key_id=record.key_id, roles=roles, public_key=public_key)


def read_passphrase(
    passphrase_file: Path | None = None, *, env_var: str | None = None, confirm: bool = False
) -> bytes:
    """Get a key passphrase from a file, an environment variable or a prompt.

    Sources are tried in that order. A file suits Docker secrets and scripts;
    the prompt suits people. One trailing newline is removed from a file.
    Passphrases are never taken as command-line arguments, which would expose
    them in shell history and the process list.

    Args:
        passphrase_file: File holding the passphrase, or None.
        env_var: Environment variable to read when no file is given, or None.
        confirm: When prompting, ask twice and require both to match.

    Raises:
        KeyMaterialError: If the file cannot be read, the passphrase is empty,
            or the two prompted entries differ.
    """
    if passphrase_file is not None:
        try:
            with passphrase_file.open("rb") as handle:
                raw = handle.read(MAX_PASSPHRASE_FILE_BYTES + 1)
        except OSError as exc:
            raise KeyMaterialError(
                f"Could not read the passphrase file {passphrase_file}."
            ) from exc
        if len(raw) > MAX_PASSPHRASE_FILE_BYTES:
            raise KeyMaterialError(f"{passphrase_file} is too large to be a passphrase file.")
        value = raw.removesuffix(b"\n").removesuffix(b"\r")
    elif env_var is not None and os.environ.get(env_var):
        value = os.environ[env_var].encode()
    else:
        value = getpass.getpass("Key passphrase: ").encode()
        if confirm and getpass.getpass("Repeat the passphrase: ").encode() != value:
            raise KeyMaterialError("The two passphrases do not match.")
    if not value:
        raise KeyMaterialError("The passphrase is empty.")
    return value


def _valid_key_id(key_id: str) -> str:
    """Return ``key_id`` if it is a valid identifier, otherwise raise."""
    try:
        return _IDENTIFIER.validate_python(key_id)
    except ValidationError as exc:
        raise KeyMaterialError(
            f"{key_id!r} is not a valid key ID. Use letters, digits, '.', '_' and '-'."
        ) from exc


def _write_new_file(path: Path, content: bytes, *, mode: int) -> None:
    """Create ``path`` with ``mode`` and write ``content``. Never overwrites.

    On Windows the mode has no effect; protect key folders with Windows
    permissions instead (docs/security.md).
    """
    try:
        descriptor = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode
        )
    except FileExistsError as exc:
        raise KeyMaterialError(f"{path} already exists. Key files are never overwritten.") from exc
    except OSError as exc:
        raise KeyMaterialError(f"Could not create {path}.") from exc
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def _read_key_file[T: Record](path: Path, model: type[T]) -> T:
    """Read a small JSON key file strictly and validate it as ``model``."""
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_KEY_FILE_BYTES + 1)
    except OSError as exc:
        raise KeyMaterialError(f"Could not read the key file {path}.") from exc
    if len(data) > MAX_KEY_FILE_BYTES:
        raise KeyMaterialError(f"{path} is too large to be a key file.")
    try:
        return model.model_validate(loads_strict(data))
    except (RecordFormatError, ValidationError) as exc:
        raise KeyMaterialError(f"{path} is not a valid eviSeal key file.") from exc


def _refuse_exposed_private_key(path: Path) -> None:
    """Refuse a private key file the current user owns and the group or others can access."""
    if os.name == "nt":
        return
    try:
        info = path.stat()
    except OSError as exc:
        raise KeyMaterialError(f"Could not read the key file {path}.") from exc
    if info.st_uid == os.getuid() and info.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise KeyMaterialError(
            f"{path} is open to other users. Run 'chmod 600 {path}' and try again."
        )
