"""Signing keys, verification keys and the key ring a verifier trusts.

eviSeal keeps keys separate by role (A4 Appendix D.1):
    system      signs the sender's records: certificates, inventories,
                approvals, custody entries and manifests.
    checkpoint  signs case checkpoints published outside the ZIP. The pilot may
                give one key both the system and checkpoint roles; the receiver
                policy decides which key IDs it trusts for checkpoints.
    receiver    signs receipts. Only the receiving team holds it.

Private keys live outside the repository, in files readable only by their owner,
and are encrypted with a passphrase. A key found inside a ZIP is never trusted:
the verifier uses only the key ring built from its local policy (A4 section A.4).

Owner: Faisal Alhisan (@kwmx), task FAI-1
Design: A4 sections A.4 and A.6, docs/security.md (keys)
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from eviseal.core.errors import NotBuiltError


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


@dataclass(frozen=True)
class VerificationKey:
    """A public Ed25519 key the local policy trusts for the listed roles."""

    key_id: str
    roles: frozenset[KeyRole]
    public_key: Ed25519PublicKey = field(compare=False)


KeyRing = Mapping[str, VerificationKey]
"""Trusted verification keys, looked up by signer_key_id."""


def generate_signing_key(key_id: str, role: KeyRole) -> SigningKey:
    """Create a new random Ed25519 signing key."""
    raise NotBuiltError("FAI-1", "keys.generate_signing_key")


def save_signing_key(key: SigningKey, path: Path, passphrase: bytes) -> None:
    """Write ``key`` to ``path``, encrypted with ``passphrase``, owner-only permissions.

    Raises:
        KeyMaterialError: If the file already exists or cannot be written safely.
    """
    raise NotBuiltError("FAI-1", "keys.save_signing_key")


def load_signing_key(path: Path, passphrase: bytes) -> SigningKey:
    """Read and decrypt a signing key written by save_signing_key.

    Raises:
        KeyMaterialError: If the file is missing, unreadable, not Ed25519, or the
            passphrase is wrong.
    """
    raise NotBuiltError("FAI-1", "keys.load_signing_key")


def load_verification_key(path: Path) -> VerificationKey:
    """Read a public key file with its key ID and roles.

    Raises:
        KeyMaterialError: If the file is missing, unreadable or not Ed25519.
    """
    raise NotBuiltError("FAI-1", "keys.load_verification_key")
