"""Build the files eviseal verify reads before the ZIP: a policy and its keys.

write_receiver_files writes the example policy from examples/ to a folder,
with the central server's public key files next to it and a fresh receiver
key pair. Tests change one field or one file, so each differs from the valid
inputs in exactly one way.

The system and checkpoint keys are seeded from their IDs, so the same IDs give
the same keys on every run. The receiver key is generated fresh each time.

Owner: Saeed Alzahrani (@salza93), task SAE-2
Design: A4 view 03, examples/README.md
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from eviseal.core.keys import KeyRole, SigningKey, create_key_files, save_public_key
from support.transfers import seeded_key

EXAMPLE_POLICY: Final = Path(__file__).resolve().parents[2] / "examples" / "receiver-policy.json"
SYSTEM_KEY_ID: Final = "eviseal-system"
CHECKPOINT_KEY_ID: Final = "eviseal-checkpoint"
RECEIVER_KEY_ID: Final = "receiving-team-2026"
RECEIVER_PASSPHRASE: Final = "receiver test passphrase"


@dataclass(frozen=True)
class ReceiverFiles:
    """Paths of one set of receiver inputs, and the keys behind them."""

    policy_path: Path
    signing_key_path: Path
    system_key: SigningKey
    checkpoint_key: SigningKey

    def write_policy(self, policy: Mapping[str, Any]) -> None:
        """Replace the policy file with ``policy`` as JSON."""
        self.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")


def example_policy() -> dict[str, Any]:
    """Return a fresh copy of the example policy as a dictionary."""
    policy: dict[str, Any] = json.loads(EXAMPLE_POLICY.read_text(encoding="utf-8"))
    return policy


def write_receiver_files(folder: Path) -> ReceiverFiles:
    """Write the example policy, its public key files and a receiver key pair."""
    keys = folder / "keys"
    keys.mkdir()
    system_key = seeded_key(SYSTEM_KEY_ID, KeyRole.SYSTEM)
    checkpoint_key = seeded_key(CHECKPOINT_KEY_ID, KeyRole.CHECKPOINT)
    save_public_key(system_key, keys / f"{SYSTEM_KEY_ID}.pub.json")
    save_public_key(checkpoint_key, keys / f"{CHECKPOINT_KEY_ID}.pub.json")
    signing_key_path = folder / "receiver.key"
    create_key_files(
        RECEIVER_KEY_ID,
        KeyRole.RECEIVER,
        signing_key_path,
        folder / "receiver.pub.json",
        RECEIVER_PASSPHRASE.encode(),
    )
    files = ReceiverFiles(
        policy_path=folder / "policy.json",
        signing_key_path=signing_key_path,
        system_key=system_key,
        checkpoint_key=checkpoint_key,
    )
    files.write_policy(example_policy())
    return files
