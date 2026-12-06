"""Receiver flow orchestration: from received ZIP to committed decision.

``run_verify`` follows A4 view 05 in order:
    1. Load the trusted inputs with load_inputs: the policy, the key ring, the
       roster and the receiver's signing key with its passphrase. Any problem
       ends with an input error before the ZIP is touched, so a run never
       screens for minutes and then stops on a mistyped passphrase.
    2. Freeze and hash the exact ZIP (screen). Missing, unreadable or oversized
       input ends with an input error and no decision.
    3. Screen paths and limits. Unsafe structure is recorded as Failed checks
       (S1 to S3) and leads to Reject; the run still signs and commits.
    4. Verify signatures, member list, count, root, hashes and custody chain.
    5. Check transfer context, grants, roles, history and image claims.
    6. Decide (decision), build and hash the report (report).
    7. Sign the receipt (eviseal.core.receipt) and commit durably (store).
    8. Publish only after the commit succeeds; return the decision's exit code.

Owner: Saeed Alzahrani (@salza93), tasks SAE-2 (load_inputs) and SAE-3
Design: A4 views 05, 06 and 09
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Final

from eviseal.cli.policy import ReceiverPolicy, build_roster, load_key_ring, load_policy
from eviseal.core.approval import Roster
from eviseal.core.errors import KeyMaterialError, NotBuiltError, UnsafeInputError
from eviseal.core.keys import KeyRing, KeyRole, SigningKey, load_signing_key, read_passphrase
from eviseal.core.results import ExitCode

# Environment variable that may hold the receiver key's passphrase. Without it,
# the passphrase is asked for at the terminal. It is never a command-line argument.
# This is the variable's name, not a secret.
RECEIVER_KEY_PASSPHRASE_ENV: Final = "EVISEAL_RECEIVER_KEY_PASSPHRASE"  # noqa: S105


@dataclass(frozen=True)
class ReceiverInputs:
    """Everything the receiver trusts, loaded before the ZIP is frozen.

    Attributes:
        policy: The receiving team's policy.
        keys: Public keys trusted for the roles the policy gives them.
        roster: The case roster from the policy, for the grant checks.
        signing_key: The receiving team's private key, used for the receipt.
    """

    policy: ReceiverPolicy
    keys: KeyRing
    roster: Roster
    signing_key: SigningKey


def load_inputs(policy_path: Path, signing_key_path: Path) -> ReceiverInputs:
    """Load the policy, trusted keys, roster and receiver key, in that order.

    The passphrase comes from RECEIVER_KEY_PASSPHRASE_ENV or a terminal prompt.
    The policy and trusted keys load first, so a broken policy is reported
    before anyone types a passphrase.

    Raises:
        UnsafeInputError: If the policy or a trusted key cannot be used, or the
            receiver key file is missing, unreadable, too large or malformed,
            the passphrase is empty or wrong, or the key's role is not
            receiver. All of these end the run with exit 2.
    """
    policy = load_policy(policy_path)
    keys = load_key_ring(policy, policy_path)
    roster = build_roster(policy)
    if not signing_key_path.is_file():
        raise UnsafeInputError(f"Could not read the receiver key file {signing_key_path}.")
    try:
        passphrase = read_passphrase(env_var=RECEIVER_KEY_PASSPHRASE_ENV)
        signing_key = load_signing_key(signing_key_path, passphrase)
    except KeyMaterialError as exc:
        raise UnsafeInputError(str(exc)) from exc
    if signing_key.role != KeyRole.RECEIVER:
        raise UnsafeInputError(
            f"{signing_key_path} holds a {signing_key.role} key. Use the receiving team's "
            "receiver key, created with 'eviseal keys generate'."
        )
    return ReceiverInputs(policy=policy, keys=keys, roster=roster, signing_key=signing_key)


def run_verify(
    zip_path: Path,
    *,
    policy_path: Path,
    signing_key_path: Path,
    store_dir: Path,
    checkpoint_path: Path | None,
) -> ExitCode:
    """Verify one exported ZIP and return the exit code for the committed decision.

    Args:
        zip_path: The ZIP exactly as received.
        policy_path: The receiving team's ReceiverPolicy file.
        signing_key_path: The receiving team's private key, used for the receipt.
        store_dir: The durable receiver store.
        checkpoint_path: The separately delivered checkpoint, if one was supplied.

    Raises:
        UnsafeInputError: If an input cannot be used (exit 2).
        NotBuiltError: After the inputs load, until task SAE-3 builds the rest.
    """
    load_inputs(policy_path, signing_key_path)
    raise NotBuiltError("SAE-3", "eviseal verify")
