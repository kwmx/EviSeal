"""Receiver flow orchestration: from received ZIP to committed decision.

``run_verify`` follows A4 view 05 in order:
    1. Freeze and hash the exact ZIP (screen). Missing, unreadable or oversized
       input ends with an input error and no decision.
    2. Read trusted inputs: policy, key ring, checkpoint, saved history.
    3. Screen paths and limits. Unsafe structure is recorded as Failed checks
       (S1 to S3) and leads to Reject; the run still signs and commits.
    4. Verify signatures, member list, count, root, hashes and custody chain.
    5. Check transfer context, grants, roles, history and image claims.
    6. Decide (decision), build and hash the report (report).
    7. Sign the receipt (eviseal.core.receipt) and commit durably (store).
    8. Publish only after the commit succeeds; return the decision's exit code.

Owner: Saeed Alzahrani (@salza93), task SAE-3
Design: A4 views 05, 06 and 09
"""

from pathlib import Path

from eviseal.core.errors import NotBuiltError
from eviseal.core.results import ExitCode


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
    """
    raise NotBuiltError("SAE-3", "eviseal verify")
